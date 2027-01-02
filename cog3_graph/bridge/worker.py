"""Timeout-supervised, framed subprocess client for Cog 3's PHP parser worker."""

from __future__ import annotations

import json
import os
import queue
import ctypes
import signal
import shutil
import subprocess
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from threading import BoundedSemaphore
from typing import Any

from .protocol import (
    BridgeProtocolError,
    MAX_FILE_BYTES,
    MAX_REQUEST_FRAME_BYTES,
    MAX_RESPONSE_FRAME_BYTES,
    build_analyze_file_request,
    decode_frame_json,
    read_frame,
    validate_handshake,
    validate_response,
    write_frame,
)

_MAX_PLUGIN_SOURCE_BYTES = 64 * 1024 * 1024
_MAX_STDERR_BYTES = 64 * 1024
_MAX_REQUESTS_PER_WORKER = 250  # must match the PHP loop ceiling in php_bridge/parse_plugin.php
_WORKER_MEMORY_RECYCLE_BYTES = 256 * 1024 * 1024
_MAX_FAILURE_RECORDS = 200
_MAX_PLUGIN_FILES = 10000
_PROCESS_ADDRESS_SPACE_BYTES = 640 * 1024 * 1024
_STDOUT_EOF = object()


def _assign_windows_memory_job(process: subprocess.Popen[bytes], memory_limit: int) -> Any | None:
    if os.name != "nt":
        return None
    from ctypes import wintypes

    class IoCounters(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class BasicLimitInformation(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class ExtendedLimitInformation(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimitInformation),
            ("IoInfo", IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32 = ctypes.windll.kernel32
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        return None
    information = ExtendedLimitInformation()
    information.BasicLimitInformation.LimitFlags = 0x00000100 | 0x00002000
    information.ProcessMemoryLimit = memory_limit
    success = kernel32.SetInformationJobObject(
        job,
        9,
        ctypes.byref(information),
        ctypes.sizeof(information),
    )
    if not success or not kernel32.AssignProcessToJobObject(job, wintypes.HANDLE(int(process._handle))):
        kernel32.CloseHandle(job)
        return None
    return job

try:
    import resource
except ImportError:
    resource = None


@dataclass
class BridgeCallResult:
    status: str
    request_id: str | None = None
    attempts: int = 1
    parser: str = "unknown"
    analysis: dict[str, Any] | None = None
    error_code: str | None = None
    error: str | None = None
    timing_ms: int = 0
    exit_status: int | None = None
    soft_timeout: bool = False
    memory_usage_bytes: int = 0
    memory_peak_bytes: int = 0
    stderr_summary: str = ""


@dataclass
class PHPBridgeWorker:
    php_binary: str
    bridge_script: Path
    autoload_path: Path
    startup_timeout: float = 10.0
    file_timeout: float = 10.0
    soft_timeout: float = 5.0
    max_requests: int = _MAX_REQUESTS_PER_WORKER
    plugin_source_budget: int = _MAX_PLUGIN_SOURCE_BYTES
    _process: subprocess.Popen[bytes] | None = field(default=None, init=False)
    _frames: queue.Queue[Any] = field(default_factory=lambda: queue.Queue(maxsize=1), init=False)
    _stderr: bytearray = field(default_factory=bytearray, init=False)
    _stderr_lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    _reader_threads: list[threading.Thread] = field(default_factory=list, init=False)
    _requests_on_worker: int = field(default=0, init=False)
    _source_bytes: int = field(default=0, init=False)
    _closed: bool = field(default=False, init=False)
    _last_exit_status: int | None = field(default=None, init=False)
    _windows_job_handle: Any | None = field(default=None, init=False)
    restart_count: int = field(default=0, init=False)
    requests_total: int = field(default=0, init=False)
    failures_total: int = field(default=0, init=False)
    parser_version: str = field(default="unknown", init=False)
    php_version: str = field(default="unknown", init=False)
    memory_limit: str = field(default="unknown", init=False)
    cgroup_mode: str = field(default="php_memory_limit_only", init=False)
    failures: list[dict[str, Any]] = field(default_factory=list, init=False)

    @classmethod
    def create(
        cls,
        php_binary: str,
        bridge_script: Path,
        autoload_path: Path,
        **kwargs: Any,
    ) -> "PHPBridgeWorker":
        worker = cls(php_binary, bridge_script, autoload_path, **kwargs)
        worker._start()
        return worker

    @property
    def stderr_summary(self) -> str:
        with self._stderr_lock:
            return bytes(self._stderr[-_MAX_STDERR_BYTES:]).decode("utf-8", errors="replace")

    def parse_file(
        self,
        *,
        plugin_slug: str,
        plugin_version: str,
        relative_path: str,
        source: bytes,
        attempt: int = 1,
        hard_timeout_seconds: float | None = None,
    ) -> BridgeCallResult:
        if self._closed:
            return self._failure("E_WORKER_EXITED", "Bridge worker is closed.")
        if len(source) > MAX_FILE_BYTES:
            return self._failure("E_FRAME_TOO_LARGE", "PHP file exceeds the bridge per-file limit.")
        if self._source_bytes + len(source) > self.plugin_source_budget:
            return self._failure("E_PLUGIN_BUDGET_EXCEEDED", "Plugin PHP source budget was reached.")
        file_timeout = self.file_timeout if hard_timeout_seconds is None else min(
            self.file_timeout, hard_timeout_seconds
        )
        if file_timeout < 0.1:
            return self._failure("E_PLUGIN_BUDGET_EXCEEDED", "Insufficient plugin time budget remains for another file.")
        self._source_bytes += len(source)
        try:
            if self._process is None or self._process.poll() is not None:
                self._start()
            request = build_analyze_file_request(
                plugin_slug=plugin_slug,
                plugin_version=plugin_version,
                relative_path=relative_path,
                source=source,
                attempt=attempt,
                deadline_ms=int(file_timeout * 1000),
            )
            request_id = str(request["request_id"])
            payload = json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(payload) > MAX_REQUEST_FRAME_BYTES:
                return self._failure("E_FRAME_TOO_LARGE", "Serialized PHP bridge request exceeds the frame cap.", request_id)
            process = self._process
            if process is None or process.stdin is None:
                raise BridgeProtocolError("PHP worker stdin is unavailable.", "E_WORKER_EXITED")
            started = time.monotonic()
            self.requests_total += 1
            write_frame(process.stdin, payload, maximum=MAX_REQUEST_FRAME_BYTES)
            soft_timeout = min(self.soft_timeout, file_timeout)
            soft_timeout_elapsed = False
            try:
                response_payload = self._frames.get(timeout=soft_timeout)
            except queue.Empty:
                soft_timeout_elapsed = True
                remaining = file_timeout - soft_timeout
                try:
                    response_payload = self._frames.get(timeout=max(0.0, remaining))
                except queue.Empty:
                    self._terminate()
                    return self._failure("E_TIMEOUT_FILE", f"PHP parser exceeded {file_timeout:.1f} seconds.", request_id, started)
            if response_payload is _STDOUT_EOF:
                exit_status = self._process.poll() if self._process is not None else self._last_exit_status
                return self._failure(
                    "E_WORKER_EXITED", "PHP parser exited before replying.", request_id, started, exit_status
                )
            if isinstance(response_payload, Exception):
                raise response_payload
            response = validate_response(decode_frame_json(response_payload), request_id)
            self._requests_on_worker += 1
            result = BridgeCallResult(
                status=str(response["status"]),
                request_id=request_id,
                attempts=int(request.get("attempt", 1)),
                parser=str(response["parser"]),
                analysis=response.get("analysis") if isinstance(response.get("analysis"), dict) else None,
                error_code=response.get("error_code"),
                error=response.get("error"),
                timing_ms=int(response["timing_ms"]),
                soft_timeout=soft_timeout_elapsed,
                memory_usage_bytes=int(response["memory_usage_bytes"]),
                memory_peak_bytes=int(response["memory_peak_bytes"]),
                stderr_summary=self.stderr_summary,
            )
            if result.status == "error":
                self._record_failure(
                    result.error_code or "E_PHP_FATAL",
                    result.error or "PHP parser returned an error.",
                    request_id,
                    result.stderr_summary,
                    result.exit_status,
                )
            if (
                self._requests_on_worker >= self.max_requests
                or int(response.get("memory_usage_bytes", 0) or 0) >= _WORKER_MEMORY_RECYCLE_BYTES
                or int(response.get("memory_peak_bytes", 0) or 0) >= _WORKER_MEMORY_RECYCLE_BYTES
            ):
                self._terminate()
                self.restart_count += 1
            return result
        except BridgeProtocolError as exc:
            self._terminate()
            return self._failure(exc.code, str(exc))
        except (BrokenPipeError, OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            self._terminate()
            return self._failure("E_WORKER_EXITED", str(exc))

    def _start(self) -> None:
        if self._closed:
            raise BridgeProtocolError("Cannot restart a closed PHP worker.", "E_WORKER_EXITED")
        if self._process is not None:
            self._terminate()
            self.restart_count += 1
        if not Path(self.php_binary).is_file():
            raise BridgeProtocolError("PHP CLI executable is unavailable.", "E_WORKER_EXITED")
        if not self.bridge_script.is_file():
            raise BridgeProtocolError("Cog 3 PHP parser bridge script is unavailable.", "E_WORKER_EXITED")
        if not self.autoload_path.is_file():
            raise BridgeProtocolError(
                "nikic/php-parser dependencies are missing; run composer install in cog3_graph/php_bridge.",
                "E_WORKER_EXITED",
            )

        required_extensions = ("ctype", "json", "tokenizer")
        extension_probe = subprocess.run(
            [
                self.php_binary,
                "-n",
                "-r",
                "foreach (['ctype', 'json', 'tokenizer'] as $name) { if (!extension_loaded($name)) echo $name, PHP_EOL; }",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
        extensions_to_load = []
        if extension_probe.returncode == 0:
            extensions_to_load = [
                name
                for name in extension_probe.stdout.splitlines()
                if name in required_extensions
            ]

        command = [self.php_binary, "-n"]
        for extension_name in extensions_to_load:
            command.extend(["-d", f"extension={extension_name}"])
        command.extend([
            "-d", "memory_limit=512M",
            "-d", "display_errors=0",
            "-d", "display_startup_errors=0",
            "-d", "html_errors=0",
            "-d", "log_errors=1",
            "-d", "error_log=php://stderr",
            "-d", "output_buffering=0",
            "-d", "open_basedir=" + str(self.bridge_script.parent.resolve()),
            "-d", "disable_functions=exec,shell_exec,system,passthru,proc_open,popen,fsockopen,pfsockopen,stream_socket_client,socket_create,socket_connect",
            str(self.bridge_script),
            "--worker",
        ])
        popen_options: dict[str, Any] = {}
        if os.name == "nt":
            popen_options["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            self.cgroup_mode = "windows_job_object"
        else:
            popen_options["start_new_session"] = True
            prlimit = shutil.which("prlimit")
            if prlimit:
                command = [prlimit, f"--as={_PROCESS_ADDRESS_SPACE_BYTES}", "--", *command]
                self.cgroup_mode = "rlimit_as_external"
            elif resource is not None and hasattr(resource, "RLIMIT_AS"):
                self.cgroup_mode = "rlimit_as_preexec"

                def set_address_space_limit() -> None:
                    resource.setrlimit(
                        resource.RLIMIT_AS,
                        (_PROCESS_ADDRESS_SPACE_BYTES, _PROCESS_ADDRESS_SPACE_BYTES),
                    )

                popen_options["preexec_fn"] = set_address_space_limit
            else:
                self.cgroup_mode = "php_memory_limit_only"
        environment = os.environ.copy()
        environment["PHP_INI_SCAN_DIR"] = ""
        environment.pop("PHPRC", None)
        environment["COG3_CGROUP_MODE"] = self.cgroup_mode
        self._frames = queue.Queue(maxsize=1)
        with self._stderr_lock:
            self._stderr.clear()
        try:
            self._process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                cwd=str(self.bridge_script.parent),
                env=environment,
                **popen_options,
            )
            if os.name == "nt":
                self._windows_job_handle = _assign_windows_memory_job(
                    self._process, _PROCESS_ADDRESS_SPACE_BYTES
                )
                if self._windows_job_handle is None:
                    self._terminate()
                    raise BridgeProtocolError(
                        "Windows Job Object memory limit could not be verified; refusing an unbounded PHP worker.",
                        "E_WORKER_EXITED",
                    )
        except OSError as exc:
            raise BridgeProtocolError(f"PHP parser worker could not start: {exc}", "E_WORKER_EXITED") from exc

        self._reader_threads = [
            threading.Thread(target=self._read_stdout, name="cog3-php-stdout", daemon=True),
            threading.Thread(target=self._read_stderr, name="cog3-php-stderr", daemon=True),
        ]
        for thread in self._reader_threads:
            thread.start()
        try:
            frame = self._frames.get(timeout=self.startup_timeout)
            if frame is _STDOUT_EOF:
                exit_status = self._process.poll() if self._process is not None else None
                raise BridgeProtocolError(
                    "PHP parser exited before sending its handshake.", "E_WORKER_EXITED", exit_status
                )
            if isinstance(frame, Exception):
                raise frame
            handshake = validate_handshake(decode_frame_json(frame))
            self.php_version = str(handshake["php_version"])
            self.parser_version = str(handshake["parser_version"])
            self.memory_limit = str(handshake["memory_limit"])
            if handshake.get("cgroup_mode") != self.cgroup_mode:
                raise BridgeProtocolError("PHP worker resource mode does not match the supervisor.", "E_PROTOCOL_MISMATCH")
            if not self.parser_version.lstrip("v").startswith("5."):
                raise BridgeProtocolError("PHP parser major version is not supported.", "E_PROTOCOL_MISMATCH")
            self._requests_on_worker = 0
        except (queue.Empty, BridgeProtocolError, json.JSONDecodeError) as exc:
            self._terminate()
            if isinstance(exc, BridgeProtocolError):
                raise
            raise BridgeProtocolError("PHP parser handshake timed out or was malformed.", "E_PROTOCOL_MISMATCH") from exc

    def _read_stdout(self) -> None:
        process = self._process
        if process is None or process.stdout is None:
            return
        try:
            while True:
                frame = read_frame(process.stdout, maximum=MAX_RESPONSE_FRAME_BYTES)
                if frame is None:
                    self._frames.put(_STDOUT_EOF)
                    return
                self._frames.put(frame)
        except Exception as exc:
            try:
                self._frames.put(exc)
            except queue.Full:
                pass

    def _read_stderr(self) -> None:
        process = self._process
        if process is None or process.stderr is None:
            return
        while True:
            chunk = process.stderr.read(4096)
            if not chunk:
                return
            with self._stderr_lock:
                self._stderr.extend(chunk)
                if len(self._stderr) > _MAX_STDERR_BYTES:
                    del self._stderr[:-_MAX_STDERR_BYTES]

    def _failure(
        self,
        code: str,
        message: str,
        request_id: str | None = None,
        started: float | None = None,
        exit_status: int | None = None,
    ) -> BridgeCallResult:
        exit_status = self._last_exit_status if exit_status is None else exit_status
        result = BridgeCallResult(
            status="error",
            request_id=request_id,
            parser=self.parser_version,
            error_code=code,
            error=message[:500],
            timing_ms=int((time.monotonic() - started) * 1000) if started is not None else 0,
            exit_status=exit_status,
            stderr_summary=self.stderr_summary,
        )
        self._record_failure(code, message, request_id, result.stderr_summary, exit_status)
        return result

    def _record_failure(
        self,
        code: str,
        message: str,
        request_id: str | None,
        stderr: str,
        exit_status: int | None = None,
    ) -> None:
        self.failures_total += 1
        if len(self.failures) < _MAX_FAILURE_RECORDS:
            self.failures.append(
                {
                    "request_id": request_id,
                    "error_code": code,
                    "error": message[:500],
                    "exit_status": exit_status,
                    "stderr_summary": stderr[-4096:],
                }
            )

    def _terminate(self) -> None:
        process = self._process
        self._process = None
        if process is None:
            return
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        if process.poll() is None:
            try:
                if os.name == "nt":
                    process.send_signal(getattr(signal, "CTRL_BREAK_EVENT", signal.SIGTERM))
                else:
                    os.killpg(process.pid, signal.SIGTERM)
            except (OSError, ValueError):
                process.terminate()
            try:
                process.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                try:
                    if os.name != "nt":
                        os.killpg(process.pid, signal.SIGKILL)
                    else:
                        process.kill()
                except (OSError, ValueError):
                    process.kill()
                try:
                    process.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
        self._last_exit_status = process.poll()
        if self._windows_job_handle is not None:
            try:
                ctypes.windll.kernel32.CloseHandle(self._windows_job_handle)
            except (AttributeError, OSError):
                pass
            self._windows_job_handle = None

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._terminate()

    def __enter__(self) -> "PHPBridgeWorker":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


def recommended_worker_count(
    *, cpu_count: int | None = None, memory_budget_bytes: int | None = None
) -> int:
    cpu_count = cpu_count or os.cpu_count() or 1
    if memory_budget_bytes is None:
        memory_budget_bytes = 640 * 1024 * 1024 if os.name == "nt" else 1280 * 1024 * 1024
    cpu_limit = max(1, cpu_count - 1)
    memory_limit = max(1, memory_budget_bytes // _PROCESS_ADDRESS_SPACE_BYTES)
    return max(1, min(4, cpu_limit, memory_limit))


class PHPBridgeWorkerPool:
    """Per-plugin bounded pool; each parser process handles one request at a time."""

    def __init__(
        self,
        workers: list[PHPBridgeWorker],
        *,
        max_inflight: int,
        plugin_file_count: int,
        max_files: int,
    ) -> None:
        if not workers:
            raise ValueError("PHP bridge pool requires at least one worker.")
        if max_inflight < len(workers) or max_inflight > len(workers) * 4:
            raise ValueError("PHP bridge pool in-flight limit must be between worker_count and 4x workers.")
        self._workers = workers
        self._available: queue.Queue[PHPBridgeWorker] = queue.Queue(maxsize=len(workers))
        for worker in workers:
            self._available.put(worker)
        self._executor = ThreadPoolExecutor(max_workers=len(workers), thread_name_prefix="cog3-php-bridge")
        self._max_inflight = max_inflight
        self._inflight = BoundedSemaphore(max_inflight)
        self._closed = False
        self._source_bytes = 0
        self._source_lock = threading.Lock()
        self._plugin_budget = _MAX_PLUGIN_SOURCE_BYTES
        self._plugin_file_count = max(0, plugin_file_count)
        self._max_files = max_files
        self._submitted_files = 0
        self._plugin_started = time.monotonic()
        # A full Cog 3 run also emits whole-workspace summaries and
        # receipts after parsing. Keep a bounded but practical wall budget
        # for large plugin trees instead of timing out immediately after the
        # parser finished its per-file work.
        self._plugin_timeout_seconds = min(
            3600.0, 300.0 + 3.0 * self._plugin_file_count
        )

    @classmethod
    def create(
        cls,
        php_binary: str,
        bridge_script: Path,
        autoload_path: Path,
        *,
        worker_count: int | None = None,
        memory_budget_bytes: int | None = None,
        queue_multiplier: int = 4,
        plugin_file_count: int = 0,
        max_files: int = _MAX_PLUGIN_FILES,
        **worker_options: Any,
    ) -> "PHPBridgeWorkerPool":
        count = worker_count if worker_count is not None else recommended_worker_count(
            memory_budget_bytes=memory_budget_bytes
        )
        effective_memory_budget = memory_budget_bytes
        if effective_memory_budget is None:
            effective_memory_budget = 640 * 1024 * 1024 if os.name == "nt" else 1280 * 1024 * 1024
        if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 4:
            raise ValueError("PHP bridge worker_count must be between 1 and 4.")
        if count * _PROCESS_ADDRESS_SPACE_BYTES > effective_memory_budget:
            raise ValueError("PHP bridge worker pool exceeds its total memory budget.")
        if isinstance(queue_multiplier, bool) or not isinstance(queue_multiplier, int) or not 1 <= queue_multiplier <= 4:
            raise ValueError("PHP bridge queue_multiplier must be between 1 and 4.")
        if isinstance(plugin_file_count, bool) or not isinstance(plugin_file_count, int) or plugin_file_count < 0:
            raise ValueError("plugin_file_count must be a non-negative integer.")
        if isinstance(max_files, bool) or not isinstance(max_files, int) or not 1 <= max_files <= _MAX_PLUGIN_FILES:
            raise ValueError(f"max_files must be between 1 and {_MAX_PLUGIN_FILES}.")
        if plugin_file_count > max_files:
            plugin_file_count = max_files
        created: list[PHPBridgeWorker] = []
        try:
            for _ in range(count):
                created.append(PHPBridgeWorker.create(php_binary, bridge_script, autoload_path, **worker_options))
        except Exception:
            for worker in created:
                worker.close()
            raise
        return cls(
            created,
            max_inflight=count * queue_multiplier,
            plugin_file_count=plugin_file_count,
            max_files=max_files,
        )

    @property
    def worker_count(self) -> int:
        return len(self._workers)

    @property
    def max_inflight(self) -> int:
        return self._max_inflight

    @property
    def requests_total(self) -> int:
        return sum(worker.requests_total for worker in self._workers)

    @property
    def restart_count(self) -> int:
        return sum(worker.restart_count for worker in self._workers)

    @property
    def failures_total(self) -> int:
        return sum(worker.failures_total for worker in self._workers)

    @property
    def failures(self) -> list[dict[str, Any]]:
        return [failure for worker in self._workers for failure in worker.failures][:200]

    @property
    def cgroup_mode(self) -> str:
        modes = {worker.cgroup_mode for worker in self._workers}
        return next(iter(modes)) if len(modes) == 1 else "mixed_resource_modes"

    @property
    def php_versions(self) -> list[str]:
        return sorted({worker.php_version for worker in self._workers})

    @property
    def parser_versions(self) -> list[str]:
        return sorted({worker.parser_version for worker in self._workers})

    @property
    def stderr_summary(self) -> str:
        return "\n".join(worker.stderr_summary for worker in self._workers if worker.stderr_summary)[-_MAX_STDERR_BYTES:]

    def submit_file(self, **request: Any) -> Future[BridgeCallResult]:
        if self._closed:
            future: Future[BridgeCallResult] = Future()
            future.set_result(BridgeCallResult("error", error_code="E_WORKER_EXITED", error="Bridge pool is closed."))
            return future
        source = request.get("source")
        if self._submitted_files >= self._max_files:
            future: Future[BridgeCallResult] = Future()
            future.set_result(
                BridgeCallResult("error", error_code="E_PLUGIN_BUDGET_EXCEEDED", error="Plugin file-count budget exceeded.")
            )
            return future
        self._submitted_files += 1
        if not isinstance(source, bytes) or len(source) > MAX_FILE_BYTES:
            future = Future()
            future.set_result(BridgeCallResult("error", error_code="E_FRAME_TOO_LARGE", error="PHP file exceeds its byte limit."))
            return future
        with self._source_lock:
            if self._source_bytes + len(source) > self._plugin_budget:
                future = Future()
                future.set_result(
                    BridgeCallResult("error", error_code="E_PLUGIN_BUDGET_EXCEEDED", error="Plugin source budget exceeded.")
                )
                return future
            self._source_bytes += len(source)

        if time.monotonic() - self._plugin_started >= self._plugin_timeout_seconds:
            future = Future()
            future.set_result(
                BridgeCallResult("error", error_code="E_PLUGIN_BUDGET_EXCEEDED", error="Plugin wall-time budget exceeded.")
            )
            return future

        self._inflight.acquire()

        def dispatch() -> BridgeCallResult:
            worker = self._available.get()
            try:
                remaining = self._plugin_timeout_seconds - (time.monotonic() - self._plugin_started)
                if remaining < 0.1:
                    return BridgeCallResult(
                        "error", error_code="E_PLUGIN_BUDGET_EXCEEDED", error="Plugin wall-time budget exceeded."
                    )
                bounded_request = dict(request)
                bounded_request["hard_timeout_seconds"] = min(worker.file_timeout, remaining)
                result = worker.parse_file(**bounded_request)
                if result.error_code == "E_WORKER_EXITED":
                    retry_request = dict(bounded_request)
                    retry_request["attempt"] = int(request.get("attempt", 1)) + 1
                    remaining = self._plugin_timeout_seconds - (time.monotonic() - self._plugin_started)
                    if remaining < 0.1:
                        return BridgeCallResult(
                            "error", request_id=result.request_id, attempts=result.attempts,
                            error_code="E_PLUGIN_BUDGET_EXCEEDED", error="Plugin wall-time budget exhausted before retry."
                        )
                    retry_request["hard_timeout_seconds"] = min(worker.file_timeout, remaining)
                    retried = worker.parse_file(**retry_request)
                    retried.attempts = int(retry_request["attempt"])
                    return retried
                return result
            finally:
                self._available.put(worker)

        try:
            future = self._executor.submit(dispatch)
        except RuntimeError as exc:
            self._inflight.release()
            future = Future()
            future.set_result(BridgeCallResult("error", error_code="E_WORKER_EXITED", error=str(exc)[:500]))
            return future
        future.add_done_callback(lambda _: self._inflight.release())
        return future

    def parse_file(self, **request: Any) -> BridgeCallResult:
        return self.submit_file(**request).result()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._executor.shutdown(wait=True, cancel_futures=True)
        for worker in self._workers:
            worker.close()

    def __enter__(self) -> "PHPBridgeWorkerPool":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


__all__ = ["BridgeCallResult", "PHPBridgeWorker", "PHPBridgeWorkerPool", "recommended_worker_count"]