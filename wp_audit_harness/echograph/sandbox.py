"""Sandbox profiles, doctor, seed, snapshots, isolation.

Phase 2 core (EG-201, EG-202, EG-209). The Docker profile was retired
Lab B at experimental/echograph-lab/ (S9); authoritative execution is
runtime_lab/runner.py (Lab A). This module owns the parts that must
behave identically whether the sandbox is Docker, wp-env, or a
local PHP server: doctor reporting, deterministic seed spec,
content-addressed relevant-state snapshots, and crash or timeout
isolation where one execution can never poison the next.
"""
from __future__ import annotations

import copy
import json
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .events import redact
from .receipts import hash_input
from .safety import ResourceCaps, SafetyGovernor

PROFILES = ("native_instrumented", "taint", "branch",
            "playground_replay", "browser")

ROLES = ("administrator", "editor", "author", "contributor",
         "subscriber")


@dataclass(frozen=True)
class SandboxProfile:
    name: str = "native_instrumented"
    php_version: str = "8.3"
    base_url: str = "http://127.0.0.1:8080"
    coverage_driver: str = "pcov"

    def validate(self, governor: SafetyGovernor | None = None) -> None:
        if self.name not in PROFILES:
            raise ValueError("unknown sandbox profile: " + self.name)
        (governor or SafetyGovernor()).check_target(self.base_url)


@dataclass
class SeedSpec:
    """Deterministic relevant state. Passwords are sandbox-only
    constants, never reused anywhere else."""
    users: list[dict[str, Any]] = field(default_factory=lambda: [
        {"login": f"eg_{role}", "role": role,
         "email": f"eg_{role}@sandbox.local",
         "password": "eg-sandbox-only"} for role in ROLES])
    posts: list[dict[str, Any]] = field(default_factory=lambda: [
        {"title": "EchoGraph seed post one", "status": "publish",
         "author": "eg_administrator"},
        {"title": "EchoGraph seed draft", "status": "draft",
         "author": "eg_author"},
    ])
    options: dict[str, Any] = field(default_factory=lambda: {
        "blogname": "EchoGraph Sandbox",
        "eg_fixture_notice_message": "seed notice",
        "permalink_structure": "/%postname%/",
    })

    def to_dict(self) -> dict[str, Any]:
        return {"users": self.users, "posts": self.posts,
                "options": self.options}

    @property
    def seed_hash(self) -> str:
        return hash_input(self.to_dict())


def canonical_state_hash(state: dict[str, Any]) -> str:
    return hash_input(state)


def validate_manifest(manifest: dict[str, Any]) -> list[str]:
    problems = []
    for key in ("manifest_id", "hypothesis_id", "profile", "sink_hooks"):
        if key not in manifest:
            problems.append("missing:" + key)
    if manifest.get("profile") not in PROFILES:
        problems.append("profile:unknown")
    if manifest.get("guard_mode", "enforced") not in (
            "enforced", "bypassed_exploration"):
        problems.append("guard_mode:unknown")
    for hook in manifest.get("sink_hooks") or []:
        for key in ("target", "arg", "oracle"):
            if key not in hook:
                problems.append(f"sink_hook_missing:{key}")
    return problems


def doctor(which: Callable[[str], str | None] = shutil.which,
           run: Callable[..., Any] = subprocess.run) -> dict[str, Any]:
    """EG-201 doctor. Missing tools degrade the report, they do
    not crash it. Versions are bounded and best effort."""
    tools = [
        ("docker", ["docker", "--version"], True),
        ("php", ["php", "--version"], True),
        ("wp", ["wp", "--version"], False),
    ]
    checks = []
    for name, argv, required in tools:
        path = which(name)
        check: dict[str, Any] = {"tool": name, "path": path,
                                 "status": "missing", "version": None,
                                 "required_on_host": required}
        if path:
            check["status"] = "present"
            try:
                result = run(argv, capture_output=True, text=True,
                             timeout=5)
                output = (result.stdout or result.stderr or "").strip()
                check["version"] = output.splitlines()[0] if output else None
            except Exception as exc:  # doctor reports, never crashes
                check["status"] = "error"
                check["version"] = type(exc).__name__
        checks.append(check)
    status = "ok" if all(
        c["status"] == "present" for c in checks
        if c["required_on_host"]) else "degraded"
    return {"status": status, "checks": checks,
            "profile": SandboxProfile().name}


def extract_manifest(payload: dict[str, Any],
                     plugin_slug: str | None = None,
                     hypothesis_id: str | None = None) -> dict[str, Any]:
    """Pick one hypothesis manifest out of a compile result."""
    for hypothesis in payload.get("hypotheses") or []:
        if hypothesis_id and hypothesis.get("hypothesis_id") != hypothesis_id:
            continue
        if plugin_slug and hypothesis.get("plugin_slug") != plugin_slug:
            continue
        manifest = hypothesis.get("manifest") or {}
        problems = validate_manifest(manifest)
        if problems:
            raise ValueError("manifest invalid: " + ", ".join(problems))
        return manifest
    raise ValueError("no hypothesis matched slug="
                     + str(plugin_slug) + " id=" + str(hypothesis_id))


class SnapshotManager:
    """Content-addressed relevant-state snapshots (EG-202).

    State is the canonical JSON of users, posts, options, and
    meta that a hypothesis can touch. Database dump and restore
    is the transport in the Docker profile; this manager owns
    identity and verification so restore can prove it returned
    byte-identical relevant state.
    """

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def create(self, state: dict[str, Any]) -> str:
        state_hash = canonical_state_hash(state)
        snapshot_id = "snap_" + state_hash.split(":", 1)[1][:16]
        payload = {"snapshot_id": snapshot_id, "state_hash": state_hash,
                   "state": state}
        (self.root / f"{snapshot_id}.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        return snapshot_id

    def restore(self, snapshot_id: str) -> dict[str, Any]:
        payload = json.loads(
            (self.root / f"{snapshot_id}.json").read_text(encoding="utf-8"))
        state = copy.deepcopy(payload["state"])
        if canonical_state_hash(state) != payload["state_hash"]:
            raise ValueError("snapshot state hash mismatch: " + snapshot_id)
        return state

    def state_hash(self, snapshot_id: str) -> str:
        return canonical_state_hash(self.restore(snapshot_id))


class StateSnapshotAdapter:
    """Bind snapshots to a local state provider and verify restore by readback.

    The provider is responsible for restricting reads/writes to an allowlisted
    disposable lab. A callback receipt alone is not trusted as proof of restore.
    """

    def __init__(self, root: str | Path,
                 read_state: Callable[[], dict[str, Any]],
                 write_state: Callable[[dict[str, Any]], Any],
                 sandbox_url: str,
                 caps: ResourceCaps | None = None):
        SafetyGovernor().check_target(sandbox_url)
        self.snapshots = SnapshotManager(root)
        self.read_state = read_state
        self.write_state = write_state
        self.sandbox_url = sandbox_url
        self.caps = caps or ResourceCaps()

    def snapshot_state(self) -> dict[str, str]:
        state = self.read_state()
        if not isinstance(state, dict):
            raise ValueError("snapshot provider must return an object")
        payload = json.dumps(state, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False).encode("utf-8")
        if len(payload) > self.caps.max_event_bytes:
            raise ValueError("sandbox snapshot exceeds configured byte cap")
        snapshot_id = self.snapshots.create(copy.deepcopy(state))
        return {"snapshot_id": snapshot_id,
                "state_hash": canonical_state_hash(state)}

    def restore_state(self, snapshot: dict[str, Any]) -> dict[str, Any]:
        snapshot_id = str(snapshot.get("snapshot_id") or "")
        expected_hash = str(snapshot.get("state_hash") or "")
        if not snapshot_id or not expected_hash:
            raise ValueError("restore requires a bound snapshot id and hash")
        state = self.snapshots.restore(snapshot_id)
        if canonical_state_hash(state) != expected_hash:
            raise ValueError("snapshot does not match the bound state hash")
        self.write_state(copy.deepcopy(state))
        observed = self.read_state()
        if not isinstance(observed, dict):
            raise ValueError("restore readback must return an object")
        observed_hash = canonical_state_hash(observed)
        return {"restored": observed_hash == expected_hash,
                "snapshot_id": snapshot_id,
                "state_hash": observed_hash}


class ExecutionRunner:
    """Crash and timeout isolation (EG-209).

    Every execution restores the snapshot afterwards, whatever
    happened, and reports status instead of raising. The next
    execution always starts from the same relevant state.
    """

    def __init__(self, snapshots: SnapshotManager, snapshot_id: str,
                 caps: ResourceCaps | None = None):
        self.snapshots = snapshots
        self.snapshot_id = snapshot_id
        self.caps = caps or ResourceCaps()
        self.executions = 0
        self.resets = 0

    # Class-T broker allowlist (item 3): only trusted harness
    # interpreters may run through this door; arbitrary argv (shells,
    # plugin binaries, arbitrary executables) is refused. Plugin-code
    # execution belongs in runtime_lab, not here.
    _ALLOWED_BASENAMES = frozenset({
        "python", "python3", "python.exe", "python3.exe",
        "php", "php.exe", "node", "node.exe",
    })

    def run_command(self, argv: list[str], timeout: float = 30.0,
                    cwd: str | None = None) -> dict[str, Any]:
        if not argv or not isinstance(argv[0], str):
            return {"status": "refused", "returncode": None,
                    "duration_ms": 0, "output_preview": "empty argv",
                    "restored_state_hash": self.snapshots.state_hash(self.snapshot_id),
                    "executions": self.executions, "resets": self.resets,
                    "refusal_reason": "empty argv"}
        _base = Path(argv[0]).name.lower()
        if _base not in self._ALLOWED_BASENAMES:
            return {"status": "refused", "returncode": None,
                    "duration_ms": 0, "output_preview": f"argv[0] {_base!r} not in allowlist",
                    "restored_state_hash": self.snapshots.state_hash(self.snapshot_id),
                    "executions": self.executions, "resets": self.resets,
                    "refusal_reason": "argv0_not_allowlisted"}
        self.executions += 1
        started = time.time()
        status, returncode, output = "ok", 0, ""
        try:
            result = subprocess.run(argv, capture_output=True, text=True,
                                    timeout=timeout, cwd=cwd)
            returncode = result.returncode
            output = (result.stdout or "") + (result.stderr or "")
            status = "ok" if returncode == 0 else "crashed"
        except subprocess.TimeoutExpired as exc:
            status, returncode = "timeout", None
            output = ((exc.stdout or b"").decode("utf-8", "ignore")
                      if isinstance(exc.stdout, bytes) else (exc.stdout or ""))
        finally:
            restored = self.snapshots.restore(self.snapshot_id)
            self.resets += 1
        preview = redact(output)
        if len(preview) > 2048:
            preview = preview[:2048] + "[truncated]"
        return {
            "status": status,
            "returncode": returncode,
            "duration_ms": int((time.time() - started) * 1000),
            "output_preview": preview,
            "restored_state_hash": canonical_state_hash(restored),
            "executions": self.executions,
            "resets": self.resets,
        }
