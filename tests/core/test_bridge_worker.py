from __future__ import annotations

import hashlib
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path

from cog3_graph.bridge.protocol import BridgeProtocolError
from cog3_graph.bridge.worker import (
    BridgeCallResult, PHPBridgeWorker, PHPBridgeWorkerPool,
)

_PHP = shutil.which("php")
_AUTOLOAD = Path(__file__).resolve().parents[2] / "cog3_graph" / "php_bridge" / "vendor" / "autoload.php"
_BRIDGE_AVAILABLE = _PHP is not None and _AUTOLOAD.is_file()


class TestPHPBridgeWorker(unittest.TestCase):
    def test_large_plugin_wall_budget_scales_past_ten_minutes(self) -> None:
        class FakeWorker:
            def close(self) -> None:
                return None

        pool = PHPBridgeWorkerPool(
            [FakeWorker()], max_inflight=1, plugin_file_count=1000, max_files=10000
        )
        try:
            self.assertEqual(pool._plugin_timeout_seconds, 3300.0)
        finally:
            pool.close()

    def test_worker_pool_bounds_parallelism_and_submitted_files(self) -> None:
        active = 0
        peak_active = 0
        lock = threading.Lock()

        class FakeWorker:
            requests_total = 0
            restart_count = 0
            failures_total = 0
            failures: list[dict[str, object]] = []
            parser_version = "fixture-parser"
            php_version = "fixture-php"
            cgroup_mode = "rlimit_as_external"
            file_timeout = 10.0

            @property
            def stderr_summary(self) -> str:
                return ""

            def parse_file(self, **request: object) -> BridgeCallResult:
                nonlocal active, peak_active
                with lock:
                    active += 1
                    peak_active = max(peak_active, active)
                time.sleep(0.02)
                with lock:
                    active -= 1
                return BridgeCallResult("ok", request_id="req_" + "a" * 32)

            def close(self) -> None:
                return None

        pool = PHPBridgeWorkerPool(
            [FakeWorker(), FakeWorker()],
            max_inflight=4,
            plugin_file_count=4,
            max_files=4,
        )
        try:
            futures = [
                pool.submit_file(
                    plugin_slug="fixture",
                    plugin_version="1.0.0",
                    relative_path=f"file-{index}.php",
                    source=b"<?php",
                )
                for index in range(4)
            ]
            results = [future.result(timeout=2) for future in futures]
            over_budget = pool.submit_file(
                plugin_slug="fixture",
                plugin_version="1.0.0",
                relative_path="overflow.php",
                source=b"<?php",
            ).result(timeout=1)
        finally:
            pool.close()

        self.assertTrue(all(result.status == "ok" for result in results))
        self.assertGreaterEqual(peak_active, 2)
        self.assertLessEqual(peak_active, 2)
        self.assertEqual(over_budget.error_code, "E_PLUGIN_BUDGET_EXCEEDED")
    def test_missing_parser_dependency_has_actionable_startup_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            php = root / "php"
            script = root / "parse_plugin.php"
            autoload = root / "vendor" / "autoload.php"
            php.write_text("placeholder", encoding="utf-8")
            script.write_text("<?php\\n", encoding="utf-8")

            with self.assertRaisesRegex(
                BridgeProtocolError, "nikic/php-parser dependencies are missing"
            ):
                PHPBridgeWorker.create(str(php), script, autoload)


    @unittest.skipUnless(_BRIDGE_AVAILABLE, "PHP CLI and pinned Cog 3 parser dependencies are not installed")
    def test_worker_parses_source_bytes_without_executing_plugin_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "must-not-exist.txt"
            source = (
                "<?php\n"
                f"file_put_contents('{marker.as_posix()}', 'executed');\n"
                "function fixture_callback() { return $_GET['id']; }\n"
            ).encode("utf-8")
            worker = PHPBridgeWorker.create(_PHP, _AUTOLOAD.parent.parent / "parse_plugin.php", _AUTOLOAD)
            try:
                result = worker.parse_file(
                    plugin_slug="fixture-plugin",
                    plugin_version="1.0.0",
                    relative_path="includes/fixture.php",
                    source=source,
                )
            finally:
                worker.close()

            self.assertEqual(result.status, "ok")
            self.assertIsNotNone(result.analysis)
            self.assertEqual(result.analysis["file"], "includes/fixture.php")
            self.assertEqual(result.analysis["content_hash"], hashlib.sha256(source).hexdigest())
            self.assertTrue(any(symbol["fqname"] == "fixture_callback" for symbol in result.analysis["symbols"]))
            self.assertFalse(marker.exists())

    @unittest.skipUnless(_PHP is not None, "PHP CLI is not installed")
    def test_worker_crash_before_handshake_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "exit.php"
            autoload = root / "autoload.php"
            script.write_text("<?php\nexit(17);\n", encoding="utf-8")
            autoload.write_text("<?php\n", encoding="utf-8")

            with self.assertRaises(BridgeProtocolError):
                PHPBridgeWorker.create(_PHP, script, autoload, startup_timeout=2.0)

    @unittest.skipUnless(_PHP is not None, "PHP CLI is not installed")
    def test_worker_timeout_kills_harness_controlled_stalled_process(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "stall.php"
            autoload = root / "autoload.php"
            script.write_text(
                "<?php\n"
                "$handshake = json_encode([\n"
                "  'frame_type' => 'handshake',\n"
                "  'protocol_version' => '1.0.0',\n"
                "  'php_version' => PHP_VERSION,\n"
                "  'parser_version' => '5.3.0',\n"
                "  'memory_limit' => '384M',\n"
                "  'cgroup_mode' => getenv('COG3_CGROUP_MODE') ?: 'php_memory_limit_only',\n"
                "  'capabilities' => ['analyze_file_source_bytes'],\n"
                "]);\n"
                "fwrite(STDOUT, pack('N', strlen($handshake)) . $handshake);\n"
                "$header = fread(STDIN, 4);\n"
                "if ($header !== false && strlen($header) === 4) {\n"
                "  $frame = unpack('Nlength', $header);\n"
                "  fread(STDIN, $frame['length']);\n"
                "  sleep(3);\n"
                "}\n",
                encoding="utf-8",
            )
            autoload.write_text("<?php\n", encoding="utf-8")
            worker = PHPBridgeWorker.create(_PHP, script, autoload, file_timeout=0.1)
            try:
                result = worker.parse_file(
                    plugin_slug="fixture-plugin",
                    plugin_version="1.0.0",
                    relative_path="stall.php",
                    source=b"<?php echo 1;",
                )
            finally:
                worker.close()

        self.assertEqual(result.status, "error")
        self.assertEqual(result.error_code, "E_TIMEOUT_FILE")


if __name__ == "__main__":
    unittest.main()