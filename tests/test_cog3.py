"""Comprehensive unittest suite for Cog 3: SQLite Code Graph & AST Surface Indexer."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import Future
from pathlib import Path
from unittest import mock

PKG_ROOT = Path(__file__).resolve().parent.parent
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

from cog3_graph.db import CodeGraphDB  # noqa: E402
from cog3_graph.bridge.protocol import BridgeProtocolError  # noqa: E402
from cog3_graph.bridge.worker import PHPBridgeWorkerPool  # noqa: E402
from cog3_graph.bridge.worker import BridgeCallResult  # noqa: E402
from cog3_graph.bridge.receipts import verify_receipt_chain  # noqa: E402
from cog3_graph.indexer import Cog3Indexer  # noqa: E402


MAIN_PLUGIN_PHP = r"""<?php
/**
 * Plugin Name: Sample Defensive Fixture
 * Version: 1.2.3
 */
namespace SamplePlugin;

use SamplePlugin\Traits\HelperTrait;

interface ControllerInterface {
    public function handle_request();
}

trait HelperTrait {
    public function clean_input($val) {
        return sanitize_text_field($val);
    }
}

class BaseController {
    public function check_perm() {
        return current_user_can('manage_options');
    }
}

class ItemController extends BaseController implements ControllerInterface {
    use HelperTrait;

    public function handle_request() {
        $x = $_POST['item'] ?? '';
        return $this->clean_input($x);
    }

    public function ajax_public() {
        $q = $_GET['q'] ?? '';
        return $this->cycle_a($q);
    }

    public function ajax_auth() {
        $r = $_REQUEST['id'] ?? '';
        $f = $_FILES['upload'] ?? [];
        return $this->handle_request();
    }

    public function rest_public(\WP_REST_Request $req) {
        return $this->clean_input($req->get_param('name'));
    }

    public function rest_guarded(\WP_REST_Request $req) {
        return $this->check_perm();
    }

    public function cycle_a($v) {
        return $this->cycle_b($v);
    }

    public function cycle_b($v) {
        return $this->cycle_a($v);
    }

    public function dynamic_runner($obj, $method, $cb) {
        call_user_func_array($cb, [$method]);
        return $obj->$method();
    }

    public function __call($name, $arguments) {
        return null;
    }
}

add_action('init', function () {
    return $_GET['ping'] ?? 'ok';
});
add_action('admin_init', ['SamplePlugin\\ItemController', 'ajax_auth']);
add_action('template_redirect', 'sample_template_cb');
add_action('wp_ajax_nopriv_sample_pub', ['SamplePlugin\\ItemController', 'ajax_public']);
add_action('wp_ajax_sample_auth', ['SamplePlugin\\ItemController', 'ajax_auth']);
add_action('admin_post_sample_save', ['SamplePlugin\\ItemController', 'handle_request']);
add_shortcode('sample_box', 'sample_shortcode_cb');
register_block_type('sample/card', ['render_callback' => 'sample_block_cb']);

register_rest_route('sample/v1', '/public', [
    'callback' => ['SamplePlugin\\ItemController', 'rest_public'],
    'permission_callback' => '__return_true',
]);

register_rest_route('sample/v1', '/guarded', [
    'callback' => ['SamplePlugin\\ItemController', 'rest_guarded'],
    'permission_callback' => ['SamplePlugin\\BaseController', 'check_perm'],
]);

define('SAMPLE_INCLUDE_BASE', __DIR__ . '/');
require_once plugin_dir_path(__FILE__) . 'callbacks.php';
require SAMPLE_INCLUDE_BASE . 'callbacks.php';
include $_GET['template'];
require __DIR__ . '/missing.php';
require __DIR__ . '/../../../outside.php';
"""

CALLBACKS_PHP = r"""<?php
function sample_shortcode_cb($atts, $content = '', $tag = '') {
    return esc_html($content);
}

function sample_template_cb() {
    return esc_html($_GET['t'] ?? '');
}

function sample_block_cb($attributes, $content) {
    return esc_html($content);
}
"""


class TestCog3Graph(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.plugin_dir = self.root / "plugin"
        self.plugin_dir.mkdir(parents=True)

        (self.plugin_dir / "sample-plugin.php").write_text(MAIN_PLUGIN_PHP, encoding="utf-8")
        (self.plugin_dir / "callbacks.php").write_text(CALLBACKS_PHP, encoding="utf-8")

        self.manifest_path = self.root / "workspace_manifest.json"
        self.manifest_path.write_text(
            json.dumps(
                {
                    "plugin": {"slug": "sample-plugin", "version": "1.2.3"},
                    "zip_sha256": "a" * 64,
                    "workspace_root": str(self.plugin_dir),
                    "included_php_files": ["sample-plugin.php", "callbacks.php"],
                }
            ),
            encoding="utf-8",
        )

        self.eligibility_path = self.root / "eligibility_decision.json"
        self.eligibility_path.write_text(
            json.dumps(
                {
                    "eligible_classes": [
                        "SamplePlugin\\ItemController",
                        "SamplePlugin\\BaseController",
                    ],
                    "role_mask": {
                        "SamplePlugin\\BaseController::check_perm": "guard",
                        "SamplePlugin\\HelperTrait::clean_input": "sanitizer",
                    },
                }
            ),
            encoding="utf-8",
        )

        self.db_path = self.root / "code_graph.db"
        self.stubs_dir = self.root / "stubs"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_end_to_end_index_schema_and_all_tables(self) -> None:
        indexer = Cog3Indexer(
            self.manifest_path,
            self.eligibility_path,
            self.db_path,
            self.stubs_dir,
        )
        res = indexer.run(incremental=False)
        self.assertEqual(res.files_total, 2)
        self.assertEqual(res.files_indexed, 2)
        self.assertIn(res.bridge_status, {"complete", "incomplete", "unavailable"})
        self.assertEqual(res.bridge_protocol_version, "1.0.0")
        if res.bridge_status == "complete":
            self.assertGreater(res.bridge_requests, 0)
            self.assertGreaterEqual(res.bridge_worker_count, 1)
            self.assertTrue(res.bridge_parser_version.startswith("v5."))
        if res.bridge_requests:
            self.assertEqual(res.include_edges_count, 5)
            self.assertEqual(res.resolved_include_edges_count, 2)
            self.assertEqual(res.unresolved_include_edges_count, 3)
            connection = sqlite3.connect(self.db_path)
            try:
                include_rows = connection.execute(
                    "SELECT resolution_status,target_path FROM include_edges ORDER BY line"
                ).fetchall()
            finally:
                connection.close()
            self.assertEqual(len(include_rows), 5)
            self.assertEqual(sum(row[0] == "resolved_plugin_relative" for row in include_rows), 2)
            self.assertEqual(sum(row[0] == "dynamic_unresolved" for row in include_rows), 1)
            self.assertEqual(sum(row[0] == "resolved_target_missing" for row in include_rows), 1)
            self.assertEqual(sum(row[0] == "unsafe_or_out_of_root" for row in include_rows), 1)
        self.assertGreaterEqual(res.symbols_count, 10)
        self.assertGreaterEqual(res.entry_points_count, 9)
        self.assertGreaterEqual(res.unresolved_dynamic_edges, 2)
        self.assertEqual(res.stubs_generated, res.entry_points_count)
        receipts = [json.loads(line) for line in Path(res.bridge_receipt_path).read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(receipts), res.bridge_receipt_count)
        self.assertEqual(receipts[-1]["receipt_hash"], res.bridge_receipt_chain_hash)
        self.assertTrue(verify_receipt_chain(receipts))

        # Verify inheritance/trait/interface extraction
        inh_kinds = {(i["child"], i["parent"], i["kind"]) for i in res.inheritance}
        self.assertIn(
            ("SamplePlugin\\ItemController", "SamplePlugin\\BaseController", "extends"),
            inh_kinds,
        )
        self.assertIn(
            ("SamplePlugin\\ItemController", "SamplePlugin\\ControllerInterface", "implements"),
            inh_kinds,
        )
        self.assertIn(
            ("SamplePlugin\\ItemController", "SamplePlugin\\Traits\\HelperTrait", "use"),
            inh_kinds,
        )

        with CodeGraphDB(self.db_path) as db:
            # Verify WAL mode & FK enforcement
            jmode = db.conn.execute("PRAGMA journal_mode;").fetchone()[0]
            self.assertEqual(str(jmode).lower(), "wal")
            fk = db.conn.execute("PRAGMA foreign_keys;").fetchone()[0]
            self.assertEqual(int(fk), 1)

            with self.assertRaises(sqlite3.IntegrityError):
                db.conn.execute(
                    "INSERT INTO symbols (file_id, fqname, type, start_line, end_line, ast_hash) "
                    "VALUES (99999, 'Bogus', 'class', 1, 2, 'abc')"
                )

            # Verify Cog 2 role mask seeding
            perm_sym = db.get_symbol("SamplePlugin\\BaseController::check_perm")
            self.assertIsNotNone(perm_sym)
            self.assertEqual(perm_sym["role_tag"], "guard")

            clean_sym = db.get_symbol("SamplePlugin\\HelperTrait::clean_input")
            self.assertIsNotNone(clean_sym)
            self.assertEqual(clean_sym["role_tag"], "sanitizer")

            # Verify auth_context classification across hook types
            entries = db.list_entry_points()
            by_name = {e["hook_name"]: e for e in entries}
            self.assertEqual(by_name["wp_ajax_nopriv_sample_pub"]["auth_context"], "unauthenticated")
            self.assertEqual(by_name["wp_ajax_sample_auth"]["auth_context"], "authenticated_any")
            self.assertEqual(by_name["admin_init"]["auth_context"], "admin_only")
            self.assertEqual(by_name["sample/v1/public"]["auth_context"], "rest_public_return_true")
            self.assertEqual(by_name["sample/v1/guarded"]["auth_context"], "rest_permission_checked")
            self.assertEqual(by_name["sample_box"]["hook_type"], "shortcode")
            self.assertEqual(by_name["sample/card"]["hook_type"], "block")

            # Verify anonymous closure symbol linked on 'init'
            self.assertIn("init", by_name)
            self.assertTrue(
                str(by_name["init"]["callback_fqname"]).startswith("closure::"),
                f"Expected closure fqname, got {by_name['init']['callback_fqname']}",
            )

            # Verify cycle-safe traversal on cycle_a <-> cycle_b
            cycle_a = db.get_symbol("SamplePlugin\\ItemController::cycle_a")
            self.assertIsNotNone(cycle_a)
            callees = db.trace_callees(cycle_a["id"], max_depth=6)
            fqnames = [c["fqname"] for c in callees]
            self.assertIn("SamplePlugin\\ItemController::cycle_b", fqnames)
            self.assertIn("SamplePlugin\\ItemController::cycle_a", fqnames)
            self.assertLessEqual(len(callees), 4)

            # Populate candidate_paths & receipts and verify all 7 tables + hash chain
            entry_id = int(by_name["wp_ajax_nopriv_sample_pub"]["id"])
            path_id = db.insert_candidate_path(
                entry_id=entry_id,
                sink_symbol_id=int(cycle_a["id"]),
                vuln_class="defensive_flow_check",
                taint_var="$_GET['q']",
                path_nodes=[entry_id, int(cycle_a["id"])],
                status="OPEN",
            )
            db.append_receipt(path_id, "gate_1_syntax", "PASS", "Indexed cleanly")
            db.append_receipt(path_id, "gate_2_auth", "OPEN", "No nonce guard on entry")
            self.assertTrue(db.verify_receipt_chain(path_id))

            # Verify all 7 tables contain rows
            counts = db.table_counts(
                [
                    "plugins",
                    "files",
                    "symbols",
                    "entry_points",
                    "call_edges",
                    "candidate_paths",
                    "receipts",
                ]
            )
            for table, cnt in counts.items():
                self.assertGreater(cnt, 0, f"Table {table} expected non-empty")

    def test_worker_startup_failure_falls_back_and_marks_bridge_incomplete(self) -> None:
        indexer = Cog3Indexer(
            self.manifest_path,
            self.eligibility_path,
            self.db_path,
            self.stubs_dir,
        )
        indexer._php_bin = "php"
        indexer._use_bridge = True
        with mock.patch.object(
            PHPBridgeWorkerPool,
            "create",
            side_effect=BridgeProtocolError("fake parser startup failure", "E_WORKER_EXITED"),
        ):
            result = indexer.run(incremental=False)

        self.assertEqual(result.files_indexed, 2)
        self.assertEqual(result.bridge_status, "incomplete")
        self.assertTrue(any("fake parser startup failure" in item["error"] for item in result.bridge_errors))

    def test_repeated_worker_crashes_quarantine_source_hash_across_incremental_runs(self) -> None:
        class FailingPool:
            max_inflight = 1
            worker_count = 1
            php_versions = ["8.3.0"]
            parser_versions = ["v5.3.0"]
            cgroup_mode = "rlimit_as_external"
            restart_count = 1
            stderr_summary = ""

            def __init__(self) -> None:
                self.requests_total = 0
                self.failures: list[dict[str, str]] = []

            def submit_file(self, **request):
                self.requests_total += 1
                self.failures.append({"error_code": "E_WORKER_EXITED", "error": "fixture crash"})
                future = Future()
                future.set_result(
                    BridgeCallResult(
                        status="error",
                        request_id="req_" + "a" * 32,
                        attempts=2,
                        parser="v5.3.0",
                        error_code="E_WORKER_EXITED",
                        error="fixture crash twice",
                    )
                )
                return future

            def close(self) -> None:
                return None

        pools: list[FailingPool] = []

        def create_pool(*args, **kwargs):
            pool = FailingPool()
            pools.append(pool)
            return pool

        indexer = Cog3Indexer(
            self.manifest_path,
            self.eligibility_path,
            self.db_path,
            self.stubs_dir,
        )
        indexer._php_bin = "php"
        indexer._use_bridge = True
        with mock.patch.object(PHPBridgeWorkerPool, "create", side_effect=create_pool):
            first = indexer.run(incremental=False)
            second = indexer.run(incremental=True)

        self.assertEqual(first.bridge_status, "incomplete")
        self.assertEqual(second.bridge_status, "incomplete")
        self.assertEqual(first.bridge_quarantined_files, 2)
        self.assertEqual(second.bridge_quarantined_files, 2)
        self.assertEqual(pools[1].requests_total, 0)
        receipts = [
            json.loads(line)
            for line in Path(second.bridge_receipt_path).read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual([receipt["status"] for receipt in receipts], ["quarantined", "quarantined"])
        self.assertTrue(verify_receipt_chain(receipts))
        with CodeGraphDB(self.db_path) as db:
            quarantine = json.loads(db.get_index_metadata("php_bridge_crash_counts_v1"))
        self.assertEqual(quarantine["fingerprint"], first.cache_fingerprint)
        self.assertEqual(len(quarantine["counts"]), 2)
        self.assertTrue(all(count >= 2 for count in quarantine["counts"].values()))

    def test_include_edge_symlink_escape_is_not_marked_resolved(self) -> None:
        root = self.root / "symlink-case"
        plugin = root / "plugin"
        plugin.mkdir(parents=True)
        outside = root / "outside"
        outside.mkdir()
        (outside / "outside.php").write_text("<?php\n", encoding="utf-8")
        links = plugin / "links"
        try:
            links.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"Directory symlink creation is unavailable: {exc}")
        (plugin / "plugin.php").write_text(
            "<?php\nrequire __DIR__ . '/links/outside.php';\n",
            encoding="utf-8",
        )
        manifest = root / "manifest.json"
        manifest.write_text(
            json.dumps({
                "plugin": {"slug": "symlink-fixture", "version": "1.0.0"},
                "zip_sha256": "b" * 64,
                "workspace_root": str(plugin),
                "included_php_files": ["plugin.php"],
            }),
            encoding="utf-8",
        )
        eligibility = root / "eligibility.json"
        eligibility.write_text(json.dumps({"eligible_classes": []}), encoding="utf-8")

        result = Cog3Indexer(
            manifest,
            eligibility,
            root / "graph.db",
            root / "stubs",
        ).run()
        if result.bridge_requests == 0:
            self.skipTest("PHP bridge did not process the include fixture.")

        connection = sqlite3.connect(root / "graph.db")
        try:
            include = connection.execute(
                "SELECT resolution_status, target_path, is_dynamic_unresolved FROM include_edges"
            ).fetchone()
        finally:
            connection.close()
        self.assertEqual(include[0], "unsafe_or_out_of_root")
        self.assertEqual(include[1], "")
        self.assertEqual(include[2], 1)

    def test_incremental_content_and_ast_hash_skip(self) -> None:
        indexer = Cog3Indexer(
            self.manifest_path,
            self.eligibility_path,
            self.db_path,
            self.stubs_dir,
        )
        first = indexer.run(incremental=True)
        self.assertEqual(first.files_indexed, 2)
        self.assertTrue(first.cache_invalidated)
        self.assertEqual(first.cache_invalidation_reason, "fingerprint_missing_full_reindex")
        self.assertIn("gate_logic_sha256", first.cache_fingerprint_components)
        self.assertIn("wp_stub_contract_sha256", first.cache_fingerprint_components)

        # No changes -> both skipped via content_hash
        second = indexer.run(incremental=True)
        self.assertEqual(second.files_indexed, 0)
        self.assertEqual(second.files_skipped_content, 2)
        self.assertFalse(second.cache_invalidated)
        self.assertEqual(second.cache_fingerprint, first.cache_fingerprint)

        # Comment-only change in callbacks.php -> skipped via ast_hash
        cb_path = self.plugin_dir / "callbacks.php"
        cb_path.write_text(CALLBACKS_PHP + "\n// harmless comment update\n", encoding="utf-8")
        third = indexer.run(incremental=True)
        self.assertEqual(third.files_indexed, 0)
        self.assertEqual(third.files_skipped_content, 1)
        self.assertEqual(third.files_skipped_ast, 1)

        # Semantic change in callbacks.php -> only callbacks.php re-indexed
        cb_path.write_text(
            CALLBACKS_PHP + "\nfunction sample_extra_cb() { return 'ok'; }\n",
            encoding="utf-8",
        )
        fourth = indexer.run(incremental=True)
        self.assertEqual(fourth.files_indexed, 1)
        self.assertEqual(fourth.files_skipped_content, 1)

        eligibility = json.loads(self.eligibility_path.read_text(encoding="utf-8"))
        eligibility["role_mask"]["SamplePlugin\\HelperTrait::clean_input"] = "helper"
        self.eligibility_path.write_text(json.dumps(eligibility), encoding="utf-8")
        fifth = indexer.run(incremental=True)
        self.assertTrue(fifth.cache_invalidated)
        self.assertEqual(fifth.cache_invalidation_reason, "analysis_fingerprint_changed_full_reindex")
        self.assertEqual(fifth.files_indexed, 2)
        with CodeGraphDB.open_readonly(self.db_path) as db:
            self.assertIsNotNone(db.get_symbol("sample_extra_cb"))

    def test_semantic_facts_cover_wordpress_sources_sinks_storage_and_transforms(self) -> None:
        semantic_php = r"""<?php
class UploadPayload {
    public function __unserialize($data) { $this->value = $data['value']; }
}

function import_payload($request, $wpdb, $filesystem, $archive) {
    $files = $request->get_file_params();
    $payload = get_option('import_payload');
    update_option('import_payload', $payload);
    $encoded = base64_encode($payload);
    $decoded = base64_decode($encoded);
    $object = unserialize($payload, ['allowed_classes' => false]);
    $archive->extractTo($destination);
    $filesystem->put_contents($path, $decoded);
    add_filter('upload_mimes', 'custom_upload_mimes');
}
"""
        semantic_path = self.plugin_dir / "semantic.php"
        semantic_path.write_text(semantic_php, encoding="utf-8")
        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        manifest["included_php_files"].append("semantic.php")
        self.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

        indexer = Cog3Indexer(
            self.manifest_path,
            self.eligibility_path,
            self.db_path,
            self.stubs_dir,
            prefer_php_bridge=False,
        )
        result = indexer.run(incremental=False)
        self.assertGreater(result.semantic_facts_count, 0)

        with CodeGraphDB.open_readonly(self.db_path) as db:
            facts = db.list_semantic_facts(file_id=int(db.get_file_row("semantic.php")["id"]))
            fact_types = {str(fact["fact_type"]) for fact in facts}
            self.assertTrue(
                {
                    "request_source",
                    "security_sink",
                    "storage_read",
                    "storage_write",
                    "reversible_transform_call",
                    "reversible_transform_assignment",
                    "deserialization_options",
                    "archive_extraction_sink",
                    "filesystem_write_sink",
                    "upload_hook_filter",
                    "deserialization_magic_method",
                }.issubset(fact_types),
                sorted(fact_types),
            )
            for fact in facts:
                evidence = json.loads(fact["evidence_json"])
                self.assertEqual(evidence["authority"], "candidate_only")
                self.assertTrue(fact["source_hash"])

            options_facts = [fact for fact in facts if fact["fact_type"] == "deserialization_options"]
            self.assertEqual(options_facts[0]["object"], "allowed_classes_false_present")
            self.assertFalse(json.loads(options_facts[0]["evidence_json"])["class_allowlist_is_sufficient_safety_proof"])

        with CodeGraphDB.open_readonly(self.db_path) as ro:
            with self.assertRaises(sqlite3.OperationalError):
                ro.conn.execute("DELETE FROM files")

    def test_stubs_are_deterministic_and_valid_php_header(self) -> None:
        indexer = Cog3Indexer(
            self.manifest_path,
            self.eligibility_path,
            self.db_path,
            self.stubs_dir,
        )
        indexer.run()
        manifest_file = self.stubs_dir / "stubs_manifest.json"
        self.assertTrue(manifest_file.is_file())
        data = json.loads(manifest_file.read_text(encoding="utf-8"))
        self.assertGreaterEqual(data["stub_count"], 9)

        stub_files = sorted(self.stubs_dir.glob("entry_*.php"))
        self.assertEqual(len(stub_files), data["stub_count"])
        contents = "\n".join(p.read_text(encoding="utf-8") for p in stub_files)
        self.assertIn("WP_REST_Request", contents)
        self.assertIn("$_POST", contents)
        self.assertIn("$_GET", contents)
        for p in stub_files:
            text = p.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("<?php\n"))

    def test_cli_entrypoint_end_to_end(self) -> None:
        cli_db = self.root / "cli_graph.db"
        cli_stubs = self.root / "cli_stubs"
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "cog3_graph",
                "--manifest",
                str(self.manifest_path),
                "--eligibility",
                str(self.eligibility_path),
                "--db",
                str(cli_db),
                "--stubs-dir",
                str(cli_stubs),
                "--incremental",
            ],
            cwd=str(PKG_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["plugin_slug"], "sample-plugin")
        self.assertEqual(summary["files_indexed"], 2)
        self.assertTrue(cli_db.is_file())
        self.assertTrue((cli_stubs / "stubs_manifest.json").is_file())


if __name__ == "__main__":
    unittest.main()
