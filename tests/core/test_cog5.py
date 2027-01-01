"""Comprehensive unit and end-to-end tests for cog5_agent."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from cog5_agent import (
    DISPROOF_CHECKS,
    GENESIS_HASH,
    CitationError,
    Cog5Loop,
    Cog5Primitives,
    DeterministicMockAdapter,
    RetryExecutor,
    SchemaValidationError,
    TokenBudgetTracker,
    connect_db,
    format_contracts_digest,
    init_db,
    load_wp_helper_contracts,
    verify_receipt_chain,
)
from cog5_agent.db import sha256_file
from cog5_agent.real_adapter import TriageReviewRequired


def _seed_workspace_and_db(root: Path) -> tuple[Path, Path]:
    """Create a realistic miniature WordPress plugin workspace and 7-table code_graph.db."""
    plugin_dir = root / "plugin"
    includes = plugin_dir / "includes"
    includes.mkdir(parents=True)

    # Base controller with a custom admin guard and a custom nonce-only helper
    base_php = """<?php
// Base controller comment
class BaseController {
    public function require_admin() {
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( 'Forbidden' );
        }
    }

    public function verify_nonce_only() {
        check_ajax_referer( 'demo_nonce', 'nonce' );
    }
}
"""
    (includes / "class-base.php").write_text(base_php, encoding="utf-8")

    # Export controller with 3 paths:
    # 1) Unauth SQLi survivor (raw $_GET['sort'] -> $wpdb->query)
    # 2) Disproved SQLi via absint()
    # 3) Disproved SQLi via $wpdb->prepare()
    # 4) Protected path calling require_admin()
    # 5) Nonce-only XSS survivor (nonce != authz)
    export_php = """<?php
class ExportController extends BaseController {
    public function __construct() {
        add_action( 'wp_ajax_nopriv_export_rows', array( $this, 'handle_export' ) );
    }

    /* Block comment explaining export */
    public function handle_export() {
        // Inline comment that should be stripped
        $sort = $_GET['sort'];
        $sql = "SELECT * FROM wp_items ORDER BY " . $sort;
        return $this->run_raw_sql( $sql );
    }

    public function handle_safe_int() {
        $id = absint( $_GET['id'] );
        return $this->run_raw_sql( "SELECT * FROM wp_items WHERE id = " . $id );
    }

    public function handle_prepared() {
        global $wpdb;
        $name = $_GET['name'];
        $sql = $wpdb->prepare( "SELECT * FROM wp_items WHERE name = %s", $name );
        return $wpdb->query( $sql );
    }

    public function handle_admin_only() {
        $this->require_admin();
        $sql = "SELECT * FROM wp_audit WHERE col = " . $_GET['col'];
        return $this->run_raw_sql( $sql );
    }

    public function handle_nonce_echo() {
        $this->verify_nonce_only();
        echo $_POST['note'];
    }

    public function run_raw_sql( $sql ) {
        global $wpdb;
        return $wpdb->query( $sql );
    }
}
"""
    (includes / "class-export.php").write_text(export_php, encoding="utf-8")

    base_hash = sha256_file(includes / "class-base.php")
    export_hash = sha256_file(includes / "class-export.php")

    db_path = root / "code_graph.db"
    conn = connect_db(db_path)
    init_db(conn)

    conn.execute(
        "INSERT INTO files (path, source_hash, role) VALUES (?, ?, ?)",
        ("includes/class-base.php", base_hash, "base_controller"),
    )
    conn.execute(
        "INSERT INTO files (path, source_hash, role) VALUES (?, ?, ?)",
        ("includes/class-export.php", export_hash, "plugin_source"),
    )

    conn.execute(
        "INSERT INTO call_edges (caller_fqname, callee_fqname, file, line) VALUES (?, ?, ?, ?)",
        ("ExportController::handle_admin_only", "BaseController::require_admin", "includes/class-export.php", 28),
    )
    conn.execute(
        "INSERT INTO call_edges (caller_fqname, callee_fqname, file, line) VALUES (?, ?, ?, ?)",
        ("ExportController::handle_nonce_echo", "BaseController::verify_nonce_only", "includes/class-export.php", 34),
    )

    candidates = [
        (
            "p_0001aa",
            "wp_ajax_nopriv_export_rows",
            "includes/class-export.php",
            10,
            json.dumps([]),
            "$wpdb->query",
            "includes/class-export.php",
            40,
            "sqli",
            "unauth",
            0.95,
            "OPEN",
            export_hash,
        ),
        (
            "p_0002bb",
            "wp_ajax_nopriv_safe_int",
            "includes/class-export.php",
            16,
            json.dumps([]),
            "$wpdb->query",
            "includes/class-export.php",
            40,
            "sqli",
            "unauth",
            0.80,
            "OPEN",
            export_hash,
        ),
        (
            "p_0003cc",
            "wp_ajax_nopriv_prepared",
            "includes/class-export.php",
            22,
            json.dumps([]),
            "$wpdb->query",
            "includes/class-export.php",
            24,
            "sqli",
            "unauth",
            0.70,
            "OPEN",
            export_hash,
        ),
        (
            "p_0004dd",
            "ExportController::handle_admin_only",
            "includes/class-export.php",
            28,
            json.dumps([{"file": "includes/class-base.php", "line": 4}]),
            "$wpdb->query",
            "includes/class-export.php",
            40,
            "sqli",
            "subscriber",
            0.60,
            "OPEN",
            export_hash,
        ),
        (
            "p_0005ee",
            "ExportController::handle_nonce_echo",
            "includes/class-export.php",
            34,
            json.dumps([]),
            "echo",
            "includes/class-export.php",
            35,
            "xss",
            "subscriber",
            0.88,
            "OPEN",
            export_hash,
        ),
    ]
    conn.executemany(
        """
        INSERT INTO candidate_paths (
            path_id, plugin_slug, plugin_version, entry_point, entry_file, entry_line,
            intermediate_nodes, sink_symbol, sink_file, sink_line,
            vuln_class, auth_context, rank_score, status, source_hash, annotations_json
        ) VALUES (?, 'demo-plugin', '1.2.0', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}')
        """,
        candidates,
    )
    conn.commit()
    conn.close()
    return plugin_dir, db_path


class Cog5TestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.plugin_dir, self.db_path = _seed_workspace_and_db(self.root)
        self.conn = connect_db(self.db_path)

    def tearDown(self) -> None:
        self.conn.close()
        self.tmp.cleanup()

    def test_query_surface_filtering_ranking_and_pagination(self) -> None:
        prims = Cog5Primitives(self.conn, self.plugin_dir)
        all_open = prims.query_surface({"status": "OPEN", "limit": 2, "offset": 0})
        self.assertEqual(all_open["total_matching"], 5)
        self.assertEqual(len(all_open["rows"]), 2)
        self.assertEqual(all_open["rows"][0]["path_id"], "p_0001aa")
        self.assertEqual(all_open["rows"][1]["path_id"], "p_0005ee")

        page2 = prims.query_surface({"status": "OPEN", "limit": 2, "offset": 2})
        self.assertEqual(page2["rows"][0]["path_id"], "p_0002bb")

        sqli_only = prims.query_surface(
            {"status": "OPEN", "vuln_class": "sqli", "auth_context": "unauth", "limit": 10, "offset": 0}
        )
        self.assertEqual(sqli_only["total_matching"], 3)
        self.assertTrue(all(r["vuln_class"] == "sqli" and r["auth_context"] == "unauth" for r in sqli_only["rows"]))

    def test_slice_path_comment_stripping_and_token_cap(self) -> None:
        prims = Cog5Primitives(self.conn, self.plugin_dir, slice_token_cap=120)
        sl = prims.slice_path("p_0001aa", context_lines=4)
        self.assertEqual(sl["path_id"], "p_0001aa")
        self.assertLessEqual(sl["token_count"], 120)
        self.assertEqual(sl["token_cap"], 120)
        joined_code = "\n".join(seg["code"] for seg in sl["segments"])
        self.assertNotIn("Inline comment that should be stripped", joined_code)
        self.assertNotIn("Block comment explaining export", joined_code)
        self.assertIn("$_GET['sort']", joined_code)
        # Sink-first ordering under the token cap (primitives.py): the sink
        # segment is kept ahead of context, so it leads the capped slice.
        self.assertEqual(sl["segments"][0]["role"], "sink")

    def test_slice_path_uses_verified_php_worker_backward_slice(self) -> None:
        source = self.plugin_dir / "includes" / "class-export.php"
        lines = source.read_text(encoding="utf-8").splitlines()
        source_line_number = next(index for index, line in enumerate(lines, start=1) if "$sort = $_GET['sort'];" in line)
        sink_line_number = next(index for index, line in enumerate(lines, start=1) if "return $wpdb->query( $sql );" in line)
        annotations = {
            "php_worker_evidence": {
                "authority": "candidate_only",
                "worker_version": "0.1.0",
                "backward_slice": {
                    "status": "complete",
                    "reason": None,
                    "lines": [
                        {
                            "file": "includes/class-export.php",
                            "line": source_line_number,
                            "source_line": lines[source_line_number - 1],
                            "role": "dependency",
                        },
                        {
                            "file": "includes/class-export.php",
                            "line": sink_line_number,
                            "source_line": lines[sink_line_number - 1],
                            "role": "sink",
                        },
                    ],
                },
            }
        }
        self.conn.execute(
            "UPDATE candidate_paths SET annotations_json = ? WHERE path_id = ?",
            (json.dumps(annotations), "p_0001aa"),
        )
        self.conn.commit()

        prims = Cog5Primitives(self.conn, self.plugin_dir, slice_token_cap=120)
        sliced = prims.slice_path("p_0001aa", context_lines=4)

        self.assertTrue(sliced["backward_slice"]["used"])
        self.assertEqual(sliced["backward_slice"]["status"], "complete")
        self.assertTrue(any(segment["role"] == "sink" for segment in sliced["segments"]))
        joined_code = "\n".join(segment["code"] for segment in sliced["segments"])
        self.assertIn("$_GET['sort']", joined_code)
        self.assertIn(sink_line_number, prims._active_slices["p_0001aa"]["includes/class-export.php"])

    def test_slice_path_rejects_tampered_php_worker_slice_citation(self) -> None:
        annotations = {
            "php_worker_evidence": {
                "authority": "candidate_only",
                "backward_slice": {
                    "status": "complete",
                    "reason": None,
                    "lines": [
                        {"file": "../outside.php", "line": 1, "source_line": "<?php", "role": "sink"}
                    ],
                },
            }
        }
        self.conn.execute(
            "UPDATE candidate_paths SET annotations_json = ? WHERE path_id = ?",
            (json.dumps(annotations), "p_0001aa"),
        )
        self.conn.commit()

        prims = Cog5Primitives(self.conn, self.plugin_dir)
        with self.assertRaises(CitationError):
            prims.slice_path("p_0001aa", context_lines=4)

    def test_register_symbol_propagates_to_open_paths(self) -> None:
        prims = Cog5Primitives(self.conn, self.plugin_dir)
        res = prims.register_symbol(
            fqname="BaseController::require_admin",
            role="guard",
            evidence_line={
                "file": "includes/class-base.php",
                "line": 5,
                "snippet": "if ( ! current_user_can( 'manage_options' ) ) {",
            },
            confidence=0.95,
        )
        self.assertTrue(res["persisted"])
        self.assertGreaterEqual(res["affected_open_paths"], 1)
        self.assertEqual(res["affected_open_paths"], res["auto_annotated_paths"])

        row = self.conn.execute(
            "SELECT annotations_json FROM candidate_paths WHERE path_id = 'p_0004dd'"
        ).fetchone()
        annotations = json.loads(row["annotations_json"])
        self.assertTrue(annotations.get("has_custom_guard"))
        self.assertIn("BaseController::require_admin", annotations.get("resolved_symbols", {}))

    def test_anti_hallucination_guard_rejects_bad_citations(self) -> None:
        prims = Cog5Primitives(self.conn, self.plugin_dir)
        prims.slice_path("p_0001aa", context_lines=4)

        disproof = {name: "failed_to_block" for name in DISPROOF_CHECKS}
        base_payload = {
            "path_id": "p_0001aa",
            "verdict": "SURVIVOR",
            "vuln_class": "sqli",
            "auth_context": "unauth",
            "confidence": 0.9,
            "disproof_checks": disproof,
            "citations": [
                {"file": "includes/class-export.php", "line": 10, "verbatim": "$sort = $_GET['NONEXISTENT'];"}
            ],
            "rationale": "Testing anti-hallucination snippet mismatch rejection.",
        }
        with self.assertRaises(CitationError):
            prims.emit_finding(base_payload)

        # Wrong line number
        wrong_line = dict(base_payload)
        wrong_line["citations"] = [
            {"file": "includes/class-export.php", "line": 999, "verbatim": "$sort = $_GET['sort'];"}
        ]
        with self.assertRaises(CitationError):
            prims.emit_finding(wrong_line)

        # Path traversal attempt
        traversal = dict(base_payload)
        traversal["citations"] = [
            {"file": "../secret.php", "line": 1, "verbatim": "secret"}
        ]
        with self.assertRaises(CitationError):
            prims.emit_finding(traversal)

    def test_emit_kill_receipt_hash_chain_continuity(self) -> None:
        prims = Cog5Primitives(self.conn, self.plugin_dir)
        prims.slice_path("p_0002bb", context_lines=3)
        prims.slice_path("p_0003cc", context_lines=3)

        k1 = prims.emit_kill(
            {
                "path_id": "p_0002bb",
                "verdict": "DISPROVED",
                "disproof_check": "strict_type_casts",
                "citation": {
                    "file": "includes/class-export.php",
                    "line": 16,
                    "verbatim": "$id = absint( $_GET['id'] );",
                },
                "rationale": "Input is strictly cast via absint() before query concatenation.",
            }
        )
        self.assertEqual(k1["prev_hash"], GENESIS_HASH)
        self.assertTrue(k1["receipt_hash"].startswith("sha256:"))

        k2 = prims.emit_kill(
            {
                "path_id": "p_0003cc",
                "verdict": "DISPROVED",
                "disproof_check": "helper_stub_contract",
                "citation": {
                    "file": "includes/class-export.php",
                    "line": 23,
                    "verbatim": "$wpdb->prepare(",
                },
                "rationale": "Query uses $wpdb->prepare() parameterized statement contract.",
            }
        )
        self.assertEqual(k2["prev_hash"], k1["receipt_hash"])

        ok, count, tip = verify_receipt_chain(self.conn)
        self.assertTrue(ok)
        self.assertEqual(count, 2)
        self.assertEqual(tip, k2["receipt_hash"])

    def test_end_to_end_three_step_loop_and_cli(self) -> None:
        contracts = load_wp_helper_contracts()
        self.assertIn("current_user_can", contracts["helpers"])
        self.assertIn("NONCE", format_contracts_digest(contracts).upper())

        tracker = TokenBudgetTracker(max_tokens=20000)
        prims = Cog5Primitives(self.conn, self.plugin_dir, budget_tracker=tracker)
        loop = Cog5Loop(primitives=prims, adapter=DeterministicMockAdapter())
        result = loop.run()

        self.assertGreaterEqual(result.symbols_registered, 2)
        self.assertEqual(result.paths_inspected, 5)
        self.assertEqual(result.survivors_count, 2)  # p_0001aa (sqli) and p_0005ee (nonce!=authz xss)
        self.assertEqual(result.disproved_count, 3)  # p_0002bb, p_0003cc, p_0004dd
        self.assertEqual(result.errors_count, 0)

        ok, count, _ = verify_receipt_chain(self.conn)
        self.assertTrue(ok)
        self.assertEqual(count, 3)

        # CLI dry-run smoke test on a fresh seeded DB
        cli_root = self.root / "cli_run"
        cli_root.mkdir()
        cli_plugin, cli_db = _seed_workspace_and_db(cli_root)
        out_jsonl = cli_root / "survivors.jsonl"
        repo_dir = Path(__file__).resolve().parents[2]

        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "cog5_agent",
                "--db",
                str(cli_db),
                "--workspace",
                str(cli_plugin),
                "--out",
                str(out_jsonl),
                "--max-tokens",
                "20000",
                "--triage-mode",
                "mock",
            ],
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
            check=True,
        )
        summary = json.loads(proc.stdout.strip())
        self.assertEqual(summary["survivors_count"], 2)
        self.assertEqual(summary["disproved_count"], 3)
        self.assertTrue(out_jsonl.exists())
        written = [json.loads(line) for line in out_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(written), 2)
        self.assertEqual({r["path_id"] for r in written}, {"p_0001aa", "p_0005ee"})

    def test_loop_triages_every_candidate_in_a_shared_sink_file(self) -> None:
        source_hash = sha256_file(self.plugin_dir / "includes" / "class-export.php")
        path_ids = ["p_a10001", "p_a10002", "p_a10003"]
        for offset, path_id in enumerate(path_ids):
            self.conn.execute(
                """
                INSERT INTO candidate_paths (
                    path_id, plugin_slug, plugin_version, entry_point, entry_file,
                    entry_line, intermediate_nodes, sink_symbol, sink_file, sink_line,
                    vuln_class, auth_context, rank_score, status, source_hash, annotations_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, '{}')
                """,
                (
                    path_id,
                    "test-plugin",
                    "1.0.0",
                    f"wp_ajax_nopriv_shared_{offset}",
                    "includes/class-export.php",
                    8,
                    "[]",
                    "ExportController::handle_export",
                    "includes/class-export.php",
                    10 + offset,
                    "sqli",
                    "unauth",
                    0.9 - offset * 0.1,
                    source_hash,
                ),
            )
        self.conn.commit()

        class ReviewEveryCandidate:
            def __init__(self) -> None:
                self.path_ids: list[str] = []

            def propose_symbols(self, helper_candidates):
                return []

            def triage_path(self, path_summary, slice_result):
                path_id = str(path_summary["path_id"])
                self.path_ids.append(path_id)
                raise TriageReviewRequired(path_id, "REVIEW", ["test keeps candidate open"])

        adapter = ReviewEveryCandidate()
        loop = Cog5Loop(
            primitives=Cog5Primitives(self.conn, self.plugin_dir),
            adapter=adapter,
            page_size=10,
        )
        queued_paths = loop.primitives.query_surface(
            {"status": "OPEN", "limit": 10, "offset": 0}
        )
        self.assertEqual(queued_paths["total_matching"], 8)
        self.assertEqual(len(queued_paths["rows"]), 8)
        loop.primitives.slice_path(path_ids[0], context_lines=12)
        result = loop.run()

        self.assertEqual(result.paths_inspected, 8, (result.to_summary_dict(), adapter.path_ids))
        self.assertEqual(result.review_count, 8)
        self.assertEqual(len(adapter.path_ids), 8)
        self.assertEqual(set(path_ids) & set(adapter.path_ids), set(path_ids))

    def test_parallel_triage_serializes_verdict_writes_and_does_not_hold_write_lock(self) -> None:
        source_hash = sha256_file(self.plugin_dir / "includes" / "class-export.php")
        path_ids = ["p_a20001", "p_a20002", "p_a20003"]
        for offset, path_id in enumerate(path_ids):
            self.conn.execute(
                """
                INSERT INTO candidate_paths (
                    path_id, plugin_slug, plugin_version, entry_point, entry_file,
                    entry_line, intermediate_nodes, sink_symbol, sink_file, sink_line,
                    vuln_class, auth_context, rank_score, status, source_hash, annotations_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 16, ?, ?, ?, 'OPEN', ?, '{}')
                """,
                (
                    path_id,
                    "test-plugin",
                    "1.0.0",
                    f"wp_ajax_nopriv_write_{offset}",
                    "includes/class-export.php",
                    15,
                    "[]",
                    "ExportController::handle_safe_int",
                    "includes/class-export.php",
                    "sqli",
                    "unauth",
                    0.9 - offset * 0.1,
                    source_hash,
                ),
            )
        self.conn.commit()
        db_path = Path(self.conn.execute("PRAGMA database_list").fetchone()[2])
        external_write_lock = threading.Lock()

        class ConcurrentVerdictAdapter:
            def propose_symbols(self, helper_candidates):
                return []

            def triage_path(self, path_summary, slice_result):
                with external_write_lock:
                    connection = sqlite3.connect(str(db_path), timeout=1.0)
                    try:
                        connection.execute("PRAGMA busy_timeout=1000;")
                        connection.execute(
                            "INSERT OR REPLACE INTO audit_meta(key, value) VALUES (?, ?)",
                            (f"during_triage_{path_summary['path_id']}", "external writer completed"),
                        )
                        connection.commit()
                    finally:
                        connection.close()
                path_id = str(path_summary["path_id"])
                if path_id not in path_ids:
                    raise TriageReviewRequired(path_id, "REVIEW", ["seed path remains open"])
                return {
                    "tool": "emit_kill",
                    "payload": {
                        "path_id": path_summary["path_id"],
                        "verdict": "DISPROVED",
                        "disproof_check": "strict_type_casts",
                        "citation": {
                            "file": "includes/class-export.php",
                            "line": 16,
                            "verbatim": "$id = absint( $_GET['id'] );",
                        },
                        "rationale": "The fixed regression adapter supplies a validated receipt.",
                    },
                }

        loop = Cog5Loop(
            primitives=Cog5Primitives(self.conn, self.plugin_dir),
            adapter=ConcurrentVerdictAdapter(),
            page_size=10,
        )
        result = loop.run()

        self.assertEqual(result.paths_inspected, 8)
        self.assertEqual(result.disproved_count, 3, (result.to_summary_dict(), result.error_records))
        self.assertEqual(result.errors_count, 0, result.error_records)
        self.assertEqual(result.review_count, 5)
        self.assertEqual(verify_receipt_chain(self.conn)[1], 3)
        receipt_paths = {
            str(row[0]) for row in self.conn.execute("SELECT path_id FROM receipts").fetchall()
        }
        self.assertTrue(set(path_ids).issubset(receipt_paths))

    def test_worker_connections_are_readonly_and_cursor_paging_is_stable(self) -> None:
        primitives = Cog5Primitives(self.conn, self.plugin_dir)
        self.assertEqual(self.conn.execute("PRAGMA busy_timeout").fetchone()[0], 5000)
        reader = primitives.open_readonly()
        try:
            self.assertEqual(reader.conn.execute("PRAGMA query_only").fetchone()[0], 1)
            with self.assertRaises(sqlite3.OperationalError):
                reader.conn.execute("UPDATE candidate_paths SET status = 'CLOSED'")
        finally:
            reader.conn.close()
        writer = primitives.open_writer()
        try:
            self.assertEqual(writer.conn.execute("PRAGMA busy_timeout").fetchone()[0], 5000)
            self.assertEqual(str(writer.conn.execute("PRAGMA journal_mode").fetchone()[0]).lower(), "wal")
        finally:
            writer.conn.close()

        first = primitives.query_surface({"status": "OPEN", "limit": 2, "offset": 0})
        last = first["rows"][-1]
        second = primitives.query_surface(
            {
                "status": "OPEN",
                "limit": 2,
                "offset": 0,
                "after_rank_score": last["rank_score"],
                "after_path_id": last["path_id"],
            }
        )
        first_ids = {row["path_id"] for row in first["rows"]}
        second_ids = {row["path_id"] for row in second["rows"]}
        self.assertEqual(len(first_ids), 2)
        self.assertTrue(second_ids)
        self.assertFalse(first_ids & second_ids)
        next_rank = float(second["rows"][0]["rank_score"])
        next_path_id = str(second["rows"][0]["path_id"])
        last_rank = float(last["rank_score"])
        last_path_id = str(last["path_id"])
        self.assertTrue(
            next_rank < last_rank or (next_rank == last_rank and next_path_id > last_path_id)
        )

    def test_retry_executor_and_schema_validation(self) -> None:
        executor = RetryExecutor(max_retries=2)
        calls = {"n": 0}

        def flaky(attempt: int) -> str:
            calls["n"] += 1
            if attempt < 2:
                raise SchemaValidationError("bad schema")
            return "ok"

        self.assertEqual(executor.run(flaky), "ok")
        self.assertEqual(calls["n"], 3)
        self.assertEqual(executor.retry_count, 2)


if __name__ == "__main__":
    unittest.main()
