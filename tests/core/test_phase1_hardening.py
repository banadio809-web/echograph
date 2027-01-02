"""Regression tests for failures found in the 50-plugin phase-1 run."""

from __future__ import annotations

from pathlib import Path

from cog1_intake.canonicalizer import resolve_canonical_plugin
from cog3_graph.db import CodeGraphDB


def test_text_domain_with_uppercase_or_underscore_is_normalized(tmp_path: Path) -> None:
    root = tmp_path / "extract" / "plugin"
    root.mkdir(parents=True)
    (root / "main.php").write_text(
        "<?php\n"
        "/*\n"
        "Plugin Name: Weird Domain\n"
        "Version: 1.0.0\n"
        "Text Domain: WCDFE_translation\n"
        "*/\n",
        encoding="utf-8",
    )
    slug, _candidate, warnings = resolve_canonical_plugin(root, requested_slug=None, expected_version=None)
    assert slug == "wcdfe-translation"
    assert warnings == []


def test_duplicate_entrypoint_rows_get_distinct_stable_ids(tmp_path: Path) -> None:
    db_path = tmp_path / "graph.sqlite3"
    with CodeGraphDB(db_path) as graph:
        graph.record_run_manifest({
            "run_id": "run-1", "artifact_id": b"1" * 16, "artifact_sha256": "1" * 64,
            "artifact_size_bytes": 1, "slug": "demo", "version": "1.0.0",
            "created_at": "2026-01-01T00:00:00Z",
        })
        file_id = graph.upsert_file("main.php", "hash", "hash")
        symbol_id = graph.upsert_symbol(
            file_id=file_id,
            fqname="handler",
            sym_type="function",
            start_line=1,
            end_line=3,
            ast_hash="hash",
            confidence=0.9,
        )
        graph.upsert_entry_point("ajax", "wp_ajax_a", symbol_id, "subscriber", None, "source-a")
        graph.upsert_entry_point("ajax", "wp_ajax_b", symbol_id, "subscriber", None, "source-b")
        # Distinct hook names both point at the same callback; also force a
        # duplicate registration shape with different source hashes.
        graph.conn.execute(
            "INSERT INTO entry_points(hook_type, hook_name, callback_symbol_id, auth_context, "
            "permission_callback, source_hash) VALUES (?, ?, ?, ?, ?, ?)",
            ("ajax", "wp_ajax_a", symbol_id, "subscriber", None, "source-c"),
        )
        counts = graph.sync_stable_entity_ids("run-1", b"1" * 16)
        assert counts["entry_points"] == 3
        rows = graph.conn.execute(
            "SELECT stable_id FROM entry_points ORDER BY id"
        ).fetchall()
        stable_ids = [bytes(row[0]) for row in rows]
        assert len(set(stable_ids)) == 3


def test_stable_id_sync_handles_same_hook_same_callback_duplicate(tmp_path: Path) -> None:
    db_path = tmp_path / "graph.sqlite3"
    with CodeGraphDB(db_path) as graph:
        graph.record_run_manifest({
            "run_id": "run-1", "artifact_id": b"1" * 16, "artifact_sha256": "1" * 64,
            "artifact_size_bytes": 1, "slug": "demo", "version": "1.0.0",
            "created_at": "2026-01-01T00:00:00Z",
        })
        file_id = graph.upsert_file("main.php", "hash", "hash")
        symbol_id = graph.upsert_symbol(
            file_id=file_id, fqname="handler", sym_type="function",
            start_line=1, end_line=3, ast_hash="hash", confidence=0.9,
        )
        for source in ("src-1", "src-2"):
            graph.conn.execute(
                "INSERT INTO entry_points(hook_type, hook_name, callback_symbol_id, auth_context, "
                "permission_callback, source_hash) VALUES (?, ?, ?, ?, ?, ?)",
                ("ajax", "wp_ajax_same", symbol_id, "subscriber", None, source),
            )
        counts = graph.sync_stable_entity_ids("run-1", b"1" * 16)
        assert counts["entry_points"] == 2
        ids = [bytes(r[0]) for r in graph.conn.execute("SELECT stable_id FROM entry_points").fetchall()]
        assert ids[0] != ids[1]
