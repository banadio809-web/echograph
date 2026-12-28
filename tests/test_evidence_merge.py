"""Tests for the M1 shared evidence merge layer."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from wp_audit_harness.evidence_merge import (
    attach_evidence,
    merge_candidate_evidence,
    merge_slices_with_artifacts,
    summarize_evidence,
    validate_candidate_evidence,
)
from wp_audit_harness.evidence_wiring import wire_optional_evidence


def test_merge_candidate_evidence_is_deterministic_and_validates() -> None:
    entries = [
        ("guard", {"record_type": "guard_proof", "verdict": "dominating_guard", "decision": "kill", "receipt": "r1"}),
        ("file_model", {"record_type": "file_candidate", "verdict": "unknown", "unknown_reason": "missing_source", "receipt": "r2"}),
    ]
    first = merge_candidate_evidence("cand-1", entries)
    second = merge_candidate_evidence("cand-1", list(reversed(entries)))
    assert first == second
    validate_candidate_evidence(first)
    assert first["summary"]["kill"] == 1
    assert first["summary"]["unknown"] == 1
    assert first["summary"]["total"] == 2


def test_attach_evidence_refreshes_receipt() -> None:
    base = {"schema_version": "1.0.0", "candidate_id": "c1", "receipt": "old"}
    evidence = merge_candidate_evidence("c1", [("guard", {"verdict": "unknown", "record_type": "test"})])
    updated = attach_evidence(base, evidence)
    assert updated["receipt"] != "old"
    assert updated["evidence"]["summary"]["unknown"] == 1


def test_merge_slices_with_artifacts_groups_candidate_records(tmp_path: Path) -> None:
    out = tmp_path / "out"
    (out / "cog5").mkdir(parents=True)
    (out / "cog4").mkdir(parents=True)
    (out / "cog5" / "guard_proofs.jsonl").write_text(
        json.dumps({"candidate_id": "c1", "record_type": "guard_proof", "verdict": "dominating_guard", "decision": "kill", "receipt": "r1"}) + "\n",
        encoding="utf-8",
    )
    (out / "cog4" / "file_model.jsonl").write_text(
        json.dumps({"candidate_id": "c1", "record_type": "file_candidate", "verdict": "unknown", "receipt": "r2"}) + "\n",
        encoding="utf-8",
    )
    slices = [{"candidate_id": "c1", "receipt": "old"}, {"candidate_id": "c2", "receipt": "old2"}]
    merged = merge_slices_with_artifacts(out, slices)
    assert merged[0]["evidence"]["summary"]["total"] == 2
    assert merged[0]["evidence"]["summary"]["kill"] == 1
    assert "evidence" not in merged[1]
    assert summarize_evidence(merged)["candidates"] == 1


def test_wiring_attaches_guard_evidence_bundle(tmp_path: Path, monkeypatch) -> None:
    for env in (
        "WP_AUDIT_ACTOR_LATTICE_REGISTRATION_SOLVER",
        "WP_AUDIT_GUARD_DOMINANCE_PROVER",
        "WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE",
        "WP_AUDIT_HOOK_MEDIATED_SUMMARIES",
    ):
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setenv("WP_AUDIT_GUARD_DOMINANCE_PROVER", "1")
    monkeypatch.setenv("WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE", "1")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "main.php").write_text(
        "<?php\n"
        "add_action('wp_ajax_nopriv_wire', 'wire_handler');\n"
        "function wire_handler() {\n"
        "  if (!current_user_can('manage_options')) { return; }\n"
        "  update_option('wire_key', $_POST['value']);\n"
        "}\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    (out_dir / "cog6").mkdir(parents=True)
    (out_dir / "cog6" / "survivors.jsonl").write_text(
        json.dumps({
            "candidate_id": "cand-wire-merge",
            "file_path": "main.php",
            "line_start": 5,
            "sink_type": "update_option('wire_key', $_POST['value']);",
            "vulnerability_type": "arbitrary_options_update",
            "auth_context": "unknown",
        }) + "\n",
        encoding="utf-8",
    )
    summary = SimpleNamespace(artifacts={}, counts={}, plugin_slug="wire-merge")
    wire_optional_evidence(out_dir=out_dir, workspace=workspace, summary=summary)
    assert summary.counts["evidence_merge_candidates"] == 1
    assert summary.counts["evidence_merge_kills"] == 1
    assert Path(summary.artifacts["evidence_bundle"]).is_file()
    slice_record = json.loads(Path(summary.artifacts["triage_slices"]).read_text().splitlines()[0])
    assert slice_record["evidence"]["summary"]["kill"] == 1
    assert any(e["module"] == "cog5/guard_proofs" for e in slice_record["evidence"]["entries"])


def test_wiring_writes_candidate_detector_artifacts_and_merges_them(tmp_path: Path, monkeypatch) -> None:
    for env in (
        "WP_AUDIT_ACTOR_LATTICE_REGISTRATION_SOLVER",
        "WP_AUDIT_GUARD_DOMINANCE_PROVER",
        "WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE",
        "WP_AUDIT_HOOK_MEDIATED_SUMMARIES",
    ):
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setenv("WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE", "1")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "main.php").write_text(
        "<?php\n"
        "function run_sql() {\n"
        "  global $wpdb;\n"
        "  $wpdb->query(\"SELECT * FROM wp_posts WHERE ID = \" . $_GET['id']);\n"
        "  update_option('feature_flag', $_POST['v']);\n"
        "}\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    (out_dir / "cog6").mkdir(parents=True)
    (out_dir / "cog6" / "survivors.jsonl").write_text(
        json.dumps({
            "candidate_id": "cand-sql-1",
            "file_path": "main.php",
            "line_start": 4,
            "sink_type": "$wpdb->query(\"SELECT * FROM wp_posts WHERE ID = \" . $_GET['id']);",
            "vulnerability_type": "sql_injection",
            "auth_context": "unknown",
        }) + "\n",
        encoding="utf-8",
    )
    summary = SimpleNamespace(artifacts={}, counts={}, plugin_slug="sql-fixture")
    wire_optional_evidence(out_dir=out_dir, workspace=workspace, summary=summary)
    assert summary.counts["sql_context_records"] >= 1
    assert summary.counts["value_domain_records"] >= 1
    slice_record = json.loads(Path(summary.artifacts["triage_slices"]).read_text().splitlines()[0])
    modules = {entry["module"] for entry in slice_record["evidence"]["entries"]}
    assert "cog4/sql_context" in modules
    assert "cog4/value_domain" in modules


def test_wiring_emits_type_juggling_and_closure_artifacts(tmp_path: Path, monkeypatch) -> None:
    for env in (
        "WP_AUDIT_ACTOR_LATTICE_REGISTRATION_SOLVER",
        "WP_AUDIT_GUARD_DOMINANCE_PROVER",
        "WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE",
        "WP_AUDIT_HOOK_MEDIATED_SUMMARIES",
    ):
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setenv("WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE", "1")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "auth.php").write_text(
        "<?php\n"
        "function check_token() {\n"
        "  if ($_POST['token'] == get_option('api_token')) { return true; }\n"
        "  return false;\n"
        "}\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    (out_dir / "cog6").mkdir(parents=True)
    (out_dir / "cog6" / "survivors.jsonl").write_text(
        json.dumps({
            "candidate_id": "cand-juggle-1",
            "file_path": "auth.php",
            "line_start": 3,
            "sink_type": "if ($_POST['token'] == get_option('api_token'))",
            "vulnerability_type": "auth_bypass",
            "auth_context": "unknown",
        }) + "\n",
        encoding="utf-8",
    )
    summary = SimpleNamespace(artifacts={}, counts={}, plugin_slug="juggle-fixture")
    wire_optional_evidence(out_dir=out_dir, workspace=workspace, summary=summary)
    assert summary.counts["type_juggling_records"] >= 1
    assert summary.counts["closure_records"] >= 1
    slice_record = json.loads(Path(summary.artifacts["triage_slices"]).read_text().splitlines()[0])
    modules = {entry["module"] for entry in slice_record["evidence"]["entries"]}
    assert "cog4/type_juggling" in modules
    assert "cog5/closure" in modules


def test_wiring_emits_sibling_and_variant_artifacts(tmp_path: Path, monkeypatch) -> None:
    for env in (
        "WP_AUDIT_ACTOR_LATTICE_REGISTRATION_SOLVER",
        "WP_AUDIT_GUARD_DOMINANCE_PROVER",
        "WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE",
        "WP_AUDIT_HOOK_MEDIATED_SUMMARIES",
    ):
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setenv("WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE", "1")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "handlers.php").write_text(
        "<?php\n"
        "function ajax_update_post() {\n"
        "  if (!current_user_can('edit_posts')) { return; }\n"
        "  update_option('x', $_POST['x']);\n"
        "}\n"
        "function rest_update_post() {\n"
        "  update_option('x', $_POST['x']);\n"
        "}\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    (out_dir / "cog6").mkdir(parents=True)
    (out_dir / "cog6" / "survivors.jsonl").write_text(
        json.dumps({
            "candidate_id": "cand-rest-1",
            "file_path": "handlers.php",
            "line_start": 7,
            "sink_type": "update_option('x', $_POST['x']);",
            "vulnerability_type": "arbitrary_options_update",
            "auth_context": "unknown",
        }) + "\n",
        encoding="utf-8",
    )
    summary = SimpleNamespace(artifacts={}, counts={}, plugin_slug="sibling-fixture")
    wire_optional_evidence(out_dir=out_dir, workspace=workspace, summary=summary)
    assert summary.counts["sibling_diff_records"] >= 1
    assert summary.counts["variant_miner_records"] >= 1
    slice_record = json.loads(Path(summary.artifacts["triage_slices"]).read_text().splitlines()[0])
    modules = {entry["module"] for entry in slice_record["evidence"]["entries"]}
    assert "cog5/sibling_diff" in modules
