"""Tests for feature-flag wiring of Wave 1 evidence modules."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from types import SimpleNamespace

from wp_audit_harness.evidence_wiring import wire_optional_evidence


def _clear_flags(monkeypatch) -> None:
    for env in (
        "WP_AUDIT_ACTOR_LATTICE_REGISTRATION_SOLVER",
        "WP_AUDIT_GUARD_DOMINANCE_PROVER",
        "WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE",
    ):
        monkeypatch.delenv(env, raising=False)


def test_wire_optional_evidence_off_does_nothing(tmp_path: Path, monkeypatch) -> None:
    _clear_flags(monkeypatch)
    summary = SimpleNamespace(artifacts={}, counts={}, plugin_slug="demo")
    wire_optional_evidence(out_dir=tmp_path / "out", workspace=tmp_path, summary=summary)
    assert summary.artifacts == {}
    assert summary.counts == {}


def test_wire_optional_evidence_builds_actor_guard_and_triage_artifacts(tmp_path: Path, monkeypatch) -> None:
    _clear_flags(monkeypatch)
    monkeypatch.setenv("WP_AUDIT_ACTOR_LATTICE_REGISTRATION_SOLVER", "1")
    monkeypatch.setenv("WP_AUDIT_GUARD_DOMINANCE_PROVER", "1")
    monkeypatch.setenv("WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE", "1")

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "main.php").write_text(
        "<?php\n"
        "/*\nPlugin Name: Wire Fixture\n*/\n"
        "add_action('wp_ajax_nopriv_wire', 'wire_handler');\n"
        "function wire_handler() {\n"
        "  if (!current_user_can('manage_options')) { return; }\n"
        "  update_option('wire_key', $_POST['value']);\n"
        "}\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    (out_dir / "cog6").mkdir(parents=True)
    survivor = {
        "candidate_id": "cand-wire-1",
        "file_path": "main.php",
        "line_start": 8,
        "sink_type": "update_option('wire_key', $_POST['value']);",
        "vulnerability_type": "arbitrary_options_update",
        "auth_context": "unknown",
    }
    (out_dir / "cog6" / "survivors.jsonl").write_text(json.dumps(survivor) + "\n", encoding="utf-8")

    summary = SimpleNamespace(artifacts={}, counts={}, plugin_slug="wire-fixture")
    wire_optional_evidence(out_dir=out_dir, workspace=workspace, summary=summary)

    assert Path(summary.artifacts["actor_lattice"]).is_file()
    assert summary.counts["actor_lattice_entries"] >= 1
    assert Path(summary.artifacts["guard_proofs"]).is_file()
    proofs = [json.loads(line) for line in Path(summary.artifacts["guard_proofs"]).read_text().splitlines() if line.strip()]
    assert proofs[0]["verdict"] == "dominating_guard"
    assert proofs[0]["sink_line"] == 8
    assert summary.counts["guard_proof_dominating"] == 1
    assert Path(summary.artifacts["triage_slices"]).is_file()
    assert summary.counts["triage_slices"] == 1
    assert summary.counts["triage_unknown_actor"] == 0
    slice_record = json.loads(Path(summary.artifacts["triage_slices"]).read_text().splitlines()[0])
    assert slice_record["actor"] == "anonymous"
    assert slice_record["sink_evidence"]["line"] == 8
    assert "update_option" in slice_record["sink_evidence"]["snippet"]


def test_pipeline_records_flags_and_actor_lattice(tmp_path: Path, monkeypatch) -> None:
    from wp_audit_harness.pipeline import PipelineConfig, run_pipeline

    _clear_flags(monkeypatch)
    monkeypatch.setenv("WP_AUDIT_ACTOR_LATTICE_REGISTRATION_SOLVER", "1")
    plugin_zip = tmp_path / "wired.1.0.0.zip"
    with zipfile.ZipFile(plugin_zip, "w") as archive:
        archive.writestr(
            "wired/main.php",
            "<?php\n/*\nPlugin Name: Wired\nVersion: 1.0.0\n*/\n"
            "add_action('wp_ajax_wired', 'wired_h');\n",
        )
    summary = run_pipeline(
        PipelineConfig(
            out_dir=tmp_path / "out",
            plugin_zip=plugin_zip,
            slug="wired",
            offline=True,
            stop_after="cog1",
            wpharness_home=tmp_path / "home",
        )
    )
    assert summary.counts.get("actor_lattice_entries") == 1
    manifest = json.loads(Path(summary.run_manifest_path).read_text(encoding="utf-8"))
    assert manifest["execution"]["actor_lattice_registration_solver"] is True
    # Item 2: the guard prover is default-on (opt out via env); the manifest records it.
    assert manifest["execution"]["guard_dominance_prover"] is True
    assert manifest["execution"]["active_learning_triage_slice"] is False


def test_wire_optional_evidence_builds_function_summaries(tmp_path: Path, monkeypatch) -> None:
    _clear_flags(monkeypatch)
    monkeypatch.setenv("WP_AUDIT_HOOK_MEDIATED_SUMMARIES", "1")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "main.php").write_text(
        "<?php\nfunction save() { update_option('k', $_POST['v']); }\n", encoding="utf-8"
    )
    summary = SimpleNamespace(artifacts={}, counts={}, plugin_slug="summary-fixture")
    wire_optional_evidence(out_dir=tmp_path / "out", workspace=workspace, summary=summary)
    assert Path(summary.artifacts["function_summaries"]).is_file()
    assert summary.counts["function_summaries"] == 1
    assert summary.counts["hook_edges"] == 0


def test_wire_optional_evidence_credits_caller_guard_via_summaries(tmp_path: Path, monkeypatch) -> None:
    _clear_flags(monkeypatch)
    monkeypatch.setenv("WP_AUDIT_GUARD_DOMINANCE_PROVER", "1")
    monkeypatch.setenv("WP_AUDIT_HOOK_MEDIATED_SUMMARIES", "1")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "main.php").write_text(
        "<?php\n"
        "add_action('wp_ajax_nopriv_x', 'handler');\n"
        "function handler() {\n"
        "  if (!current_user_can('manage_options')) { return; }\n"
        "  save_option();\n"
        "}\n"
        "function save_option() {\n"
        "  update_option('k', $_POST['v']);\n"
        "}\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    (out_dir / "cog6").mkdir(parents=True)
    survivor = {
        "candidate_id": "cand-caller-guard",
        "file_path": "main.php",
        "line_start": 8,
        "sink_type": "update_option('k', $_POST['v']);",
        "vulnerability_type": "arbitrary_options_update",
        "auth_context": "unknown",
    }
    (out_dir / "cog6" / "survivors.jsonl").write_text(json.dumps(survivor) + "\n", encoding="utf-8")
    summary = SimpleNamespace(artifacts={}, counts={}, plugin_slug="caller-guard")
    wire_optional_evidence(out_dir=out_dir, workspace=workspace, summary=summary)
    proofs = [json.loads(line) for line in Path(summary.artifacts["guard_proofs"]).read_text().splitlines() if line.strip()]
    assert proofs[0]["verdict"] == "dominating_guard"
    assert proofs[0].get("caller_guard_proof") is True
    assert any(g.get("via_caller") == "handler" for g in proofs[0]["dominating_guards"])


def test_actor_inference_follows_helper_callers_through_summaries(tmp_path: Path, monkeypatch) -> None:
    _clear_flags(monkeypatch)
    monkeypatch.setenv("WP_AUDIT_ACTOR_LATTICE_REGISTRATION_SOLVER", "1")
    monkeypatch.setenv("WP_AUDIT_HOOK_MEDIATED_SUMMARIES", "1")
    monkeypatch.setenv("WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE", "1")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "main.php").write_text(
        "<?php\n"
        "add_action('wp_ajax_nopriv_x', 'entry_handler');\n"
        "function entry_handler() { helper_run(); }\n"
        "function helper_run() { update_option('k', $_POST['v']); }\n"
        "\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    (out_dir / "cog6").mkdir(parents=True)
    survivor = {
        "candidate_id": "cand-helper-actor",
        "file_path": "main.php",
        "line_start": 4,
        "sink_type": "update_option('k', $_POST['v']);",
        "vulnerability_type": "arbitrary_options_update",
        "auth_context": "unknown",
    }
    (out_dir / "cog6" / "survivors.jsonl").write_text(json.dumps(survivor) + "\n", encoding="utf-8")
    summary = SimpleNamespace(artifacts={}, counts={}, plugin_slug="helper-actor")
    wire_optional_evidence(out_dir=out_dir, workspace=workspace, summary=summary)
    slice_record = json.loads(Path(summary.artifacts["triage_slices"]).read_text().splitlines()[0])
    assert slice_record["actor"] == "anonymous"
    assert slice_record["entrypoint_evidence"]["resolution_path"][0] == "entry_handler"
    assert slice_record["sink_evidence"]["line"] == 4
    assert "update_option" in slice_record["sink_evidence"]["snippet"]


def test_wire_optional_evidence_builds_nonce_graph(tmp_path: Path, monkeypatch) -> None:
    _clear_flags(monkeypatch)
    monkeypatch.setenv("WP_AUDIT_NONCE_EXPOSURE_GRAPH", "1")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "main.php").write_text(
        "<?php\n"
        "add_shortcode('eg', 'eg_cb');\n"
        "function eg_cb() { echo wp_create_nonce('eg_act'); }\n"
        "function eg_check() { wp_verify_nonce($_POST['n'], 'eg_act'); }\n",
        encoding="utf-8",
    )
    summary = SimpleNamespace(artifacts={}, counts={}, plugin_slug="nonce-fixture")
    wire_optional_evidence(out_dir=tmp_path / "out", workspace=workspace, summary=summary)
    assert Path(summary.artifacts["nonce_graph"]).is_file()
    assert summary.counts["nonce_mints"] == 1
    assert summary.counts["nonce_verifies"] == 1
    assert summary.counts["nonce_pairs"] == 1
    assert summary.counts["nonce_exposed_pairs"] == 1


def test_wire_optional_evidence_builds_mass_assignment_report(tmp_path: Path, monkeypatch) -> None:
    _clear_flags(monkeypatch)
    monkeypatch.setenv("WP_AUDIT_MASS_ASSIGNMENT_KEY_CONTROL", "1")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "main.php").write_text(
        "<?php\nforeacH = 0;\n", encoding="utf-8"
    )
    (workspace / "main.php").write_text(
        "<?php\nwp_update_user($_POST);\n", encoding="utf-8"
    )
    summary = SimpleNamespace(artifacts={}, counts={}, plugin_slug="mass-fixture")
    wire_optional_evidence(out_dir=tmp_path / "out", workspace=workspace, summary=summary)
    assert Path(summary.artifacts["mass_assignment"]).is_file()
    assert summary.counts["mass_assignment_candidates"] == 1
    assert summary.counts["mass_assignment_dangerous_keys"] == 1
