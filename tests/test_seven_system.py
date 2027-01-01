"""Tests for Cog 7: seven-system graph contract, adapters, obligations, closure, scanner bridge."""

from __future__ import annotations

import json

import pytest

from cog7_seven.adapters import (
    corpus_fingerprint,
    crawler_observations,
    runtime_state,
    snapshot_diff,
    static_handler_inventory,
)
from cog7_seven.closure import close_from_lab_results
from cog7_seven.contract import build_graph, parse_graph, seal, unseal
from cog7_seven.obligations import ObligationSpec, obligation_candidate, obligation_status
from cog7_seven.scanner_bridge import (
    bindings_for_lab,
    findings_to_candidates,
    obligations_for_candidates,
)


def test_graph_contract_is_deterministic_and_sealed():
    nodes = []
    edges = []
    bundle = build_graph(nodes, edges)
    assert unseal(bundle)
    again = build_graph([], [])
    assert bundle == again


def test_static_handler_inventory_builds_edges_and_flags_guards():
    result = static_handler_inventory([{
        "plugin_slug": "demo",
        "plugin_version": "1.0.0",
        "actor": "anonymous",
        "entrypoint": {"kind": "rest", "id": "demo/v1/update", "file": "a.php", "line": 10},
        "sink": {"name": "update_option", "file": "a.php", "line": 20},
        "guard_analysis": {"caps_dominating": [], "nonce_dominating": False},
    }])
    assert result.counts["nodes"] >= 4
    assert result.counts["edges"] >= 3
    assert result.status == "ok"
    assert any("unprivileged actor" in r for r in result.unknown_reasons)


def test_snapshot_diff_and_corpus_fingerprint_are_deterministic():
    diff_records = [{
        "plugin_slug": "p", "vulnerable_version": "1.0", "patched_version": "1.1",
        "changed_files": ["a.php"], "security_relevant": True,
    }]
    first = snapshot_diff(diff_records)
    second = snapshot_diff(list(reversed(diff_records)))
    assert first.graph == second.graph

    fp_records = [
        {"plugin_slug": "p", "plugin_version": "1.0", "file_path": "lib.php",
         "content_sha256": "abc123", "component": "freemius"},
        {"plugin_slug": "q", "plugin_version": "2.0", "file_path": "vendor/lib.php",
         "content_sha256": "abc123", "component": "freemius"},
    ]
    fp = corpus_fingerprint(fp_records)
    assert fp.counts["nodes"] >= 4
    assert any(e["relation"] == "shares_component" for e in fp.graph["edges"])


def test_crawler_and_runtime_state_adapters_record_sources():
    crawl = crawler_observations([{
        "plugin_slug": "p", "plugin_version": "1.0", "role": "subscriber",
        "endpoint": {"kind": "ajax", "id": "demo_action"},
        "nonce_present": True, "observable": "form", "source": "playwright",
    }])
    assert crawl.counts["nodes"] >= 3
    assert crawl.graph["edges"]

    state = runtime_state([{
        "plugin_slug": "p", "plugin_version": "1.0",
        "state_key": "woo_enabled", "state_value": "yes",
        "gating_code": "includes/woocommerce.php",
    }])
    assert state.counts["nodes"] >= 2
    assert any(e["relation"] == "guards" for e in state.graph["edges"])


def test_obligation_stays_candidate_without_verification():
    spec = ObligationSpec(
        obligation_id="obl-1", kind="authorization",
        subject_refs=("p", "1.0", "{}", "{}", "{}"),
        requirement="admin must authorize update_option",
        signal="scanner_finding",
    )
    record = obligation_candidate(spec)
    assert record["status"] == "candidate_signal"
    assert record["signal_level"] == "candidate"
    assert obligation_status(record) == "candidate_signal"
    assert obligation_status(record, verification={"source": "isolated_lab", "receipt": "r", "receipt_authenticated": True,
                                                  "verdict": "confirmed",
                                                  "matches_obligation": True}) == "verified_violation"
    assert obligation_status(record, verification={"source": "live_site", "receipt": "r", "receipt_authenticated": True,
                                                  "verdict": "confirmed",
                                                  "matches_obligation": True}) == "candidate_signal"
    assert obligation_status(record, verification={"source": "isolated_lab", "receipt": "r", "receipt_authenticated": True,
                                                  "verdict": "refuted",
                                                  "matches_obligation": True}) == "refuted"


def test_closure_promotes_only_confirmed_bound_lab_result():
    spec = ObligationSpec(
        obligation_id="obl-1", kind="authorization",
        subject_refs=("p", "1.0", json.dumps({"kind": "rest", "id": "p/v1/x"}, sort_keys=True),
                     json.dumps({"path": "a.php"}, sort_keys=True),
                     json.dumps({"target": "update_option"}, sort_keys=True)),
        requirement="admin must authorize update_option",
        signal="scanner_finding",
    )
    lab = {
        "lab_id": "lab-1", "receipt": "r1", "verdict": "confirmed",
        "plugin_slug": "p", "plugin_version": "1.0",
        "entrypoint": {"kind": "rest", "id": "p/v1/x"},
        "source": {"path": "a.php"},
        "sink": {"target": "update_option"},
        "effect": {"option": "wlwp_access_token"},
    }
    from cog7_seven.closure import _spec_fingerprint
    from cog7_seven.lab_receipts import sign_result_receipt
    lab = sign_result_receipt(
        lab, obligation_fingerprint=_spec_fingerprint(spec),
        key_id="lab1", key_material="test-secret")
    graph, obligations, result = close_from_lab_results(
        [lab], [spec], [{"lab_id": "lab-1", "obligation_id": "obl-1"}],
        trusted_keys={"lab1": "test-secret"})
    assert result.summary["verified"] == 1
    assert obligations[0]["status"] == "candidate_signal"  # candidate record keeps signal
    nodes, edges = parse_graph(graph)
    statuses = [n.properties.get("status") for n in nodes if n.kind == "obligation"]
    assert "verified_violation" in statuses
    assert any(e["relation"] == "verified_by" for e in graph["edges"])


def test_closure_without_binding_does_not_promote():
    spec = ObligationSpec(
        obligation_id="obl-2", kind="authorization",
        subject_refs=("p", "1.0", "{}", "{}", "{}"),
        requirement="x", signal="s",
    )
    lab = {
        "lab_id": "lab-2", "receipt": "r2", "verdict": "confirmed",
        "plugin_slug": "p", "plugin_version": "1.0",
        "entrypoint": {"kind": "rest", "id": "p/v1/x"},
        "source": {"path": "a.php"}, "sink": {"target": "update_option"},
    }
    _, _, result = close_from_lab_results([lab], [spec])
    assert result.summary["verified"] == 0
    assert any("no binding" in r for r in result.summary["unknown_reasons"])


def test_scanner_bridge_maps_findings_to_candidate_schema():
    findings = [{
        "id": "f1", "plugin_slug": "demo", "plugin_version": "1.2.3",
        "privilege": "unauth", "confidence": 0.9, "category": "Broken Access Control",
        "entry": {"kind": "rest", "hook": "demo/v1/settings", "file": "a.php", "line": 12},
        "sink": {"name": "update_option", "file": "a.php", "line": 30},
        "guard_analysis": {"caps_dominating": ["manage_options"], "nonce_dominating": False,
                          "traps": [], "missing": []},
        "call_graph": [{"file": "a.php", "line": 12, "function": "handler"}],
        "code_slice": "slice",
    }]
    candidates, unknown = findings_to_candidates(findings)
    assert not unknown
    assert len(candidates) == 1
    cand = candidates[0]
    assert cand["origin"] == "echograph_adapter"
    assert cand["plugin_slug"] == "demo"
    assert cand["actor"] == "anonymous"
    assert cand["entrypoint"]["kind"] == "rest"
    assert cand["sink"]["target"] == "update_option"
    assert any(g["kind"] == "capability" and g["dominates"] for g in cand["guards_observed"])
    assert cand["static_path"]
    assert unseal(cand)

    specs = obligations_for_candidates(candidates)
    assert len(specs) == 1
    assert specs[0].kind == "authorization"

    lab = {
        "lab_id": "lab-f1", "receipt": "r1", "verdict": "confirmed",
        "plugin_slug": "demo", "plugin_version": "1.2.3",
        "entrypoint": cand["entrypoint"],
        "source": cand["source"],
        "sink": {"target": cand["sink"]["target"]},
    }
    bindings = bindings_for_lab([lab], candidates)
    assert len(bindings) == 1
    assert bindings[0]["obligation_id"] == specs[0].obligation_id


def test_scanner_bridge_malformed_findings_are_reported():
    candidates, unknown = findings_to_candidates([{"plugin_slug": "x"}])
    assert candidates == []
    assert unknown


def test_pipeline_scanner_bridge_writes_artifacts(tmp_path, monkeypatch):
    from wp_audit_harness.pipeline_config import PipelineConfig
    from cog7_seven.pipeline_integration import run_scanner_bridge_integration as _run_scanner_bridge

    findings = tmp_path / "findings.ndjson"
    findings.write_text(
        json.dumps({
            "id": "f1", "plugin_slug": "demo", "plugin_version": "1.2.3",
            "privilege": "unauth", "confidence": 0.9, "category": "Broken Access Control",
            "entry": {"kind": "rest", "hook": "demo/v1/settings", "file": "a.php", "line": 12},
            "sink": {"name": "update_option", "file": "a.php", "line": 30},
            "guard_analysis": {"caps_dominating": [], "nonce_dominating": False,
                              "traps": [], "missing": []},
        }) + "\n",
        encoding="utf-8",
    )
    config = PipelineConfig(
        out_dir=tmp_path,
        scanner_findings=findings,
        scanner_enable=True,
        scanner_workers=2,
    )
    summary = type("S", (), {"counts": {}, "stages": {}, "artifacts": {}})()
    _run_scanner_bridge(config, tmp_path, summary)
    assert (tmp_path / "cog7" / "scanner_candidates.jsonl").is_file()
    assert (tmp_path / "cog7" / "obligations.jsonl").is_file()
    assert summary.stages["scanner_bridge"]["status"] == "OK"
    assert summary.counts["scanner_candidates"] == 1


def test_scanner_bridge_handles_empty_taint_sources():
    from cog7_seven.scanner_bridge import findings_to_candidates
    findings = [{
        "id": "f-empty", "plugin_slug": "demo", "plugin_version": "1.0",
        "privilege": "subscriber", "confidence": 0.5, "category": "x",
        "entry": {"kind": "ajax", "hook": "demo_action", "file": "a.php", "line": 1},
        "sink": {"name": "update_option", "file": "a.php", "line": 2},
        "evidence": {"taint_sources": []},
    }]
    candidates, unknown = findings_to_candidates(findings)
    assert not unknown
    assert len(candidates) == 1
    assert candidates[0]["source"]["type"] == "request"
