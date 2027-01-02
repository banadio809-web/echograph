"""Regression tests for correctness-lie fixes (2026-12-31)."""

from __future__ import annotations

import json


def _cand(**kw):
    from cog4_gates.models import CandidatePath
    base = dict(id="c1", class_id="sql_injection", engine="builtin",
                canonical_file="p.php", line=10, source_node="$_GET['id']",
                intermediates=[],
                sink_node="$wpdb->query(absint($_GET['id']));",
                snippet="$wpdb->query(absint($_GET['id']));",
                context="$wpdb->query(absint($_GET['id']));", attack_roles=[])
    base.update(kw)
    return CandidatePath(**base)


def test_producer_sanitizer_proof_kills_via_g9():
    from cog4_gates.gates import evaluate_all_gates
    from cog4_gates.proof_producers import attach_proof_planes
    cand = _cand()
    assert attach_proof_planes(cand) == ["sanitizer_proof"]
    assert cand.metadata["sanitizer_proof"]["provenance"] == "cog4_proof_producers"
    # Phase B: heuristic-only proofs (provenance=cog4_proof_producers, graph_backed=false)
    # no longer trigger G9 kills. Only graph-backed proofs (provenance+citation) can kill.
    decision = evaluate_all_gates(cand)
    assert not decision.killed
    assert decision.gate_id == ""


def test_producer_no_proof_when_sanitizer_not_bound_to_sink():
    from cog4_gates.gates import evaluate_all_gates
    from cog4_gates.proof_producers import attach_proof_planes
    cand = _cand(snippet="$wpdb->query($id);",
                 sink_node="$wpdb->query($id);",
                 context="$safe = absint($_GET['id']); $id = $_GET['id']; $wpdb->query($id);")
    assert attach_proof_planes(cand) == []
    assert "sanitizer_proof" not in cand.metadata
    assert evaluate_all_gates(cand).killed is False


def test_producer_no_proof_without_taint_link():
    from cog4_gates.gates import evaluate_all_gates
    from cog4_gates.proof_producers import attach_proof_planes
    cand = _cand(source_node="", context="$wpdb->query(absint($id));",
                 snippet="$wpdb->query(absint($id));",
                 sink_node="$wpdb->query(absint($id));")
    assert attach_proof_planes(cand) == []
    assert evaluate_all_gates(cand).killed is False


def test_producer_never_overwrites_existing_proof():
    from cog4_gates.proof_producers import attach_proof_planes
    existing = {"provenance": "cog3_graph", "status": "clears"}
    cand = _cand(metadata={"sanitizer_proof": dict(existing)})
    attach_proof_planes(cand)
    assert cand.metadata["sanitizer_proof"] == existing


def test_fingerprint_includes_producer_modules(tmp_path):
    from cog4_gates import pipeline as cog4_pipeline
    elig = tmp_path / "eligibility.json"
    elig.write_text(json.dumps({"eligible_classes": ["ssrf"]}), encoding="utf-8")
    base = cog4_pipeline._fingerprint_components(
        elig, use_psalm=False, use_opengrep=False, use_phpstan=False,
        use_php_worker=False, use_builtin=False, use_cpg=False,
        upstream_fingerprint="x", wordfence_decjan_mode=False, tool_versions={})
    assert base["fingerprint_schema_version"] == "cog4-fingerprint-v3"
    for key in ("taint_map_sha256", "escaping_state_sha256", "value_domain_sha256",
                "proof_producers_sha256", "cog4_tree_sha256"):
        assert key in base and base[key] not in ("", "missing"), key
