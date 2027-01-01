from pathlib import Path

from cog7_seven.obligations import obligation_candidate
from cog7_seven.scanner_bridge import (
    findings_to_candidates, obligations_for_candidates)
from wp_audit_harness.echograph.compiler import (
    compile_candidates, load_candidates, load_policies)
from wp_audit_harness.evidence_merge import (
    merge_candidate_evidence, merge_slices_with_artifacts,
    validate_candidate_evidence)
from wp_audit_harness.source_evidence import (
    SOURCE_COMPONENTS, extract_source_evidence, validate_source_evidence)

ROOT = Path(__file__).resolve().parents[2]


def scanner_candidate():
    candidates, unknown = findings_to_candidates([{
        "id": "scanner-evidence-1", "plugin_slug": "evidence-fixture",
        "plugin_version": "1.0.0", "sha256": "a" * 64,
        "privilege": "subscriber", "category": "Broken Access Control",
        "entry": {"kind": "ajax_nopriv",
                  "hook": "wp_ajax_nopriv_evidence_update",
                  "file": "plugin.php", "line": 12},
        "sink": {"name": "update_option", "file": "plugin.php", "line": 24},
        "guard_analysis": {"missing": ["capability"]},
        "code_slice": (
            "check_ajax_referer('evidence_update', 'security'); "
            "$value = $_POST['message']; "
            "update_option('evidence_option', $value);"),
        "evidence": {"taint_sources": ["$_POST['message']"],
                     "taint_contexts": ["option"]},
    }])
    assert unknown == []
    return candidates[0]


def test_scanner_taxonomy_flows_into_candidate_and_obligation():
    candidate = scanner_candidate()
    evidence = candidate["source_evidence"]
    assert evidence
    assert {item["component_id"] for item in evidence} >= {1, 4, 9, 10, 11}
    assert all(item["proof_level"] == "static_non_proof" for item in evidence)
    assert {item["status"] for item in evidence} <= {
        "observed", "not_observed", "unknown"}
    for item in evidence:
        validate_source_evidence(item)
    spec = obligations_for_candidates([candidate])[0]
    obligation = obligation_candidate(spec)
    assert set(item["evidence_id"] for item in evidence) <= set(
        obligation["evidence_refs"])


def test_compiler_preserves_source_evidence_in_manifest_and_genome():
    candidates = load_candidates(
        ROOT / "tests/core/fixtures/echograph/candidates.example.jsonl")
    result = compile_candidates(
        candidates, load_policies(ROOT / "policies/echograph"))
    hypothesis = result.hypotheses[0]
    evidence = hypothesis.genome_constraints["source_evidence"]
    assert evidence
    assert hypothesis.manifest["source_evidence"] == evidence
    assert all(item["proof_level"] == "static_non_proof" for item in evidence)


def test_evidence_merge_keeps_typed_unknowns_separate_from_verdicts():
    candidate = scanner_candidate()
    evidence = extract_source_evidence(candidate)
    record = merge_candidate_evidence(
        candidate["candidate_id"], source_evidence=evidence)
    validate_candidate_evidence(record)
    assert record["entries"] == []
    assert record["summary"]["source_evidence_total"] == len(evidence)
    assert record["summary"]["source_evidence_unknown"] >= 1
    merged = merge_slices_with_artifacts(Path("."), [{
        "candidate_id": candidate["candidate_id"],
        "source_evidence": evidence,
    }])
    assert sorted(item["evidence_id"] for item in
                  merged[0]["evidence"]["source_evidence"]) == sorted(
                      item["evidence_id"] for item in evidence)
    assert SOURCE_COMPONENTS[35] == "sibling_patch_variant"