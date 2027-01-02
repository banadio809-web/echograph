"""Tests for Plan 07, 11, 15, 16, and 17 foundations."""

from __future__ import annotations

import json

from cog4_gates.type_juggling import analyze_comparison, validate_type_juggling_record
from cog5_agent.chain_synth import synthesize_chains, validate_chain_record
from cog5_agent.closure import evaluate_closure, validate_closure_record
from cog5_agent.sibling_diff import compare_siblings, validate_sibling_record
from wp_audit_harness.variant_miner import (
    FLAG_ENV, extract_patch_change_evidence, fingerprint_code, main as miner_main,
    mine_patch_variants, token_similarity, validate_variant_record)


def test_closure_solver_handles_feature_flags_unresolved_and_prerequisites() -> None:
    off = evaluate_closure("c1", feature_name="new_feature", feature_state="off")
    validate_closure_record(off)
    assert off["verdict"] == "downgraded"
    assert off["auto_ready"] is False
    assert "feature_disabled:new_feature" in off["unknown_reasons"]

    unresolved = evaluate_closure("c2", unresolved_calls=["$fn()"])
    assert unresolved["completeness"] < 1.0
    assert unresolved["auto_ready"] is False

    dep = evaluate_closure("c3", dependencies=[{"plugin": "woocommerce", "present": False}])
    assert any("woocommerce" in reason for reason in dep["unknown_reasons"])

    complete = evaluate_closure("c4", guard_evidence=False)
    assert complete["negative_evidence_certificate"]["certificate"] == "closure_complete_without_dominating_guard"


def test_type_juggling_oracle_fixtures() -> None:
    loose = analyze_comparison("t1", operator="==", left="$token", right="$stored_hash")
    validate_type_juggling_record(loose)
    assert loose["verdict"] == "candidate"
    assert analyze_comparison("t2", helper="hash_equals")["verdict"] == "killed"
    strcmp = analyze_comparison(
        "t3", helper="strcmp", operator="==", input_type="array"
    )
    assert strcmp["reason"] == "strcmp_array_loose_comparison"
    assert analyze_comparison("t4", helper="in_array", strict=True)["verdict"] == "killed"
    assert analyze_comparison("t5", helper="in_array", strict=False)["verdict"] == "candidate"


def test_chain_synthesizer_fixtures() -> None:
    reg = synthesize_chains(["option_write:users_can_register", "option_write:default_role"])
    validate_chain_record(reg[0])
    assert reg[0]["impact_class"] == "administrator_creation"
    assert synthesize_chains(["php_upload"])[0]["impact_class"] == "rce"
    parked = synthesize_chains(["file_delete:wp-config.php"])[0]
    assert parked["verdict"] == "parked"
    chained = synthesize_chains(["file_delete:wp-config.php"], prerequisites=["reinstall"])[0]
    assert chained["verdict"] == "chain"
    assert synthesize_chains(["unserialize"])[0]["verdict"] == "no_chain"
    assert synthesize_chains(["unserialize", "file_delete:wp-config.php"])[0]["verdict"] == "chain"


def test_sibling_asymmetry_fixtures() -> None:
    records = compare_siblings([
        {"name": "create", "operation": "crud", "guards": ["capability"]},
        {"name": "update", "operation": "crud", "guards": ["capability"]},
        {"name": "delete", "operation": "crud", "guards": []},
    ])
    validate_sibling_record(records[0])
    assert [r["handler"] for r in records] == ["delete"]

    ajax_rest = compare_siblings([
        {"name": "ajax_update", "operation": "update", "guards": ["ownership"]},
        {"name": "rest_update", "operation": "update", "guards": []},
    ])
    assert ajax_rest[0]["handler"] == "rest_update"
    assert "ownership" in ajax_rest[0]["missing_guards"]

    unrelated = compare_siblings([
        {"name": "public_search", "operation": "search", "guards": []},
        {"name": "admin_export", "operation": "export", "guards": ["capability"]},
    ])
    assert unrelated == []

    shared = compare_siblings([
        {"name": "admin_update", "operation": "update", "guards": ["capability"]},
        {"name": "ajax_update", "operation": "update", "guards": []},
    ])
    assert shared[0]["handler"] == "ajax_update"


def test_variant_miner_fixtures() -> None:
    handlers = mine_patch_variants([
        {"name": "ajax_update", "operation": "update", "guards": ["capability"], "reachable": True},
        {"name": "rest_update", "operation": "update", "guards": [], "reachable": True},
    ])
    validate_variant_record(handlers[0])
    assert handlers[0]["function"] == "rest_update"
    assert handlers[0]["status"] == "candidate"

    clones = mine_patch_variants([], [
        {"plugin": f"p{i}", "function": "vuln", "installs": i * 1000, "guards": [], "reachable": True}
        for i in range(1, 6)
    ])
    assert len(clones) == 5
    assert all(c["status"] == "candidate" for c in clones)

    patched = mine_patch_variants([], [
        {"plugin": "fixed", "function": "vuln", "guards": ["capability"], "reachable": True}
    ])
    assert patched == []
    parked = mine_patch_variants([], [
        {"plugin": "dead", "function": "vuln", "guards": [], "reachable": False}
    ])
    assert parked[0]["status"] == "parked"


def test_variant_fingerprints_and_patch_hints_remain_non_proof() -> None:
    left = fingerprint_code(
        "function save() { current_user_can('manage_options'); }")
    right = fingerprint_code(
        "function save() { current_user_can('manage_options'); }")
    assert token_similarity(left["tokens"], right["tokens"]) == 1.0
    diff = extract_patch_change_evidence(
        "--- a/plugin.php\n+++ b/plugin.php\n"
        "- update_option('x', $_POST['x']);\n"
        "+ if (!current_user_can('manage_options')) { return; }\n",
        source_ref="plugin.php@patch-1")
    assert diff["source_evidence"][0]["component_id"] == 35
    assert diff["source_evidence"][0]["proof_level"] == "static_non_proof"
    assert diff["proof_level"] == "static_non_proof"

    clones = mine_patch_variants([], [
        {"plugin": "clone-a", "function": "save", "guards": [],
         "code": "function save() { return update_option('x', $v); }"},
        {"plugin": "clone-b", "function": "save", "guards": [],
         "code": "function save() { return update_option('x', $v); }"},
    ])
    assert clones[0]["clone_group_id"] == clones[1]["clone_group_id"]
    assert all(record["verified"] is False for record in clones)
    assert all(record["proof_level"] == "similarity_lead" for record in clones)


def test_variant_cli_is_feature_flagged_and_writes_queue_ingestable_jsonl(
        tmp_path, monkeypatch) -> None:
    handlers = [
        {"name": "admin_save", "operation": "save",
         "guards": ["capability"], "plugin": "fixture-plugin",
         "target_plugin_version": "1.0.0"},
        {"name": "public_save", "operation": "save", "guards": [],
         "plugin": "fixture-plugin", "target_plugin_version": "1.0.0",
         "source_occurrence_id": "OCC-source"},
    ]
    handlers_path = tmp_path / "handlers.jsonl"
    handlers_path.write_text("".join(json.dumps(item) + "\n"
                                        for item in handlers), encoding="utf-8")
    output = tmp_path / "variants.jsonl"
    monkeypatch.delenv(FLAG_ENV, raising=False)
    assert miner_main(["--handlers", str(handlers_path), "--out",
                       str(output)]) == 2
    monkeypatch.setenv(FLAG_ENV, "1")
    assert miner_main(["--handlers", str(handlers_path), "--out",
                       str(output)]) == 0
    records = [json.loads(line) for line in
               output.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 1
    validate_variant_record(records[0])
    assert records[0]["source_occurrence_id"] == "OCC-source"
    assert records[0]["verified"] is False
