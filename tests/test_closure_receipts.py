"""Receipt-gate tests for cog7_seven.closure: forged receipts must not verify."""

from __future__ import annotations

import json
import re

from cog7_seven.closure import close_from_lab_results, compute_lab_receipt, verify_lab_receipt
from cog7_seven.contract import parse_graph, seal
from cog7_seven.obligations import ObligationSpec


def _spec():
    return ObligationSpec(
        obligation_id="obl-1", kind="authorization",
        subject_refs=("p", "1.0",
                      json.dumps({"kind": "rest", "id": "p/v1/x"}, sort_keys=True),
                      json.dumps({"path": "a.php"}, sort_keys=True),
                      json.dumps({"target": "update_option"}, sort_keys=True)),
        requirement="admin must authorize update_option",
        signal="scanner_finding",
    )


def _lab(receipt):
    return {
        "lab_id": "lab-1", "receipt": receipt, "verdict": "confirmed",
        "plugin_slug": "p", "plugin_version": "1.0",
        "entrypoint": {"kind": "rest", "id": "p/v1/x"},
        "source": {"path": "a.php"},
        "sink": {"target": "update_option"},
        "effect": {"option": "wlwp_access_token"},
    }


def _sealed_lab():
    return seal(_lab(""))


def _run(lab, binding_obligation="obl-1"):
    return close_from_lab_results(
        [lab], [_spec()],
        [{"lab_id": "lab-1", "obligation_id": binding_obligation}],
    )


def _statuses(graph):
    nodes, _ = parse_graph(graph)
    return [n.properties.get("status") for n in nodes if n.kind == "obligation"]


def test_forged_string_receipt_does_not_verify():
    graph, _, result = _run(_lab("forged-receipt"))
    assert result.summary["verified"] == 0
    assert "verified_violation" not in _statuses(graph)
    assert not any(e["relation"] == "verified_by" for e in graph["edges"])
    assert result.verifications[0]["verdict"] == "unknown"
    assert result.verifications[0]["unknown_reason"] == "receipt_invalid"
    assert any("receipt_invalid" in r for r in result.summary["unknown_reasons"])


def test_missing_receipt_does_not_verify():
    _, _, result = _run(_lab(""))
    assert result.summary["verified"] == 0
    assert result.verifications[0]["unknown_reason"] == "receipt_invalid"


def test_random_64hex_receipt_does_not_verify():
    # Well-formed digest shape, but not recomputed over the record.
    _, _, result = _run(_lab("a" * 64))
    assert result.summary["verified"] == 0
    assert result.verifications[0]["unknown_reason"] == "receipt_invalid"


def test_tampered_field_after_sealing_does_not_verify():
    lab = _sealed_lab()
    lab["sink"] = {"target": "delete_option"}  # mutate after seal()
    _, _, result = _run(lab)
    assert result.summary["verified"] == 0
    assert result.verifications[0]["unknown_reason"] == "receipt_invalid"


def test_correctly_sealed_receipt_verifies_end_to_end():
    lab = _sealed_lab()
    assert re.fullmatch(r"[0-9a-f]{64}", lab["receipt"])
    assert lab["receipt"] == compute_lab_receipt(lab)
    graph, _, result = _run(lab)
    assert result.summary["verified"] == 1
    assert "verified_violation" in _statuses(graph)
    assert any(e["relation"] == "verified_by" for e in graph["edges"])
    assert result.verifications[0]["verdict"] == "confirmed"
    assert lab["receipt"] in [v["receipt"] for v in result.verifications]


def test_binding_mismatch_rejected():
    lab = _lab("")
    lab["obligation_id"] = "obl-other"
    lab = seal(lab)  # correctly sealed, but carries a different obligation_id
    graph, _, result = _run(lab, binding_obligation="obl-1")
    assert result.summary["verified"] == 0
    assert "verified_violation" not in _statuses(graph)
    assert result.verifications[0]["unknown_reason"] == "receipt_invalid"
    assert verify_lab_receipt(lab, "obl-1") == (False, "receipt_invalid")
    assert verify_lab_receipt(lab, "obl-other") == (True, "")


def test_binding_matching_carried_obligation_verifies():
    spec = _spec()
    lab = _lab("")
    lab["obligation_id"] = spec.obligation_id
    lab = seal(lab)
    _, _, result = close_from_lab_results(
        [lab], [spec], [{"lab_id": "lab-1", "obligation_id": spec.obligation_id}]
    )
    assert result.summary["verified"] == 1


def test_refuted_requires_valid_receipt_too():
    lab = _sealed_lab()
    lab["verdict"] = "refuted"  # tampering breaks the seal
    _, _, result = _run(lab)
    assert result.summary["refuted"] == 0
    lab = seal(lab)
    _, _, result = _run(lab)
    assert result.summary["refuted"] == 1
