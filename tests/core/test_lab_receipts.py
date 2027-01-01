"""Lab receipt authentication: forged, altered, expired, and replayed
receipts must never promote an obligation to verified_violation.

Unsigned results stay candidate even with a matching binding and subject.
receipt_present and receipt_authenticated are recorded separately.
"""
from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone

import pytest

from cog7_seven.closure import _spec_fingerprint, close_from_lab_results
from cog7_seven.lab_receipts import (
    ALG_ED25519,
    ReceiptVerifier,
    ed25519_keypair,
    sign_result_receipt,
)
from cog7_seven.obligations import ObligationSpec, obligation_status

SECRET = "lab-secret-1"
KEYRING = {"lab1": SECRET}


def _spec():
    return ObligationSpec(
        obligation_id="obl-1", kind="authorization",
        subject_refs=("fixture", "1.0",
                      json.dumps({"kind": "ajax", "id": "plugin_save"}, sort_keys=True),
                      json.dumps({"path": "/settings/"}, sort_keys=True),
                      json.dumps({"target": "wp_ajax_plugin_save"}, sort_keys=True)),
        requirement="admin must authorize plugin_save",
        signal="scanner_finding",
    )


def _lab(verdict="confirmed"):
    return {
        "lab_id": "lab-1", "receipt": "r1", "verdict": verdict,
        "plugin_slug": "fixture", "plugin_version": "1.0",
        "entrypoint": {"kind": "ajax", "id": "plugin_save"},
        "source": {"path": "/settings/"},
        "sink": {"target": "wp_ajax_plugin_save"},
        "effect": {"name": "saved"},
    }


def _signed(lab, spec, **kw):
    return sign_result_receipt(
        lab, obligation_fingerprint=_spec_fingerprint(spec),
        key_id=kw.pop("key_id", "lab1"),
        key_material=kw.pop("key_material", SECRET), **kw)


def _close(lab, spec, **kw):
    kw.setdefault("trusted_keys", KEYRING)
    return close_from_lab_results(
        [lab], [spec], [{"lab_id": "lab-1", "obligation_id": "obl-1"}], **kw)


def _statuses(graph, parse_graph):
    nodes, _ = parse_graph(graph)
    return [n.properties.get("status") for n in nodes if n.kind == "obligation"]


# --- happy path --------------------------------------------------------------

def test_signed_receipt_promotes_and_records_authentication():
    from tests.core.test_seven_system import parse_graph  # reuse helper

    spec = _spec()
    lab = _signed(_lab(), spec)
    graph, _, result = _close(lab, spec)
    assert result.summary["verified"] == 1
    assert result.verifications[0]["receipt_present"] is True
    assert result.verifications[0]["receipt_authenticated"] is True
    assert result.summary["receipts_authenticated"] == 1
    assert "verified_violation" in _statuses(graph, parse_graph)
    # Only key_id is stored, never the secret.
    assert SECRET not in json.dumps(lab)


def test_signed_refutation_refutes():
    spec = _spec()
    lab = _signed(_lab(verdict="refuted"), spec)
    _, _, result = _close(lab, spec)
    assert result.summary["refuted"] == 1


def test_ed25519_receipt_promotes():
    pytest.importorskip("cryptography")
    spec = _spec()
    seed, public = ed25519_keypair()
    lab = _signed(_lab(), spec, key_id="lab-ed", key_material=seed,
                  algorithm=ALG_ED25519)
    _, _, result = close_from_lab_results(
        [lab], [spec], [{"lab_id": "lab-1", "obligation_id": "obl-1"}],
        trusted_keys={"lab-ed": public})
    assert result.summary["verified"] == 1
    assert result.verifications[0]["receipt_authenticated"] is True


# --- forgery / tampering -----------------------------------------------------

def test_forged_authenticated_flag_cannot_leak_into_node():
    # Node-trust regression (kept from the Downloads WIP): a caller-supplied
    # receipt_authenticated=True in the raw result must never leak into the
    # graph node. Only closure's own verifier/seal verdict may mark a node
    # authenticated. (Seal acceptance itself is the canonical rule -- see
    # tests/test_closure_receipts.py::test_correctly_sealed_receipt_verifies_end_to_end.)
    from cog7_seven.contract import seal as _seal
    from cog7_seven.obligations import obligation_status as _status
    spec = _spec()
    forged = {**_lab(), "receipt_authenticated": True}
    graph2, _, result2 = _close(forged, spec)
    from cog7_seven.contract import parse_graph as _pg
    nodes, _ = _pg(graph2)
    lab_nodes = [n for n in nodes if n.kind == "verification"]
    assert lab_nodes and all(n.properties.get("receipt_authenticated") is False for n in lab_nodes)
    assert result2.summary["verified"] == 0
    assert _status(spec.to_record(), verification=result2.verifications[0]) == "candidate_signal"
    # Positive control: a correctly sealed receipt DOES authenticate and
    # its rebuilt node agrees.
    sealed = _seal(_lab())
    graph, _, result = _close(sealed, spec)
    assert result.verifications[0]["receipt_authenticated"] is True
    nodes3, _ = _pg(graph)
    sealed_nodes = [n for n in nodes3 if n.kind == "verification"]
    assert sealed_nodes and all(n.properties.get("receipt_authenticated") is True for n in sealed_nodes)


def test_unsigned_receipt_cannot_promote():
    spec = _spec()
    lab = _lab()  # plaintext receipt only, no signature block
    _, _, result = _close(lab, spec)
    assert result.summary["verified"] == 0
    assert result.verifications[0]["receipt_present"] is True
    assert result.verifications[0]["receipt_authenticated"] is False
    assert any("unsigned" in r for r in result.summary["receipt_failures"])


def test_forged_signature_cannot_promote():
    spec = _spec()
    lab = _signed(_lab(), spec, key_material="attacker-secret")
    # Payload names the trusted key_id but was signed with a different secret.
    _, _, result = _close(lab, spec)
    assert result.summary["verified"] == 0
    assert result.verifications[0]["receipt_authenticated"] is False
    assert any("invalid receipt signature" in r for r in result.summary["receipt_failures"])


def test_untrusted_key_id_cannot_promote():
    spec = _spec()
    lab = _signed(_lab(), spec, key_id="rogue-key", key_material="rogue-secret")
    _, _, result = _close(lab, spec)
    assert result.summary["verified"] == 0
    assert any("untrusted" in r for r in result.summary["receipt_failures"])


def test_altered_verdict_cannot_promote():
    spec = _spec()
    # Lab actually refuted; attacker flips the verdict to confirmed.
    lab = _signed(_lab(verdict="refuted"), spec)
    lab["verdict"] = "confirmed"
    _, _, result = _close(lab, spec)
    assert result.summary["verified"] == 0
    assert result.verifications[0]["receipt_authenticated"] is False
    assert any("verdict does not match" in r for r in result.summary["receipt_failures"])


def test_altered_evidence_cannot_promote():
    spec = _spec()
    lab = _signed(_lab(), spec)
    lab["sink"] = {"target": "delete_everything"}
    _, _, result = _close(lab, spec)
    assert result.summary["verified"] == 0
    assert any("evidence hashes mismatch" in r for r in result.summary["receipt_failures"])


def test_receipt_for_other_obligation_cannot_promote():
    spec = _spec()
    other = _spec()
    lab = sign_result_receipt(
        _lab(), obligation_fingerprint="f" * 32,
        key_id="lab1", key_material=SECRET)
    _, _, result = _close(lab, spec)
    assert result.summary["verified"] == 0
    assert any("fingerprint mismatch" in r for r in result.summary["receipt_failures"])


def test_no_trusted_keys_fails_closed():
    spec = _spec()
    lab = _signed(_lab(), spec)
    _, _, result = close_from_lab_results(
        [lab], [spec], [{"lab_id": "lab-1", "obligation_id": "obl-1"}],
        trusted_keys={})
    assert result.summary["verified"] == 0
    assert result.verifications[0]["receipt_authenticated"] is False


def test_malformed_receipt_block_cannot_promote():
    spec = _spec()
    lab = _signed(_lab(), spec)
    lab["receipt_signature"] = {"payload": {}, "signature": "deadbeef"}
    _, _, result = _close(lab, spec)
    assert result.summary["verified"] == 0
    assert any("malformed" in r for r in result.summary["receipt_failures"])


# --- expiry & replay ---------------------------------------------------------

def test_expired_receipt_cannot_promote():
    spec = _spec()
    old = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat().replace("+00:00", "Z")
    lab = _signed(_lab(), spec, executed_at=old)
    _, _, result = _close(lab, spec)
    assert result.summary["verified"] == 0
    assert any("expired" in r for r in result.summary["receipt_failures"])


def test_replayed_receipt_in_same_run_cannot_promote_twice():
    spec = _spec()
    lab = _signed(_lab(), spec)
    bindings = [{"lab_id": "lab-1", "obligation_id": "obl-1"}]
    _, _, result = close_from_lab_results(
        [lab, copy.deepcopy(lab)], [spec], bindings, trusted_keys=KEYRING)
    # First copy authenticates and promotes; the replayed copy does not.
    assert result.summary["verified"] == 1
    assert len(result.summary["receipt_failures"]) == 1
    assert any("replayed" in r for r in result.summary["receipt_failures"])


def test_replayed_receipt_across_runs_cannot_promote():
    spec = _spec()
    lab = _signed(_lab(), spec)
    seen: set[str] = set()
    bindings = [{"lab_id": "lab-1", "obligation_id": "obl-1"}]
    _, _, first = close_from_lab_results(
        [lab], [spec], bindings, trusted_keys=KEYRING, seen_nonces=seen)
    assert first.summary["verified"] == 1
    assert seen  # nonce was consumed
    _, _, second = close_from_lab_results(
        [lab], [spec], bindings, trusted_keys=KEYRING, seen_nonces=seen)
    assert second.summary["verified"] == 0
    assert any("replayed" in r for r in second.summary["receipt_failures"])


# --- status helper -----------------------------------------------------------

def test_obligation_status_requires_authentication():
    record = _spec().to_record()
    base = {"source": "isolated_lab", "receipt": "r", "verdict": "confirmed",
            "matches_obligation": True}
    # Present but not authenticated: no promotion, no refutation.
    assert obligation_status(record, verification=base) == "candidate_signal"
    assert obligation_status(record, verification={
        **base, "receipt_authenticated": False,
        "verdict": "refuted"}) == "candidate_signal"
    # Authenticated: promotes and refutes.
    assert obligation_status(record, verification={
        **base, "receipt_authenticated": True}) == "verified_violation"
    assert obligation_status(record, verification={
        **base, "receipt_authenticated": True,
        "verdict": "refuted"}) == "refuted"


def test_verifier_direct_roundtrip():
    spec = _spec()
    lab = _signed(_lab(), spec)
    verifier = ReceiptVerifier(KEYRING)
    ok, reason = verifier.verify(
        lab, obligation_fingerprint=_spec_fingerprint(spec),
        expected_lab_id="lab-1")
    assert ok and reason == "ok"
