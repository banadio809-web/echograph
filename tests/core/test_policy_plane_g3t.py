"""Regression tests: single policy plane fail-closed loading + G3T kill path.

Item 1: a deliberately typo'd policy key must fail load (not silently skip).
Item 2: a candidate proven safe by the taint-map trie / escaping-state is
killed by Cog4 G3T (not merely annotated); with flags unset both planes are
active; positive and negative fixtures pass per plane.
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class TestPolicyPlaneFailClosed(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.policies = Path(self._tmp.name) / "policies"
        shutil.copytree(ROOT / "policies", self.policies)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_typo_key_fails_load_policy(self) -> None:
        from policies.loader import PolicyValidationError, load_policy

        path = self.policies / "wordfence-normal.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["policyid"] = data.pop("policy_id")
        path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(PolicyValidationError):
            load_policy("wordfence-normal", policies_dir=self.policies)

    def test_typo_key_fails_load_echograph_policies(self) -> None:
        from policies.loader import PolicyValidationError, load_echograph_policies

        path = self.policies / "echograph" / "sinks.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["sinkz"] = data.pop("sinks", [])
        path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(PolicyValidationError):
            load_echograph_policies(self.policies / "echograph")

    def test_typo_key_fails_load_policy_bundle(self) -> None:
        from cog2_eligibility.policy_loader import PolicyLoadError, load_policy_bundle

        path = self.policies / "patchstack-standard.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["acceppted_classes"] = data.pop("accepted_classes")
        path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(PolicyLoadError):
            load_policy_bundle(self.policies)

    def test_typo_key_fails_compiler_load_policies(self) -> None:
        from policies.loader import PolicyValidationError
        from wp_audit_harness.echograph.compiler import load_policies

        path = self.policies / "echograph" / "sanitizers.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["sanitizerz"] = data.pop("sanitizers", [])
        path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(PolicyValidationError):
            load_policies(self.policies / "echograph")


def _make_candidate(**overrides):
    from cog4_gates.models import CandidatePath

    kwargs = dict(
        id="cand-1",
        class_id="arbitrary_options_update",
        engine="builtin",
        canonical_file="wp-content/plugins/demo/demo.php",
        line=10,
        source_node="$_POST['k']",
        intermediates=[],
        sink_node="update_option($k, $v)",
        snippet="update_option($k, $v);",
        context="update_option($k, $v);",
    )
    kwargs.update(overrides)
    return CandidatePath(**kwargs)


TAINT_PROOF = {
    "candidate_id": "cand-1",
    "option_sink": "update_option",
    "key_taint_mask": 0,
    "value_taint_mask": 0,
    "key_vulnerable": False,
    "value_vulnerable": False,
    "verdict": "proven_untainted",
    "provenance": "cog4_taint_map",
}

ESCAPE_PROOF = {
    "candidate_id": "cand-1",
    "variable": "$k",
    "effective_mask": 0,
    "verdict": "proven_safe",
    "provenance": "cog4_escaping_state",
}


class TestG3TKillPath(unittest.TestCase):
    def test_taint_proof_kills(self) -> None:
        from cog4_gates.gates import evaluate_all_gates

        cand = _make_candidate(metadata={"taint_map_proof": dict(TAINT_PROOF)})
        decision = evaluate_all_gates(cand)
        self.assertTrue(decision.killed)
        self.assertEqual(decision.gate_id, "G3T")
        self.assertEqual(decision.reason_code, "TAINT_MAP_PROVEN_UNTAINTED")

    def test_escaping_proof_kills(self) -> None:
        from cog4_gates.gates import evaluate_all_gates

        cand = _make_candidate(metadata={"escaping_state_proof": dict(ESCAPE_PROOF)})
        decision = evaluate_all_gates(cand)
        self.assertTrue(decision.killed)
        self.assertEqual(decision.gate_id, "G3T")
        self.assertEqual(decision.reason_code, "ESCAPING_STATE_PROVEN_SAFE")

    def test_both_proofs_kill(self) -> None:
        from cog4_gates.gates import evaluate_all_gates

        cand = _make_candidate(metadata={
            "taint_map_proof": dict(TAINT_PROOF),
            "escaping_state_proof": dict(ESCAPE_PROOF),
        })
        decision = evaluate_all_gates(cand)
        self.assertTrue(decision.killed)
        self.assertEqual(decision.gate_id, "G3T")

    def test_safe_plus_vulnerable_does_not_kill(self) -> None:
        from cog4_gates.gates import evaluate_all_gates

        vuln = dict(TAINT_PROOF, verdict="confirmed", key_vulnerable=True, key_taint_mask=1024)
        cand = _make_candidate(metadata={
            "taint_map_proof": vuln,
            "escaping_state_proof": dict(ESCAPE_PROOF),
        })
        decision = evaluate_all_gates(cand)
        self.assertFalse(decision.killed)

    def test_vulnerable_proofs_keep_open(self) -> None:
        from cog4_gates.gates import evaluate_all_gates

        vuln_taint = dict(TAINT_PROOF, verdict="high_risk", value_vulnerable=True, value_taint_mask=1024)
        vuln_escape = dict(ESCAPE_PROOF, verdict="vulnerable", effective_mask=65535)
        cand = _make_candidate(metadata={
            "taint_map_proof": vuln_taint,
            "escaping_state_proof": vuln_escape,
        })
        decision = evaluate_all_gates(cand)
        self.assertFalse(decision.killed)

    def test_unknown_state_never_clears(self) -> None:
        from cog4_gates.gates import evaluate_all_gates

        unclear = dict(ESCAPE_PROOF, verdict="unclear")
        cand = _make_candidate(metadata={"escaping_state_proof": unclear})
        decision = evaluate_all_gates(cand)
        self.assertFalse(decision.killed)

    def test_no_proofs_keep_open(self) -> None:
        from cog4_gates.gates import evaluate_all_gates

        cand = _make_candidate()
        decision = evaluate_all_gates(cand)
        self.assertFalse(decision.killed)

    def test_wrong_candidate_proof_ignored(self) -> None:
        from cog4_gates.gates import evaluate_all_gates

        other = dict(TAINT_PROOF, candidate_id="cand-other")
        cand = _make_candidate(metadata={"taint_map_proof": other})
        decision = evaluate_all_gates(cand)
        self.assertFalse(decision.killed)

    def test_flags_default_on(self) -> None:
        from cog4_gates.escaping_state import feature_enabled as es_on
        from cog4_gates.taint_map import feature_enabled as tm_on

        for env in ("WP_AUDIT_TAINT_MAP_TRIE", "WP_AUDIT_ESCAPING_STATE"):
            saved = os.environ.pop(env, None)
            try:
                self.assertTrue(tm_on() if "TAINT" in env else es_on())
                os.environ[env] = "0"
                self.assertFalse(tm_on() if "TAINT" in env else es_on())
            finally:
                os.environ.pop(env, None)
                if saved is not None:
                    os.environ[env] = saved


if __name__ == "__main__":
    unittest.main()
