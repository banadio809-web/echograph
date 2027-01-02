import copy
import json
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.echograph.compiler import (
    compile_candidates, load_candidates, load_policies, main)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "core" / "fixtures" / "echograph"


def compile_example():
    policies = load_policies(ROOT / "policies" / "echograph")
    candidates = load_candidates(FIXTURES / "candidates.example.jsonl")
    return compile_candidates(candidates, policies), candidates, policies


def by_slug(result):
    return {h.plugin_slug: h for h in result.hypotheses}


class TestCompileExample(unittest.TestCase):
    def test_six_hypotheses_from_nine_candidates(self):
        result, candidates, _ = compile_example()
        self.assertEqual(len(candidates), 9)
        self.assertEqual(result.stats["storage_joins"], 2)
        self.assertEqual(result.stats["merged_duplicates"], 1)
        self.assertEqual(len(result.hypotheses), 6)
        self.assertEqual(result.receipt["status"], "ok")

    def test_recall_against_fixture_index(self):
        result, _, _ = compile_example()
        index = json.loads((FIXTURES / "index.json").read_text(encoding="utf-8"))
        expected = {(f["plugin_slug"], f["vuln_class"], f["actor"],
                     f["context"]) for f in index["fixtures"]}
        actual = {(h.plugin_slug, h.vuln_class, h.actor, h.context)
                  for h in result.hypotheses}
        self.assertEqual(actual, expected)

    def test_duplicate_paths_merge_evidence(self):
        result, _, _ = compile_example()
        sqli = by_slug(result)["eg-fixture-sqli-vuln"]
        self.assertEqual(set(sqli.prior["origins"]),
                         {"cog3_graph", "cog4_gate"})
        self.assertEqual(len(sqli.prior["evidence_refs"]), 2)

    def test_storage_join_writer_entrypoint_reader_sink(self):
        result, _, _ = compile_example()
        xss = by_slug(result)["eg-fixture-xss-vuln"]
        self.assertEqual(xss.entrypoint_id, "wp_ajax_eg_fixture_save_bio")
        self.assertEqual(xss.actor, "subscriber")
        self.assertEqual(xss.sink_kind, "html")
        self.assertEqual(xss.storage_chain, ("usermeta:eg_fixture_bio",))
        self.assertEqual(xss.guard_expectation, "nonce_only")

    def test_safe_variants_compile_with_lower_prior(self):
        result, _, _ = compile_example()
        hyps = by_slug(result)
        for pair in (("eg-fixture-sqli-vuln", "eg-fixture-sqli-safe"),
                     ("eg-fixture-xss-vuln", "eg-fixture-xss-safe"),
                     ("eg-fixture-authz-vuln", "eg-fixture-authz-safe")):
            vuln, safe = hyps[pair[0]], hyps[pair[1]]
            self.assertEqual(safe.state, "proposed")
            self.assertLess(safe.log_odds, vuln.log_odds)
        self.assertEqual(
            hyps["eg-fixture-sqli-safe"].prior["sanitizer_effect"], "bound")
        self.assertEqual(
            hyps["eg-fixture-sqli-vuln"].prior["sanitizer_effect"], "none")
        self.assertEqual(
            hyps["eg-fixture-authz-safe"].guard_expectation,
            "capability_and_nonce")
        self.assertEqual(
            hyps["eg-fixture-authz-vuln"].guard_expectation, "none_observed")

    def test_manifest_and_genome_constraints(self):
        result, _, _ = compile_example()
        hyps = by_slug(result)
        sqli = hyps["eg-fixture-sqli-vuln"]
        self.assertEqual(len(sqli.manifest["sink_hooks"]), 1)
        self.assertEqual(sqli.manifest["sink_hooks"][0]["target"],
                         "wpdb::get_results")
        self.assertEqual(sqli.manifest["sink_hooks"][0]["oracle"], "sql")
        family = sqli.genome_constraints["payload_family"]
        self.assertEqual(family["context"], "sql_literal")
        self.assertGreaterEqual(family["min_variants"], 4)
        xss = hyps["eg-fixture-xss-vuln"]
        self.assertEqual(xss.manifest["storage_observe"],
                         ["usermeta:eg_fixture_bio"])
        self.assertEqual(xss.genome_constraints["nonce_action"],
                         "eg_fixture_bio")
        authz = hyps["eg-fixture-authz-safe"]
        self.assertEqual(
            authz.genome_constraints["payload_family"]["context"],
            "state_write")

    def test_obligations_emitted(self):
        result, _, _ = compile_example()
        for h in result.hypotheses:
            obligations = result.obligations[h.hypothesis_id]
            self.assertEqual([o["code"] for o in obligations],
                             ["O1", "O2", "O3", "O4", "O5", "O6"])
            self.assertTrue(all(o["status"] == "pending"
                                for o in obligations))

    def test_deterministic_output(self):
        first, _, _ = compile_example()
        second, _, _ = compile_example()
        self.assertEqual(first.output_hash, second.output_hash)
        self.assertEqual([h.hypothesis_id for h in first.hypotheses],
                         [h.hypothesis_id for h in second.hypotheses])


class TestCompilerRules(unittest.TestCase):
    def base_candidate(self):
        _, candidates, policies = compile_example()
        return copy.deepcopy(candidates[0]), policies

    def test_anonymous_outranks_administrator(self):
        candidate, policies = self.base_candidate()
        admin = copy.deepcopy(candidate)
        admin["actor"] = "administrator"
        admin["candidate_id"] = "cand-admin"
        result = compile_candidates([candidate, admin], policies)
        self.assertEqual(result.hypotheses[0].actor, "anonymous")
        self.assertGreater(result.hypotheses[0].prior["score"],
                           result.hypotheses[1].prior["score"])

    def test_nondominating_guard_is_not_a_guard(self):
        candidate, policies = self.base_candidate()
        candidate["guards_observed"] = [
            {"kind": "capability", "dominates": False,
             "detail": "manage_options"}]
        result = compile_candidates([candidate], policies)
        h = result.hypotheses[0]
        self.assertEqual(h.guard_expectation, "none_observed")
        self.assertIn("nondominating_guard", h.prior["guard_note"])

    def test_unknown_sink_degrades_not_fails(self):
        candidate, policies = self.base_candidate()
        candidate["sink"] = {"target": "acme_custom_query",
                             "site": "acme.php:10", "kind": "sql",
                             "context_hint": "sql_literal"}
        result = compile_candidates([candidate], policies)
        self.assertEqual(len(result.hypotheses), 1)
        self.assertEqual(result.receipt["status"], "degraded")
        self.assertTrue(any("unknown_sink" in e["message"]
                            for e in result.receipt["errors"]))

    def test_invalid_candidate_rejected(self):
        _, policies = self.base_candidate()
        with self.assertRaises(ValueError):
            compile_candidates([{"plugin_slug": "acme"}], policies)

    def test_cli_writes_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "hypotheses.json"
            code = main([str(FIXTURES / "candidates.example.jsonl"),
                         "--policies", str(ROOT / "policies" / "echograph"),
                         "--out", str(out)])
            self.assertEqual(code, 0)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(payload["stats"]["emitted_hypotheses"], 6)
            self.assertTrue(payload["output_hash"].startswith("sha256:"))


if __name__ == "__main__":
    unittest.main()
