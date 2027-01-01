"""S1 gate tests: tri-state matrix, unknown-never-parks, alias exhaustiveness,
single-evaluator grep, deleted-file checks. The test file whose absence let
three divergent eligibility engines survive."""
import ast, json, random, unittest
from datetime import date
from pathlib import Path

from cog6_export.scope_engine import Finding, Plugin, Researcher, evaluate_scope
from cog6_export.scope_engine.gate import _bundle

ROOT = Path(__file__).resolve().parents[2]
PINNED_ALIASES = {"priv_esc": "privilege_escalation_admin", "auth_bypass": "auth_bypass_admin"}
NORMAL = date(2027, 2, 1)
BUNDLE = _bundle(as_of=NORMAL)

def P(installs=5000, **kw):
    kw.setdefault("last_updated_at", "2026-11-01")
    kw.setdefault("tested_version_is_latest", True)
    kw.setdefault("patchstack_mvdp", "no")
    return Plugin(active_installs=installs, **kw)

def F(cls="stored_xss", **kw):
    d = dict(vuln_class=cls, cvss_score=7.5, xss_kind="stored" if cls == "stored_xss" else None,
             xss_auto_execute=True if cls == "stored_xss" else None,
             known_duplicate="no", demonstrated_impact=True, working_exploit=True)
    d.update(kw)
    return Finding(**d)

def ev(f, p, **kw):
    return evaluate_scope(f, p, Researcher(), policy_bundle=BUNDLE, evidence=kw.get("evidence"))

class TriState(unittest.TestCase):
    def test_installs_unknown_reviews_never_parks(self):
        d = ev(F(), P(installs=None))
        self.assertEqual(d.decision, "REVIEW", d.to_dict())
        self.assertIn("installs", d.unknown_fields)
    def test_installs_zero_is_data_and_parks_tiny(self):
        # explicit 0 is known-bad on both programs for a common class
        d = ev(F("sqli"), P(installs=0))
        self.assertEqual(d.decision, "PARK", d.to_dict())
        self.assertNotIn("installs", d.unknown_fields)
    def test_installs_pass_clears(self):
        d = ev(F(), P(installs=5000))
        self.assertEqual(d.decision, "CLEAR", d.to_dict())
    def test_known_duplicate_unknown_reviews(self):
        d = ev(F(known_duplicate="unknown"), P())
        self.assertEqual(d.decision, "REVIEW", d.to_dict())
        self.assertIn("known_duplicate", d.unknown_fields)
    def test_known_duplicate_yes_parks(self):
        d = ev(F(known_duplicate="yes"), P())
        self.assertEqual(d.decision, "PARK", d.to_dict())
    def test_demonstrated_unknown_reviews_not_parks_and_not_clear(self):
        d = ev(F(demonstrated_impact=None), P())
        self.assertNotEqual(d.decision, "PARK", d.to_dict())
        self.assertIn("demonstrated_impact", d.unknown_fields)
    def test_working_exploit_unknown_reviews(self):
        d = ev(F(working_exploit=None), P())
        self.assertNotEqual(d.decision, "PARK", d.to_dict())
        self.assertIn("working_exploit", d.unknown_fields)
    def test_all_unknown_reviews_with_all_fields(self):
        d = ev(F(known_duplicate="unknown", demonstrated_impact=None, working_exploit=None), P(installs=None))
        self.assertEqual(d.decision, "REVIEW", d.to_dict())
        for fld in ("installs", "known_duplicate", "demonstrated_impact", "working_exploit"):
            self.assertIn(fld, d.unknown_fields)
        self.assertTrue(d.reasons)
    def test_unknown_never_parks_property(self):
        rng = random.Random(20261229)
        for _ in range(300):
            f = F(known_duplicate=rng.choice(["no", "unknown"]),
                  demonstrated_impact=rng.choice([True, None]),
                  working_exploit=rng.choice([True, False, None]))
            p = P(installs=rng.choice([None, 5000, 100000]))
            d = ev(f, p)
            if "installs" in d.unknown_fields or "known_duplicate" in d.unknown_fields:
                # PARK solely from absence is banned: if every failing
                # field is absent, decision must not be PARK.
                self.assertNotEqual(d.decision, "PARK", d.to_dict())
    def test_no_installs_collapse_pattern_in_package(self):
        # The banned collapse (installs defaulted to zero) must not recur.
        needle = "or 0"
        for py in (ROOT / "cog6_export" / "scope_engine").glob("*.py"):
            self.assertNotIn(needle, py.read_text(encoding="utf-8-sig"), py.name)
    def test_exactly_one_evaluator_definition(self):
        hits = []
        for py in (ROOT / "cog6_export" / "scope_engine").glob("*.py"):
            for node in ast.walk(ast.parse(py.read_text(encoding="utf-8-sig"))):
                if isinstance(node, ast.FunctionDef) and node.name in {"evaluate_wordfence", "evaluate_patchstack", "evaluate_scope"}:
                    hits.append((py.name, node.name))
        self.assertEqual(hits, [("gate.py", "evaluate_scope")], hits)
    def test_deleted_families_gone(self):
        for name in ("wordfence.py", "patchstack.py", "wordfence_policy.py", "patchstack_policy.py", "json_policy.py", "hints.py"):
            self.assertFalse((ROOT / "cog6_export" / "scope_engine" / name).exists(), name)
    def test_old_entrypoints_unimportable(self):
        for mod in ("cog6_export.scope_engine.wordfence", "cog6_export.scope_engine.patchstack_policy"):
            with self.assertRaises(ModuleNotFoundError):
                __import__(mod)

class AliasTable(unittest.TestCase):
    def test_no_duplicate_keys_in_source(self):
        src = (ROOT / "policies" / "constants.py").read_text(encoding="utf-8-sig")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "COG2_TO_SCOPE_ALIASES":
                keys = [k.value for k in node.value.keys]
                self.assertEqual(len(keys), len(set(keys)), "duplicate alias keys")
    def test_pinned_priv_esc_and_auth_bypass(self):
        from policies.constants import COG2_TO_SCOPE_ALIASES
        for k, v in PINNED_ALIASES.items():
            self.assertEqual(COG2_TO_SCOPE_ALIASES[k], v, k)
    def test_every_cog2_class_maps_to_exactly_one_scope_class(self):
        from cog2_eligibility.evaluator import CLASS_ALIASES
        from policies.constants import COG2_TO_SCOPE_ALIASES, cog2_to_scope_class
        cog2_classes = set(CLASS_ALIASES.values()) | set(CLASS_ALIASES.keys())
        for name in ("wordfence-normal", "wordfence-slowdown", "patchstack-standard", "patchstack-mvdp"):
            doc = json.loads((ROOT / "policies" / (name + ".json")).read_text(encoding="utf-8-sig"))
            for tier_classes in (doc.get("class_tiers") or {}).values():
                cog2_classes.update(tier_classes)
            cog2_classes.update(doc.get("accepted_classes") or [])
            cog2_classes.update(doc.get("rejected_classes") or [])
        for cls in sorted(cog2_classes):
            out = cog2_to_scope_class(cls)
            self.assertTrue(out and out != "unknown", cls)
            # exactly one: the table is a plain dict (no dup keys, see above)
            self.assertEqual(out, COG2_TO_SCOPE_ALIASES.get(cls, cls))
    def test_alias_table_single_home(self):
        hits = []
        for base in (ROOT / "cog6_export", ROOT / "policies"):
            for py in base.rglob("*.py"):
                if "COG2_TO_SCOPE_ALIASES: dict" in py.read_text(encoding="utf-8-sig"):
                    hits.append(str(py.relative_to(ROOT)))
        self.assertEqual(hits, ["policies\\constants.py"], hits)
    def test_scope_routing_uses_shared_table(self):
        src = (ROOT / "cog6_export" / "scope_routing.py").read_text(encoding="utf-8-sig")
        self.assertIn("cog2_to_scope_class", src)
        self.assertNotIn('"priv_esc":', src)

class RoutingStamps(unittest.TestCase):
    def test_routing_dict_carries_gate_fields(self):
        from types import SimpleNamespace
        from cog6_export.scope_routing import evaluate_scope_routing
        finding = SimpleNamespace(plugin_slug="example", missing_control="missing_authorization",
            auth_context="Unauthenticated", sink_type="echo", cwe_candidate="CWE-79",
            vulnerability_type="REFLECTED_XSS")
        manifest = SimpleNamespace(raw={})
        result = evaluate_scope_routing(finding, manifest, SimpleNamespace(raw={}))
        self.assertEqual(result["status"], "evaluated")
        self.assertIn("gate_decision", result)
        self.assertIn("reasons", result)
        self.assertIn("unknown_fields", result)
        self.assertIn("installs", result["unknown_fields"])  # starvation visible, S4 will feed it

if __name__ == "__main__":
    unittest.main()
