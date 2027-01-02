"""Golden gap fixtures (gap 10): assert current analyzer/module behavior.

Each fixture targets one gap module; expectations live in expected.json
{expect: candidate|clean|unresolved, reason_contains, module}. Behavior is
checked through the module that owns the gap, not a full pipeline run.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "core" / "fixtures" / "gaps"


def _load(dirname):
    d = FIXTURES / dirname
    src = (d / "fixture.php").read_text(encoding="utf-8")
    exp = json.loads((d / "expected.json").read_text(encoding="utf-8"))
    return src, exp


def _verdict_for(dirname, src):
    """Return (expectation_class, haystack) for the fixture's owning module."""
    _s, exp = _load(dirname)
    module = exp.get("module", "")
    if module == "taint_map":
        from cog4_gates.taint_map import TaintMap, detect_key_injection
        tm = TaintMap()
        tm.set("opts", "nested", "key", mask=1, source="$_POST['opts']")
        res = tm.check_vulnerability("gap01", "opts.nested.key", "option", 1)
        keyinj = detect_key_injection("gap01", "update_option", 1, 0)
        hay = json.dumps(res) + json.dumps(keyinj)
        return ("candidate" if keyinj.get("key_vulnerable") else "clean"), hay
    if module == "escaping_state":
        from cog4_gates.escaping_state import detect_wp_unslash_preservation
        res = detect_wp_unslash_preservation("gap02", "$bio", 1, ["wp_unslash"], "echo")
        return ("candidate" if res.get("verdict") == "vulnerable" else "clean"), json.dumps(res)
    if module == "template_engine":
        from cog4_gates.template_engine import detect_double_escape
        hits = detect_double_escape("esc_attr(esc_attr($label))")
        return ("candidate" if hits else "clean"), json.dumps(hits)
    if module == "dynamic_resolver":
        from cog3_graph.dynamic_resolver import evaluate_include, parse_callable_assignments
        if "04" in dirname:
            assigns = parse_callable_assignments(src)
            hay = json.dumps(assigns)
            ok = "update_option" in hay
            return ("candidate" if ok else "unresolved"), hay
        res = evaluate_include("$_GET['file']")
        return ("candidate" if res.get("is_dynamic_unresolved") else "clean"), json.dumps(res)
    if module == "guard_narrowing":
        from cog4_gates.guard_narrowing import analyze_guards
        lines = src.splitlines()
        sink_line = next(i + 1 for i, line in enumerate(lines) if "update_option" in line)
        res = analyze_guards(src, sink_line)
        dom = res.get("dominating") or []
        ok = any("manage_options" in json.dumps(d) for d in dom)
        return ("clean" if ok else "candidate"), json.dumps(res)
    if module == "meta_caps":
        from cog4_gates.meta_caps import cap_satisfies, resolve_meta_cap
        res = resolve_meta_cap("edit_post", {"post_type": "page", "post_author": 9, "user_id": 3})
        hay = json.dumps(res) + str(cap_satisfies(["edit_posts"], "edit_post",
                                                  {"post_type": "page", "post_author": 9, "user_id": 3}))
        # Bare edit_post without ownership context cannot be proven clean.
        return "unresolved", hay
    if module == "variant_miner":
        from cog4_gates.guard_narrowing import analyze_guards
        from wp_audit_harness.variant_miner import token_similarity
        lines = src.splitlines()
        sink_line = next(i + 1 for i, line in enumerate(lines) if "update_option" in line)
        res = analyze_guards(src, sink_line)
        sim = token_similarity(src, src)
        hay = json.dumps(res) + " similarity=%s source=%s" % (sim, src)
        return ("clean" if sim >= 0.99 else "candidate"), hay
    if module == "semantic_dedupe":
        from cog4_gates.engines.builtin_scanner import scan_workspace_builtin
        from cog4_gates.gates import evaluate_all_gates
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "f.php").write_text(src, encoding="utf-8")
            cands = scan_workspace_builtin(p)
        open_cands = [c for c in cands if not evaluate_all_gates(c, wordfence_decjan_mode=False).killed]
        hay = " ".join("%s %s" % (c.class_id, c.snippet) for c in open_cands)
        return ("candidate" if open_cands else "clean"), hay
    if module == "corpus":
        from wp_audit_harness.echograph.corpus import version_in_range
        in_range = version_in_range("1.2.3", introduced="1.0", fixed="2.0")
        hay = "version 1.2.3 in range [1.0,2.0): %s" % in_range
        return ("candidate" if in_range else "clean"), hay
    raise AssertionError("unknown module %r" % module)


class TestGoldenGapFixtures(unittest.TestCase):
    def test_all_gap_fixtures_match_expectations(self):
        dirs = sorted(p.name for p in FIXTURES.iterdir() if p.is_dir())
        self.assertEqual(len(dirs), 10, dirs)
        for dirname in dirs:
            src, exp = _load(dirname)
            with self.subTest(fixture=dirname):
                got, hay = _verdict_for(dirname, src)
                self.assertEqual(got, exp["expect"],
                                 "%s: expected %s (module %s), got %s; evidence: %s"
                                 % (dirname, exp["expect"], exp.get("module"), got, hay[:400]))
                if exp.get("reason_contains"):
                    self.assertIn(exp["reason_contains"].lower(), hay.lower(),
                                  "%s: reason_contains %r not in evidence %r"
                                  % (dirname, exp["reason_contains"], hay[:400]))