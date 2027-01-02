"""Regression tests for entry-point tracing improvements (item 1).

Covers:
- builtin scanner widened context keeps handler-top guards in context
- cog4 gates resolve Class::CONST capability constants
- proof_producers accept manage_woocommerce as an admin cap
- cog5 reachability resolves constant caps and direct-file scripts
"""
from __future__ import annotations

import unittest

from cog4_gates.engines.builtin_scanner import _scan_file, _wide_context
from cog4_gates.gates import (
    _capability_condition_with_text,
    _capability_guard_dominates,
    _resolve_const_caps,
    _resolved_high_cap_match,
)
from cog4_gates.models import CandidatePath
from cog4_gates.proof_producers import produce_attacker_role_evidence
from cog5_agent.reachability import _CAP_CONST_RE, _classify_entry, _resolve_slice_consts


class WideContextTest(unittest.TestCase):
    def test_guard_at_handler_top_in_context(self):
        lines = ["<?php", "function handler() {"]
        for i in range(30):
            lines.append(f"    $x{i} = {i};")
        lines.insert(2, "    if (!current_user_can('manage_options')) { wp_die(); }")
        lines.append("    unlink($f);")
        lines.append("}")
        src = "\n".join(lines)
        sink_line = len(lines) - 1
        ctx, start = _wide_context(src, sink_line, lines=lines)
        self.assertIn("current_user_can('manage_options')", ctx)
        self.assertLessEqual(start, 3)

    def test_scanner_candidate_context_includes_guard(self):
        body = "\n".join(f"    $a{i} = {i};" for i in range(25))
        src = (
            "<?php\n"
            "function delete_gateway_handler() {\n"
            "    if (!current_user_can('manage_woocommerce')) { wp_die(); }\n"
            f"{body}\n"
            "    unlink($_POST['f']);\n"
            "}\n"
        )
        cands = _scan_file(src, "test.php", None, False)
        hits = [c for c in cands if c.class_id == "arbitrary_file_deletion"]
        self.assertTrue(hits, "expected a file-deletion candidate")
        self.assertIn("manage_woocommerce", hits[0].context)


class ConstCapGateTest(unittest.TestCase):
    def test_resolve_const_caps(self):
        text = "const OPT_COMMON_CAPABILITY = 'manage_options';"
        self.assertEqual(_resolve_const_caps(text), {"OPT_COMMON_CAPABILITY": "manage_options"})

    def test_resolved_high_cap_match(self):
        text = (
            "current_user_can(SNS_Count_Cache::OPT_COMMON_CAPABILITY) "
            "const OPT_COMMON_CAPABILITY = 'manage_options';"
        )
        m = _resolved_high_cap_match(text)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "manage_options")

    def test_capability_condition_with_const_text(self):
        cond = "!current_user_can(SNS_Count_Cache::OPT_COMMON_CAPABILITY)"
        text = cond + " const OPT_COMMON_CAPABILITY = 'manage_options';"
        matched, negated = _capability_condition_with_text(cond, text)
        self.assertTrue(matched)
        self.assertTrue(negated)

    def test_capability_guard_dominates_const_cap(self):
        src = (
            "<?php class C { const CAP = 'manage_options'; "
            "function h() { if (!current_user_can(self::CAP)) { wp_die(); } unlink($f); } }"
        )
        cand = CandidatePath(
            id="t1", class_id="arbitrary_file_deletion", engine="builtin",
            canonical_file="t.php", line=1, source_node="x",
            sink_node="unlink($f)", snippet="unlink($f)", context=src,
            intermediates=[],
            metadata={"context_start_line": 1},
        )
        self.assertTrue(_capability_guard_dominates(cand))


class ProofProducerTest(unittest.TestCase):
    def test_manage_woocommerce_is_admin_cap(self):
        src = (
            "<?php function h() { "
            "if (!current_user_can('manage_woocommerce')) { wp_die(); } unlink($f); }"
        )
        cand = CandidatePath(
            id="t2", class_id="arbitrary_file_deletion", engine="builtin",
            canonical_file="t.php", line=1, source_node="x",
            sink_node="unlink($f)", snippet="unlink($f)", context=src,
            intermediates=[],
            metadata={"context_start_line": 1},
            attack_roles=["subscriber"],
        )
        ev = produce_attacker_role_evidence(cand)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["capability"], "manage_woocommerce")


class ReachabilityConstCapTest(unittest.TestCase):
    def test_const_re_matches_and_resolves(self):
        code = "if (current_user_can(SNS_Count_Cache::OPT_COMMON_CAPABILITY)) {"
        m = _CAP_CONST_RE.search(code)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "OPT_COMMON_CAPABILITY")
        lines = [("sink", "download.php", 30, "require_once '../../../../wp-load.php';"),
                 ("sink", "download.php", 39, code),
                 ("class_guard", "sns.php", 354, "const OPT_COMMON_CAPABILITY = 'manage_options';")]
        consts = _resolve_slice_consts(lines)
        self.assertEqual(consts.get("OPT_COMMON_CAPABILITY"), "manage_options")

    def test_direct_file_classification(self):
        summary = {"entry_point": "download.php", "auth_context": "subscriber", "annotations": {}}
        lines = [("sink", "download.php", 30, "require_once '../../../../wp-load.php';"),
                 ("sink", "download.php", 38, "if (!empty($_POST['_wpnonce'])) { fopen($p,'rb'); }")]
        kind, name, base, unknowns = _classify_entry(summary, lines)
        self.assertEqual(kind, "direct_file")
        self.assertEqual(base, "unauthenticated")


if __name__ == "__main__":
    unittest.main()
