"""Mutation harness (gap 10): seeded mutants must flip a killed (safe)
gate candidate back to open. Gate-level, following tests/test_mutation_controls.py
patterns. KILLED = gate stops killing after mutation. Threshold >= 0.8.
"""
from __future__ import annotations

import unittest

from cog4_gates.gates import (
    evaluate_all_gates,
    gate_g2_arbitrary_options_enhanced,
    gate_g6_sql_injection,
    gate_g7_xss_escaping,
    gate_g8_unserialize_exec,
    set_wordfence_decjan_mode,
)
from cog4_gates.models import CandidatePath
from tests.core.mutation.mutators import MUTATORS

KILL_THRESHOLD = 0.8


def _mk(cid, class_id, snippet, context="", metadata=None, source_node="$_GET['input']"):
    return CandidatePath(
        id=cid, class_id=class_id, engine="builtin",
        canonical_file="wp-content/plugins/test-plugin/test.php", line=42,
        source_node=source_node, intermediates=[], sink_node=snippet,
        snippet=snippet, context=context, hook="admin_post_test_hook",
        attack_roles=["subscriber"], metadata=metadata or {})


def _cap_metadata(capability="manage_options"):
    return {"attacker_role_evidence": {
        "provenance": "cog2_eligibility", "capability": capability,
        "roles_verified": True, "cannot_satisfy": True,
        "citations_verified": True, "attacker_roles": ["subscriber"]}}


# (name, class_id, safe_snippet, safe_context, metadata, gate_fn)
SAFE_CANDIDATES = [
    ("g6-prepared", "sql_injection",
     "$wpdb->query($wpdb->prepare('SELECT * FROM tbl WHERE id = %d', absint($_GET['id'])));",
     "", None, gate_g6_sql_injection),
    ("g6-static", "sql_injection",
     "$wpdb->query('SELECT count(*) FROM {$wpdb->posts}');", "", None, gate_g6_sql_injection),
    ("g7-esc_html", "xss", "echo esc_html($_GET['input']);", "<div>", None, gate_g7_xss_escaping),
    ("g7-escape", "xss", "echo esc_attr($_GET['input']);", "<div title='x'>", None, gate_g7_xss_escaping),
    ("g8-allowed_classes", "unserialize",
     "unserialize($data, ['allowed_classes' => false]);", "", None, gate_g8_unserialize_exec),
    ("g2-capguard", "arbitrary_options_update", "update_option($_GET['key'], $val);",
     "if (current_user_can('manage_options')) { update_option($_GET['key'], $val); }",
     _cap_metadata(), gate_g2_arbitrary_options_enhanced),
    ("g2-literal", "arbitrary_options_update", "update_option('safe_literal', $val);",
     "", None, gate_g2_arbitrary_options_enhanced),
]


def _mutated_source(snippet, context, mutated):
    """Rebuild the candidate text the mutators operate on (snippet + context)."""
    return (context + "\n" + snippet) if context else snippet


class TestMutationHarness(unittest.TestCase):
    def setUp(self):
        set_wordfence_decjan_mode(False)

    def tearDown(self):
        set_wordfence_decjan_mode(False)

    def test_safe_candidates_are_killed(self):
        for name, cls, snippet, ctx, meta, gate in SAFE_CANDIDATES:
            cand = _mk(name, cls, snippet, ctx, meta)
            self.assertTrue(gate(cand).killed, "%s safe candidate must be killed" % name)

    def test_guard_removal_and_sanitizer_swap_detected(self):
        # remove_guard on the capability-guarded candidate flips it open.
        msrc = "if (current_user_can('manage_options')) { update_option($_GET['key'], $val); }"
        mutated, _d, applied = MUTATORS["remove_guard"](msrc)
        self.assertTrue(applied)
        cand = _mk("m-guard", "arbitrary_options_update",
                   "update_option($_GET['key'], $val);", mutated)
        self.assertFalse(gate_g2_arbitrary_options_enhanced(cand).killed)
        # swap_sanitizer on escaped echo flips G7 open.
        mutated2, _d2, applied2 = MUTATORS["swap_sanitizer"]("echo esc_html($_GET['input']);")
        self.assertTrue(applied2)
        cand2 = _mk("m-sanitizer", "xss", mutated2, "<div>")
        self.assertFalse(gate_g7_xss_escaping(cand2).killed)

    def test_mutation_kill_rate(self):
        results = {}
        applicable = 0
        killed = 0
        for name, cls, snippet, ctx, meta, gate in SAFE_CANDIDATES:
            safe_src = _mutated_source(snippet, ctx, snippet)
            for mut_name, mut in MUTATORS.items():
                mutated_src, desc, applied = mut(safe_src)
                if not applied or mutated_src == safe_src:
                    results["%s:%s" % (name, mut_name)] = "SKIPPED"
                    continue
                applicable += 1
                cand = _mk("%s-%s" % (name, mut_name), cls, mutated_src,
                           mutated_src if mut_name == "remove_guard" else ctx,
                           meta if mut_name not in ("remove_guard", "weaken_cap") else None)
                # For guard-removal style mutants the guard evidence lives in
                # context/metadata; drop it so the gate sees the mutation.
                is_killed = not gate(cand).killed
                results["%s:%s" % (name, mut_name)] = "KILLED" if is_killed else "SURVIVED"
                if is_killed:
                    killed += 1
        print("MUTATION SUMMARY kill_rate=%s killed=%d applicable=%d results=%r"
              % (round(killed / applicable, 3) if applicable else 0, killed, applicable, results))
        self.assertGreater(applicable, 0)
        self.assertGreaterEqual(killed / applicable, KILL_THRESHOLD,
                                "kill rate below threshold: %r" % (results,))