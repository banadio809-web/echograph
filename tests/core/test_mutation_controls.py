"""Synthetic positive/negative controls + kill-gate mutation testing (W3).

Provides ground-truth fixtures (known-true positive / known-true negative)
across Cog 4 gate classes, then mutates negative fixtures by weakening or
removing guards to prove each gate enforces dominance and context matching
rather than naive pattern matching.

Implements Items 353 (synthetic control generator) and 354 (mutation testing
for G1-G8 kill gates). Together these anchor the hash chain to truth: the
chain verifies receipt integrity, while these controls verify that a kill
receipt actually corresponds to a real, unguarded vulnerability.
"""

from __future__ import annotations

import unittest

from cog4_gates.gates import (
    evaluate_all_gates,
    gate_g0_wordfence_scope,
    gate_g2_arbitrary_options_enhanced,
    gate_g6_sql_injection,
    gate_g7_xss_escaping,
    gate_g8_unserialize_exec,
    set_wordfence_decjan_mode,
)
from cog4_gates.models import CandidatePath


def _mk_candidate(
    *,
    cid: str,
    class_id: str,
    snippet: str,
    context: str = "",
    engine: str = "builtin",
    canonical_file: str = "wp-content/plugins/test-plugin/test.php",
    line: int = 42,
    source_node: str = "$_GET['input']",
    intermediates: list[str] | None = None,
    hook: str = "admin_post_test_hook",
    attack_roles: list[str] | None = None,
    metadata: dict | None = None,
) -> CandidatePath:
    """Build a CandidatePath fixture for gate testing."""
    return CandidatePath(
        id=cid,
        class_id=class_id,
        engine=engine,
        canonical_file=canonical_file,
        line=line,
        source_node=source_node,
        intermediates=intermediates or [],
        sink_node=snippet,
        snippet=snippet,
        context=context,
        hook=hook,
        attack_roles=attack_roles or ["subscriber"],
        metadata=metadata or {},
    )


def _mk_metadata(
    *,
    capability: str = "manage_options",
    roles_verified: bool = True,
    cannot_satisfy: bool = True,
    citations_verified: bool = True,
    provenance: str = "cog2_eligibility",
) -> dict:
    """Build attacker_role_evidence metadata for dominance-proven guards."""
    return {
        "attacker_role_evidence": {
            "provenance": provenance,
            "capability": capability,
            "roles_verified": roles_verified,
            "cannot_satisfy": cannot_satisfy,
            "citations_verified": citations_verified,
            "attacker_roles": ["subscriber"],
        },
    }


class TestSyntheticControls(unittest.TestCase):
    """Known-true positive / known-true negative fixtures across gate classes."""

    # ------------------------------------------------------------------
    # G6 SQLi controls
    # ------------------------------------------------------------------
    def test_g6_positive_unguarded_sqli_is_not_killed(self) -> None:
        """Unguarded $wpdb->query with direct $_GET interpolation -> OPEN (not killed by G6)."""
        cand = _mk_candidate(
            cid="g6-pos-sqli",
            class_id="sql_injection",
            snippet="$wpdb->query(\"SELECT * FROM {$wpdb->posts} WHERE id = $_GET['id']\");",
            context="",
        )
        decision = gate_g6_sql_injection(cand)
        self.assertFalse(decision.killed, f"G6 should not kill unguarded SQLi: {decision.detail}")

    def test_g6_negative_prepared_statement_is_killed(self) -> None:
        """$wpdb->prepare with %s placeholder -> KILLED (prepared statement safe)."""
        cand = _mk_candidate(
            cid="g6-neg-prepared",
            class_id="sql_injection",
            snippet=(
                "$wpdb->query($wpdb->prepare(\"SELECT * FROM {$wpdb->posts} "
                "WHERE id = %d\", absint($_GET['id'])));"
            ),
            context="",
        )
        decision = gate_g6_sql_injection(cand)
        self.assertTrue(decision.killed, f"G6 should kill prepared statement: {decision.detail}")
        self.assertEqual(decision.gate_id, "G6")

    def test_g6_negative_static_sql_is_killed(self) -> None:
        """Static SQL with only $wpdb table props -> KILLED."""
        cand = _mk_candidate(
            cid="g6-neg-static",
            class_id="sql_injection",
            snippet="$wpdb->query('SELECT count(*) FROM {$wpdb->posts}');",
            context="",
        )
        decision = gate_g6_sql_injection(cand)
        self.assertTrue(decision.killed, f"G6 should kill static SQL: {decision.detail}")

    # ------------------------------------------------------------------
    # G7 XSS controls
    # ------------------------------------------------------------------
    def test_g7_positive_unescaped_echo_is_not_killed(self) -> None:
        """echo $_GET['input'] without escaping -> OPEN (not killed by G7)."""
        cand = _mk_candidate(
            cid="g7-pos-xss",
            class_id="xss",
            snippet="echo $_GET['input'];",
            context="<div>",
        )
        decision = gate_g7_xss_escaping(cand)
        self.assertFalse(decision.killed, f"G7 should not kill unescaped echo: {decision.detail}")

    def test_g7_negative_escaped_echo_is_killed(self) -> None:
        """echo esc_html($_GET['input']) -> KILLED (properly escaped)."""
        cand = _mk_candidate(
            cid="g7-neg-escaped",
            class_id="xss",
            snippet="echo esc_html($_GET['input']);",
            context="<div>",
        )
        decision = gate_g7_xss_escaping(cand)
        self.assertTrue(decision.killed, f"G7 should kill escaped echo: {decision.detail}")
        self.assertEqual(decision.gate_id, "G7")

    def test_g7_negative_absint_numeric_is_killed(self) -> None:
        """echo absint($_GET['id']) -> KILLED (numeric cast clears XSS)."""
        cand = _mk_candidate(
            cid="g7-neg-absint",
            class_id="xss",
            snippet="echo absint($_GET['id']);",
            context="<div>",
            source_node="$_GET['id']",
        )
        decision = gate_g7_xss_escaping(cand)
        self.assertTrue(decision.killed, f"G7 should kill absint-cast echo: {decision.detail}")

    # ------------------------------------------------------------------
    # G8 unserialize controls
    # ------------------------------------------------------------------
    def test_g8_positive_unrestricted_unserialize_is_not_killed(self) -> None:
        """unserialize($_GET['data']) without allowed_classes => false -> OPEN."""
        cand = _mk_candidate(
            cid="g8-pos-unserialize",
            class_id="unserialize",
            snippet="unserialize($_GET['data']);",
            context="",
        )
        decision = gate_g8_unserialize_exec(cand)
        self.assertFalse(decision.killed, f"G8 should not kill unrestricted unserialize: {decision.detail}")

    def test_g8_negative_allowed_classes_false_is_killed(self) -> None:
        """unserialize($data, ['allowed_classes' => false]) -> KILLED."""
        cand = _mk_candidate(
            cid="g8-neg-safe",
            class_id="unserialize",
            snippet="unserialize($data, ['allowed_classes' => false]);",
            context="",
        )
        decision = gate_g8_unserialize_exec(cand)
        self.assertTrue(decision.killed, f"G8 should kill safe unserialize: {decision.detail}")
        self.assertEqual(decision.gate_id, "G8")

    # ------------------------------------------------------------------
    # G2 options update controls
    # ------------------------------------------------------------------
    def test_g2_positive_dangerous_option_is_not_killed(self) -> None:
        """update_option($_GET['key'], $val) with dangerous key -> OPEN."""
        cand = _mk_candidate(
            cid="g2-pos-option",
            class_id="arbitrary_options_update",
            snippet="update_option($_GET['key'], $val);",
            context="",
        )
        decision = gate_g2_arbitrary_options_enhanced(cand)
        self.assertFalse(decision.killed, f"G2 should not kill dangerous option update: {decision.detail}")

    def test_g2_negative_safe_literal_option_is_killed(self) -> None:
        """update_option('safe_literal', $val) -> KILLED (static safe option name)."""
        cand = _mk_candidate(
            cid="g2-neg-safe",
            class_id="arbitrary_options_update",
            snippet="update_option('safe_literal', $val);",
            context="",
        )
        decision = gate_g2_arbitrary_options_enhanced(cand)
        self.assertTrue(decision.killed, f"G2 should kill safe literal option: {decision.detail}")
        self.assertEqual(decision.gate_id, "G2")


class TestKillGateMutation(unittest.TestCase):
    """Mutation testing for G1-G8: weaken guards on negative fixtures, assert
    gates stop killing (proving gates check guards rather than pattern match).
    """

    def setUp(self) -> None:
        set_wordfence_decjan_mode(False)

    # ------------------------------------------------------------------
    # G6 mutation: prepared statement -> raw interpolated query
    # ------------------------------------------------------------------
    def test_g6_mutation_prepare_to_raw_query(self) -> None:
        """Remove $wpdb->prepare() wrapper; gate must stop killing."""
        safe = _mk_candidate(
            cid="g6-mut-safe",
            class_id="sql_injection",
            snippet="$wpdb->query($wpdb->prepare('SELECT * FROM tbl WHERE id = %d', absint($_GET['id'])));",
            context="",
        )
        self.assertTrue(gate_g6_sql_injection(safe).killed)

        mutated = _mk_candidate(
            cid="g6-mut-mutated",
            class_id="sql_injection",
            snippet="$wpdb->query(\"SELECT * FROM tbl WHERE id = \" . $_GET['id']);",
            context="",
        )
        self.assertFalse(gate_g6_sql_injection(mutated).killed, "Mutated raw query must not be killed")

    def test_g6_mutation_static_to_interpolated(self) -> None:
        """Make static SQL interpolate a variable; gate must stop killing."""
        safe = _mk_candidate(
            cid="g6-mut2-safe",
            class_id="sql_injection",
            snippet="$wpdb->query('SELECT count(*) FROM {$wpdb->posts}');",
            context="",
        )
        self.assertTrue(gate_g6_sql_injection(safe).killed)

        mutated = _mk_candidate(
            cid="g6-mut2-mutated",
            class_id="sql_injection",
            snippet="$wpdb->query(\"SELECT count(*) FROM {$wpdb->posts} WHERE id = $id\");",
            context="$id = $_GET['id'];",
        )
        self.assertFalse(gate_g6_sql_injection(mutated).killed, "Mutated interpolated SQL must not be killed")

    # ------------------------------------------------------------------
    # G7 mutation: esc_html -> no escaping / esc_html inside attribute
    # ------------------------------------------------------------------
    def test_g7_mutation_remove_escaping(self) -> None:
        """Remove esc_html() wrapper; gate must stop killing."""
        safe = _mk_candidate(
            cid="g7-mut-safe",
            class_id="xss",
            snippet="echo esc_html($_GET['input']);",
            context="<div>",
        )
        self.assertTrue(gate_g7_xss_escaping(safe).killed)

        mutated = _mk_candidate(
            cid="g7-mut-mutated",
            class_id="xss",
            snippet="echo $_GET['input'];",
            context="<div>",
        )
        self.assertFalse(gate_g7_xss_escaping(mutated).killed, "Mutated unescaped echo must not be killed")

    def test_g7_mutation_esc_attr_in_attribute_context(self) -> None:
        """esc_attr() inside <script> context must not kill (wrong context)."""
        safe = _mk_candidate(
            cid="g7-mut2-safe",
            class_id="xss",
            snippet="echo esc_attr($_GET['input']);",
            context="<div title='x'>",
        )
        # esc_attr is correct for attribute context
        self.assertTrue(gate_g7_xss_escaping(safe).killed)

        mutated = _mk_candidate(
            cid="g7-mut2-mutated",
            class_id="xss",
            snippet="echo esc_attr($_GET['input']);",
            context="<script>var x = '...</script>",
        )
        # esc_attr inside <script> is wrong context -> not killed
        self.assertFalse(gate_g7_xss_escaping(mutated).killed, "Mutated wrong-context esc_attr must not be killed")

    # ------------------------------------------------------------------
    # G8 mutation: allowed_classes => false removed
    # ------------------------------------------------------------------
    def test_g8_mutation_remove_allowed_classes(self) -> None:
        """Remove ['allowed_classes' => false]; gate must stop killing."""
        safe = _mk_candidate(
            cid="g8-mut-safe",
            class_id="unserialize",
            snippet="unserialize($data, ['allowed_classes' => false]);",
            context="",
        )
        self.assertTrue(gate_g8_unserialize_exec(safe).killed)

        mutated = _mk_candidate(
            cid="g8-mut-mutated",
            class_id="unserialize",
            snippet="unserialize($data);",
            context="",
        )
        self.assertFalse(
            gate_g8_unserialize_exec(mutated).killed,
            "Mutated unserialize without restriction must not be killed",
        )

    def test_g8_mutation_allowed_classes_true(self) -> None:
        """allowed_classes => true must not kill (does not restrict)."""
        mutated = _mk_candidate(
            cid="g8-mut-true",
            class_id="unserialize",
            snippet="unserialize($data, ['allowed_classes' => true]);",
            context="",
        )
        self.assertFalse(gate_g8_unserialize_exec(mutated).killed, "allowed_classes => true must not be killed")

    # ------------------------------------------------------------------
    # G2 mutation: high capability guard removed
    # ------------------------------------------------------------------
    def test_g2_mutation_remove_capability_guard(self) -> None:
        """Remove current_user_can('manage_options') guard; gate must stop killing."""
        meta = _mk_metadata(capability="manage_options")
        safe_ctx = "if (current_user_can('manage_options')) { update_option($_GET['key'], $val); }"
        safe = _mk_candidate(
            cid="g2-mut-safe",
            class_id="arbitrary_options_update",
            snippet="update_option($_GET['key'], $val);",
            context=safe_ctx,
            metadata=meta,
        )
        self.assertTrue(
            gate_g2_arbitrary_options_enhanced(safe).killed,
            "Safe candidate with capability guard should be killed",
        )

        mutated = _mk_candidate(
            cid="g2-mut-mutated",
            class_id="arbitrary_options_update",
            snippet="update_option($_GET['key'], $val);",
            context="update_option($_GET['key'], $val);",
        )
        self.assertFalse(
            gate_g2_arbitrary_options_enhanced(mutated).killed,
            "Mutated unguarded option update must not be killed",
        )

    # ------------------------------------------------------------------
    # G0 mutation: decjan mode on/off
    # ------------------------------------------------------------------
    def test_g0_mutation_decjan_on_kills_out_of_scope(self) -> None:
        """With decjan mode on, non-accepted class (sqli) is killed by G0."""
        set_wordfence_decjan_mode(True)
        cand = _mk_candidate(
            cid="g0-mut-sqli",
            class_id="sql_injection",
            snippet="$wpdb->query($_GET['q']);",
            context="",
        )
        decision = gate_g0_wordfence_scope(cand)
        self.assertTrue(decision.killed, "G0 decjan should kill out-of-scope sqli")
        self.assertEqual(decision.gate_id, "G0")

        set_wordfence_decjan_mode(False)
        decision2 = gate_g0_wordfence_scope(cand)
        self.assertFalse(decision2.killed, "G0 off should keep sqli open")

    def test_g0_mutation_decjan_on_accepted_class_open(self) -> None:
        """With decjan mode on, accepted class (rce) is kept open by G0."""
        set_wordfence_decjan_mode(True)
        cand = _mk_candidate(
            cid="g0-mut-rce",
            class_id="rce",
            snippet="eval($_GET['code']);",
            context="",
        )
        decision = gate_g0_wordfence_scope(cand)
        self.assertFalse(decision.killed, "G0 decjan should keep accepted rce open")
        set_wordfence_decjan_mode(False)

    # ------------------------------------------------------------------
    # Full pipeline: positive survives all gates, negative killed by at least one
    # ------------------------------------------------------------------
    def test_pipeline_positive_survives(self) -> None:
        """An unguarded SQLi candidate survives all gates (KEEP OPEN)."""
        cand = _mk_candidate(
            cid="pipe-pos",
            class_id="sql_injection",
            snippet="$wpdb->query(\"SELECT * FROM tbl WHERE id = $_GET['id']\");",
            context="",
        )
        decision = evaluate_all_gates(cand, wordfence_decjan_mode=False)
        self.assertFalse(decision.killed, "Unguarded SQLi should survive all gates")

    def test_pipeline_negative_killed(self) -> None:
        """A fully-guarded candidate is killed by at least one gate."""
        cand = _mk_candidate(
            cid="pipe-neg",
            class_id="xss",
            snippet="echo esc_html($_GET['input']);",
            context="<div>",
        )
        decision = evaluate_all_gates(cand, wordfence_decjan_mode=False)
        self.assertTrue(decision.killed, "Escaped XSS should be killed by G7")


if __name__ == "__main__":
    unittest.main()
