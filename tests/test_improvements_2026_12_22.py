from __future__ import annotations

import unittest
from pathlib import Path

from cog3_graph import cpg_analyzer
from cog4_gates.engines import cpg_scanner
from cog4_gates.gates import (
    evaluate_all_gates,
    gate_g3_reachability,
    gate_g6_sql_injection,
    gate_g7_xss_escaping,
    gate_g9_sanitizer_aware,
    get_sanitizer_evidence,
)
from cog4_gates.models import CandidatePath


class TestImprovements20261222(unittest.TestCase):
    def test_g3_capability_guard_does_not_suppress_csrf_without_nonce(self) -> None:
        proof = {
            "provenance": "cog3_graph",
            "capability": "manage_options",
            "attacker_roles": ["subscriber"],
            "roles_verified": True,
            "cannot_satisfy": True,
            "citations_verified": True,
        }
        cand = CandidatePath(
            id="cand_csrf_1",
            class_id="csrf",
            engine="builtin",
            canonical_file="admin/settings.php",
            line=10,
            source_node="$_POST['action']",
            intermediates=[],
            sink_node="update_option('my_flag', 1);",
            snippet="update_option('my_flag', 1);",
            context="if (!current_user_can('manage_options')) { return; }\nupdate_option('my_flag', 1);",
            attack_roles=["subscriber"],
            metadata={"attacker_role_evidence": proof},
        )
        decision = gate_g3_reachability(cand)
        self.assertFalse(decision.killed)

    def test_g3_is_admin_never_satisfies_high_cap_guard(self) -> None:
        cand = CandidatePath(
            id="cand_is_admin_1",
            class_id="sql_injection",
            engine="builtin",
            canonical_file="includes/query.php",
            line=12,
            source_node="$_GET['id']",
            intermediates=[],
            sink_node="$wpdb->query($sql);",
            snippet="$wpdb->query($sql);",
            context="if (!is_admin()) { return; }\n$wpdb->query($sql);",
            attack_roles=["unauthenticated"],
        )
        decision = gate_g3_reachability(cand)
        self.assertFalse(decision.killed)

    def test_g6_rejects_double_quoted_variable_interpolation_in_prepare(self) -> None:
        cand = CandidatePath(
            id="cand_sqli_dq_1",
            class_id="sql_injection",
            engine="builtin",
            canonical_file="includes/search.php",
            line=20,
            source_node="$_GET['term']",
            intermediates=["$var"],
            sink_node='$wpdb->get_results($wpdb->prepare("SELECT * FROM wp_posts WHERE post_title = $var AND id = %d", $id));',
            snippet='$wpdb->get_results($wpdb->prepare("SELECT * FROM wp_posts WHERE post_title = $var AND id = %d", $id));',
            context="",
        )
        decision = gate_g6_sql_injection(cand)
        self.assertFalse(decision.killed)

    def test_g6_accepts_single_quoted_literal_prepare(self) -> None:
        cand = CandidatePath(
            id="cand_sqli_sq_1",
            class_id="sql_injection",
            engine="builtin",
            canonical_file="includes/search.php",
            line=25,
            source_node="$_GET['id']",
            intermediates=[],
            sink_node="$wpdb->get_results($wpdb->prepare('SELECT * FROM wp_posts WHERE id = %d', $id));",
            snippet="$wpdb->get_results($wpdb->prepare('SELECT * FROM wp_posts WHERE id = %d', $id));",
            context="",
        )
        decision = gate_g6_sql_injection(cand)
        self.assertTrue(decision.killed)
        self.assertEqual(decision.reason_code, "PREPARED_STATEMENT_SAFE")

    def test_g7_mixed_escaped_and_raw_concat_stays_open(self) -> None:
        cand = CandidatePath(
            id="cand_xss_mixed_1",
            class_id="xss",
            engine="builtin",
            canonical_file="templates/view.php",
            line=8,
            source_node="$_GET['a']",
            intermediates=[],
            sink_node="echo esc_attr($_GET['a']) . $_GET['raw_b'];",
            snippet="echo esc_attr($_GET['a']) . $_GET['raw_b'];",
            context="",
        )
        decision = gate_g7_xss_escaping(cand)
        self.assertFalse(decision.killed)

    def test_g7_stripslashes_does_not_clear_xss(self) -> None:
        cand = CandidatePath(
            id="cand_xss_strip_1",
            class_id="xss",
            engine="builtin",
            canonical_file="templates/view.php",
            line=14,
            source_node="$_POST['msg']",
            intermediates=[],
            sink_node="echo stripslashes($_POST['msg']);",
            snippet="echo stripslashes($_POST['msg']);",
            context="",
        )
        decision = gate_g7_xss_escaping(cand)
        self.assertFalse(decision.killed)

    def test_sanitize_text_field_never_clears_path_traversal_or_file_deletion(self) -> None:
        self.assertEqual(get_sanitizer_evidence("sanitize_text_field", "path"), "does_not_clear")
        self.assertEqual(get_sanitizer_evidence("sanitize_text_field", "file_deletion"), "does_not_clear")
        self.assertEqual(get_sanitizer_evidence("sanitize_text_field", "arbitrary_file_deletion"), "does_not_clear")

        cand = CandidatePath(
            id="cand_del_1",
            class_id="arbitrary_file_deletion",
            engine="builtin",
            canonical_file="includes/files.php",
            line=30,
            source_node="$_POST['file']",
            intermediates=[],
            sink_node="unlink(sanitize_text_field($_POST['file']));",
            snippet="unlink(sanitize_text_field($_POST['file']));",
            context="",
            metadata={
                "sanitizer_proof": {
                    "status": "clears",
                    "provenance": "cog3_graph",
                    "vulnerability_type": "path",
                    "sanitizer": "sanitize_text_field",
                    "sink_argument": "$_POST['file']",
                    "tainted_argument": "$_POST['file']",
                    "taint_relation_proven": True,
                    "sink_argument_proven": True,
                    "context_proven": True,
                    "citations_verified": True,
                    "cited_locations_exist": True,
                }
            },
        )
        self.assertFalse(gate_g9_sanitizer_aware(cand).killed)
        self.assertFalse(evaluate_all_gates(cand).killed)

    def test_cpg_invariants_is_admin_and_idor_int_cast(self) -> None:
        self.assertIn("is_admin", cpg_analyzer.NON_AUTH_GATE_FUNCTIONS)
        self.assertIn("is_admin", cpg_scanner.NON_AUTH_GATE_FUNCTIONS)
        self.assertFalse(cpg_analyzer._stmt_sanitizes_var("$id = absint($_GET['id']);", "idor"))
        self.assertFalse(cpg_analyzer._stmt_sanitizes_var("$id = intval($_GET['id']);", "arbitrary_file_deletion"))
        self.assertTrue(cpg_analyzer._stmt_sanitizes_var("$id = intval($_GET['id']);", "sql_injection"))

    def test_dockerfile_psalm_version_matches_runner(self) -> None:
        dockerfile = (Path(__file__).resolve().parent.parent / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("vimeo/psalm:^7.0", dockerfile)
        self.assertNotIn("vimeo/psalm:^6.0", dockerfile)


if __name__ == "__main__":
    unittest.main()
