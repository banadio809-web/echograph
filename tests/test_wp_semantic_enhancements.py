from __future__ import annotations

import unittest

from cog4_gates.gates import (
    AGENT_KILL_REQUIREMENTS,
    BLOCKLIST_AS_KILLING,
    DANGEROUS_KEY_SUFFIXES,
    SAFE_OPTION_NAMES,
    adjust_confidence_with_witnesses,
    detect_second_order_flow,
    detect_wordpress_sink_patterns,
    gate_g2_arbitrary_options_enhanced,
    gate_g2a_user_meta_key_control,
    gate_g3_reachability,
    gate_g4_lfi_autoloader,
    gate_g6_sql_injection,
    gate_g7_xss_escaping,
    gate_g8_unserialize_exec,
    gate_g9_sanitizer_aware,
    gate_g5_privesc_sink,
    get_sanitizer_evidence,
    get_slash_state_evidence,
    get_sink_class_precision,
    semantic_fingerprint,
    update_sink_class_stats,
    validate_agent_kill_recommendation,
)
from cog4_gates.models import CandidatePath


def _candidate(
    class_id: str,
    snippet: str,
    *,
    context: str = "",
    source: str = "$_POST['value']",
    line: int = 1,
) -> CandidatePath:
    return CandidatePath(
        id="test-candidate",
        class_id=class_id,
        engine="builtin",
        canonical_file="plugin.php",
        line=line,
        source_node=source,
        intermediates=[],
        sink_node=snippet,
        snippet=snippet,
        context=context,
    )


class WordPressSemanticEnhancementTests(unittest.TestCase):
    def test_sanitizer_evidence_is_vulnerability_specific(self):
        self.assertEqual(get_sanitizer_evidence("absint", "sql"), "clears")
        self.assertEqual(get_sanitizer_evidence("sanitize_text_field", "sql"), "does_not_clear")
        self.assertEqual(get_sanitizer_evidence("esc_attr", "shortcode"), "does_not_clear")

    def test_privilege_bearing_option_names_remain_open(self):
        self.assertFalse(BLOCKLIST_AS_KILLING)
        self.assertIn("_capabilities", DANGEROUS_KEY_SUFFIXES)
        self.assertIn("_site_transient_timeout", SAFE_OPTION_NAMES)
        for key in ("role", "wp_capabilities", "wp_2_capabilities", "custom_user_level"):
            with self.subTest(key=key):
                candidate = _candidate(
                    "arbitrary_options_update",
                    f"update_option('{key}', $_POST['value']);",
                )
                self.assertFalse(gate_g2_arbitrary_options_enhanced(candidate).killed)

    def test_allowlisted_option_name_remains_open(self):
        candidate = _candidate(
            "arbitrary_options_update",
            "update_option('_site_transient_timeout', $timeout);",
        )
        self.assertFalse(gate_g2_arbitrary_options_enhanced(candidate).killed)
        ordinary = _candidate(
            "arbitrary_options_update",
            "update_option('plugin_counter', $timeout);",
        )
        self.assertTrue(gate_g2_arbitrary_options_enhanced(ordinary).killed)

    def test_unknown_slash_state_does_not_clear_option_candidate(self):
        candidate = _candidate(
            "arbitrary_options_update",
            "update_option($option_name, $value);",
            context="$option_name = $_POST['name'];",
        )
        candidate.metadata["slash_state"] = "unknown_slash_state"
        decision = gate_g2_arbitrary_options_enhanced(candidate)
        self.assertFalse(decision.killed)

    def test_unrelated_or_nonterminating_capability_check_does_not_clear(self):
        candidate = _candidate(
            "arbitrary_options_update",
            "update_option('wp_capabilities', $_POST['role']);",
            context=(
                "if (current_user_can('manage_options')) { return; }\n"
                "update_option('wp_capabilities', $_POST['role']);"
            ),
        )
        self.assertFalse(gate_g2_arbitrary_options_enhanced(candidate).killed)

        protected = _candidate(
            "arbitrary_options_update",
            "update_option($option_name, $_POST['value']);",
            context=(
                "if (!current_user_can('manage_options')) { wp_die('Forbidden'); }\n"
                "$option_name = $_POST['name'];\n"
                "update_option($option_name, $_POST['value']);"
            ),
        )
        self.assertFalse(gate_g2_arbitrary_options_enhanced(protected).killed)
        protected.attack_roles.append("subscriber")
        protected.metadata["attacker_role_evidence"] = {
            "provenance": "cog2_eligibility",
            "capability": "manage_options",
            "attacker_roles": ["subscriber"],
            "roles_verified": True,
            "cannot_satisfy": True,
            "citations_verified": True,
        }
        self.assertTrue(gate_g2_arbitrary_options_enhanced(protected).killed)

        capability_only = _candidate(
            "local_file_inclusion",
            "include $_GET['file'];",
            context=(
                "if (!current_user_can('manage_options')) { wp_die(); }\n"
                "include $_GET['file'];"
            ),
            source="$_GET['file']",
        )
        self.assertFalse(gate_g3_reachability(capability_only).killed)
        capability_only.attack_roles.append("subscriber")
        capability_only.metadata["attacker_role_evidence"] = {
            "provenance": "cog3_graph",
            "capability": "manage_options",
            "attacker_roles": ["subscriber"],
            "roles_verified": True,
            "cannot_satisfy": True,
            "citations_verified": True,
        }
        self.assertTrue(gate_g3_reachability(capability_only).killed)

        duplicate_in_comment = _candidate(
            "local_file_inclusion",
            "include $path;",
            context=(
                "// include $path;\n"
                "if (!current_user_can('manage_options')) { wp_die(); }\n"
                "include $path;"
            ),
            source="$_GET['file']",
            line=3,
        )
        duplicate_in_comment.metadata["context_start_line"] = 1
        duplicate_in_comment.attack_roles.append("subscriber")
        duplicate_in_comment.metadata["attacker_role_evidence"] = {
            "provenance": "cog3_graph",
            "capability": "manage_options",
            "attacker_roles": ["subscriber"],
            "roles_verified": True,
            "cannot_satisfy": True,
            "citations_verified": True,
        }
        self.assertTrue(gate_g3_reachability(duplicate_in_comment).killed)

    def test_allowlist_must_dominate_sink_and_have_literal_provenance(self):
        unrelated = _candidate(
            "path_traversal",
            "include $_GET['file'];",
            context=(
                "$allowed = $_POST['allowed'];\n"
                "if (in_array($key, $allowed, true)) { log_access(); }\n"
                "include $_GET['file'];"
            ),
        )
        self.assertFalse(gate_g3_reachability(unrelated).killed)

        guarded = _candidate(
            "path_traversal",
            "include $file;",
            context=(
                "$file = $_GET['file'];\n"
                "if (!in_array($file, ['a.php', 'b.php'], true)) { wp_die(); }\n"
                "include $file;"
            ),
            source="$_GET['file']",
        )
        guarded.metadata["path_allowlist_proof"] = {
            "provenance": "cog3_graph",
            "same_value_proven": True,
            "literal_allowlist_verified": True,
            "containment_proven": True,
            "boundary_separator_checked": True,
            "symlink_policy_verified": True,
            "dominates_sink": True,
            "failure_halts": True,
            "citations_verified": True,
            "cited_locations_exist": True,
            "sink_argument": "$file",
        }
        self.assertTrue(gate_g3_reachability(guarded).killed)

    def test_path_sanitizers_and_unrelated_realpath_do_not_clear(self):
        basename_only = _candidate(
            "path_traversal",
            "include $path;",
            context="$path = basename($_GET['file']);\nif (strpos($path, $base) === 0) { log(); }",
        )
        self.assertFalse(gate_g4_lfi_autoloader(basename_only).killed)

        literal_include = _candidate(
            "path_traversal",
            "include __DIR__ . '/views/card.php';",
        )
        self.assertTrue(gate_g4_lfi_autoloader(literal_include).killed)

    def test_privesc_role_creation_requires_complete_literal_capability_map(self):
        read_only = _candidate(
            "privilege_escalation",
            "add_role('viewer', 'Viewer', ['read' => true]);",
        )
        self.assertTrue(gate_g5_privesc_sink(read_only).killed)

        mixed = _candidate(
            "privilege_escalation",
            "add_role('viewer', 'Viewer', ['read' => true, 'manage_options' => true]);",
        )
        self.assertFalse(gate_g5_privesc_sink(mixed).killed)

    def test_xss_escaping_must_match_output_context_and_tainted_argument(self):
        script_context = _candidate(
            "xss",
            "echo '<script>const q = \' ' . esc_html($_GET['q']) . ' \';</script>';",
            source="$_GET['q']",
        )
        self.assertFalse(gate_g7_xss_escaping(script_context).killed)
        self.assertFalse(gate_g9_sanitizer_aware(script_context).killed)

        direct_html_text = _candidate(
            "xss", "echo esc_html($_GET['q']);", source="$_GET['q']"
        )
        self.assertTrue(gate_g7_xss_escaping(direct_html_text).killed)

        mismatched_source = _candidate(
            "xss",
            "echo esc_html($safe);",
            context="$safe = esc_html($title);",
        )
        self.assertFalse(gate_g9_sanitizer_aware(mismatched_source).killed)

        typed_proof = _candidate(
            "xss", "echo esc_html($_GET['q']);", source="$_GET['q']"
        )
        typed_proof.metadata["sanitizer_proof"] = {
            "status": "clears",
            "provenance": "cog3_graph",
            "vulnerability_type": "xss",
            "sanitizer": "esc_html",
            "sink_argument": "$_GET['q']",
            "tainted_argument": "$_GET['q']",
            "taint_relation_proven": True,
            "sink_argument_proven": True,
            "context_proven": True,
            "citations_verified": True,
            "cited_locations_exist": True,
        }
        decision = gate_g9_sanitizer_aware(typed_proof)
        self.assertTrue(decision.killed)
        self.assertEqual(decision.reason_code, "TYPED_SANITIZER_PROOF")
        self.assertEqual(decision.evidence["sanitizer"], "esc_html")
        self.assertEqual(decision.evidence["sink_argument"], "$_GET['q']")
        self.assertEqual(decision.evidence["proof"]["provenance"], "cog3_graph")

    def test_double_prepare_chain_is_not_a_parameterization_proof(self):
        candidate = _candidate(
            "sqli",
            "$wpdb->query($wpdb->prepare($wpdb->prepare('SELECT * FROM t WHERE id=%d', $id), $again));",
        )
        self.assertFalse(gate_g6_sql_injection(candidate).killed)

    def test_prepare_proof_is_sink_linked_and_supports_versioned_identifier_format(self):
        safe = _candidate(
            "sqli",
            "$wpdb->query($wpdb->prepare('SELECT * FROM t WHERE name=%s', $_GET['name']));",
            source="$_GET['name']",
        )
        self.assertTrue(gate_g6_sql_injection(safe).killed)

        identifier = _candidate(
            "sqli",
            "$wpdb->query($wpdb->prepare('SELECT * FROM %i', $table));",
            source="$_GET['table']",
        )
        self.assertFalse(gate_g6_sql_injection(identifier).killed)
        identifier.metadata["wordpress_version"] = "6.2"
        self.assertTrue(gate_g6_sql_injection(identifier).killed)

        unsafe_like = _candidate(
            "sqli",
            "$wpdb->query($wpdb->prepare('SELECT * FROM t WHERE name LIKE %s', $_GET['name']));",
            source="$_GET['name']",
        )
        self.assertFalse(gate_g6_sql_injection(unsafe_like).killed)

        static_map = _candidate(
            "sqli",
            "$wpdb->query($queries[$_GET['action']]);",
            context=(
                "$queries = ['list' => 'SELECT * FROM items', 'count' => 'SELECT COUNT(*) FROM items'];\n"
                "$wpdb->query($queries[$_GET['action']]);"
            ),
            source="$_GET['action']",
        )
        self.assertTrue(gate_g6_sql_injection(static_map).killed)

        dynamic_map = _candidate(
            "sqli",
            "$wpdb->query($queries[$_GET['action']]);",
            context=(
                "$queries = ['list' => 'SELECT * FROM items', 'search' => $_GET['query']];\n"
                "$wpdb->query($queries[$_GET['action']]);"
            ),
            source="$_GET['action']",
        )
        self.assertFalse(gate_g6_sql_injection(dynamic_map).killed)

    def test_unserialize_clear_requires_actual_options_argument_or_verified_storage(self):
        safe = _candidate(
            "object_injection",
            "unserialize($payload, ['allowed_classes' => false]);",
            source="$_POST['payload']",
        )
        self.assertTrue(gate_g8_unserialize_exec(safe).killed)

        unrelated_option = _candidate(
            "object_injection",
            "$payload = unserialize($_POST['payload']);",
            context="$options = ['allowed_classes' => false];",
        )
        self.assertFalse(gate_g8_unserialize_exec(unrelated_option).killed)

        stored = _candidate(
            "object_injection",
            "unserialize($payload);",
            context=(
                "if (!current_user_can('manage_options')) { wp_die(); }\n"
                "$payload = get_option('serialized_payload');\n"
                "unserialize($payload);"
            ),
            source="stored:get_option",
        )
        self.assertFalse(gate_g8_unserialize_exec(stored).killed)
        stored.metadata["storage_provenance"] = {
            "provenance": "cog3_graph",
            "sink_argument": "$payload",
            "verified": True,
            "read_write_relation_verified": True,
            "key_binding_verified": True,
            "all_reachable_writers_verified": True,
            "attacker_writable": False,
            "object_binding_verified": True,
            "citations_verified": True,
            "cited_locations_exist": True,
        }
        self.assertTrue(gate_g8_unserialize_exec(stored).killed)

    def test_literal_exec_evidence_applies_only_to_command_injection_sink(self):
        literal_command = _candidate("command_injection", "system('uptime');")
        self.assertTrue(gate_g8_unserialize_exec(literal_command).killed)

        dynamic_command = _candidate(
            "command_injection",
            "system($_GET['command']);",
            context="if (current_user_can('manage_options')) { log_access(); }",
            source="$_GET['command']",
        )
        self.assertFalse(gate_g8_unserialize_exec(dynamic_command).killed)

        wrong_class = _candidate("broken_access_control", "system('uptime');")
        self.assertFalse(gate_g8_unserialize_exec(wrong_class).killed)

    def test_user_meta_key_control_distinguishes_risky_and_fixed_keys(self):
        risky = _candidate(
            "update_user_meta",
            "update_user_meta($user_id, 'wp_2_capabilities', $_POST['role']);",
        )
        safe = _candidate(
            "update_user_meta",
            "update_user_meta($user_id, 'nickname', $_POST['nickname']);",
        )
        dynamic = _candidate(
            "update_user_meta",
            "update_user_meta($user_id, $meta_key, $value);",
            context="$meta_key = $_REQUEST['meta_key'];",
        )
        self.assertFalse(gate_g2a_user_meta_key_control(risky).killed)
        self.assertTrue(gate_g2a_user_meta_key_control(safe).killed)
        self.assertFalse(gate_g2a_user_meta_key_control(dynamic).killed)

    def test_storage_and_sink_semantics(self):
        self.assertTrue(detect_second_order_flow("update_option($key, $value); echo get_option($key);"))
        self.assertFalse(detect_second_order_flow("update_option($key, $value);"))
        signals = detect_wordpress_sink_patterns(
            "echo do_shortcode($value); parse_str($input); LIBXML_NOENT;"
        )
        self.assertTrue(signals["shortcode_execution"])
        self.assertTrue(signals["parse_str_legacy"])
        self.assertTrue(signals["dangerous_xml_flags"])

    def test_sanitizer_does_not_clear_unrelated_vulnerability(self):
        candidate = _candidate(
            "sqli",
            "$wpdb->query('SELECT * FROM t WHERE name=' . sanitize_text_field($_GET['name']));",
        )
        self.assertFalse(gate_g9_sanitizer_aware(candidate).killed)

    def test_witness_slash_state_and_precision_helpers(self):
        self.assertEqual(adjust_confidence_with_witnesses(0.5, ["wpcs_agreement"]), 0.7)
        self.assertEqual(get_slash_state_evidence("unknown"), get_slash_state_evidence("unknown_slash_state"))
        name = "semantic_test_sink_class"
        update_sink_class_stats(name, "fp")
        stats = update_sink_class_stats(name, "tp")
        self.assertEqual(stats["total_checks"], 2)
        self.assertEqual(get_sink_class_precision(name)["fp_rate"], 0.5)

    def test_semantic_fingerprint_ignores_path_and_line_movement(self):
        first = semantic_fingerprint(
            "WP-1", 'include "C:\\plugin\\a.php:12";', {"guard": "none"}, "file_read"
        )
        moved = semantic_fingerprint(
            "WP-1", 'include "D:\\other\\a.php:99";', {"guard": "none"}, "file_read"
        )
        changed_evidence = semantic_fingerprint(
            "WP-1", 'include "D:\\other\\a.php:99";', {"guard": "validated"}, "file_read"
        )
        self.assertEqual(first, moved)
        self.assertNotEqual(first, changed_evidence)

    def test_agent_kill_requires_verifiable_program_relations(self):
        source = "if (! current_user_can('manage_options')) { return; }"
        citation = {
            "file": "plugin.php",
            "line": 1,
            "snippet": source,
            "relation": "guard branch returns before the sink",
        }
        recommendation = {
            "citations": {requirement: dict(citation) for requirement in AGENT_KILL_REQUIREMENTS}
        }
        self.assertTrue(validate_agent_kill_recommendation(recommendation, {"plugin.php": source}))
        self.assertFalse(validate_agent_kill_recommendation(recommendation, {"plugin.php": "different"}))


if __name__ == "__main__":
    unittest.main()