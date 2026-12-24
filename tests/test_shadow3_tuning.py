"""Shadow-3 (2026-12-19, 20 targets) FP-shape tuning regressions."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cog1_intake.canonicalizer import parse_plugin_header
from cog4_gates.gates import gate_g7_xss_escaping
from cog4_gates.models import CandidatePath


def _cand(snippet: str, *, context: str = "", source: str = "$_POST") -> CandidatePath:
    return CandidatePath(
        id="c1", class_id="xss", engine="builtin",
        canonical_file="includes/view.php", line=1,
        source_node=source, intermediates=[],
        sink_node=snippet, snippet=snippet, context=context,
    )


class TestShadow3G7(unittest.TestCase):
    def test_literal_accumulation_killed(self):
        self.assertTrue(gate_g7_xss_escaping(_cand("$output .= '</div>';")).killed)

    def test_literal_array_entry_killed(self):
        self.assertTrue(gate_g7_xss_escaping(_cand("'required'        => 1,")).killed)

    def test_json_echo_killed(self):
        self.assertFalse(gate_g7_xss_escaping(
            _cand("echo json_encode( array( 'step' => 'done' ) ); exit;")).killed)
        self.assertFalse(gate_g7_xss_escaping(
            _cand("echo wp_json_encode( $result );")).killed)
        self.assertTrue(gate_g7_xss_escaping(
            _cand(
                "echo wp_json_encode( $result );",
                context="header('Content-Type: application/json');",
            )
        ).killed)

    def test_literal_ternary_killed(self):
        self.assertTrue(gate_g7_xss_escaping(_cand(
            "<li class=\"<?php echo ( !empty( $field_errors ) ? 'pms-field-error' : '' ); ?>\">"
        )).killed)

    def test_translation_escaper_without_output_sink_does_not_clear(self):
        self.assertFalse(gate_g7_xss_escaping(_cand(
            "return new WP_Error( 'x', esc_html__( 'Field is required.', 'slug' ) );"
        )).killed)

    def test_direct_html_text_escaping_with_matching_taint_is_proven(self):
        self.assertTrue(gate_g7_xss_escaping(_cand(
            "echo esc_html($_POST['value']);", source="$_POST['value']"
        )).killed)

    def test_real_xss_stays_open(self):
        self.assertFalse(gate_g7_xss_escaping(
            _cand("echo $_GET['q'];")).killed)
        self.assertFalse(gate_g7_xss_escaping(
            _cand("$output .= $user_input;")).killed)
        self.assertFalse(gate_g7_xss_escaping(
            _cand("return sprintf('%s', $location);")).killed)


class TestSplitHeader(unittest.TestCase):
    def test_version_in_second_block(self):
        php = (
            "<?php\n/*\nPlugin Name: Toocheke Companion\n"
            "Description: Theme specific functions.\n */\n\n/**\n"
            " * Plugin Name: Toocheke Companion\n"
            " * Version:     2.45\n"
            " * Text Domain: toocheke-companion\n */\n"
        )
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "toocheke-companion.php"
            f.write_text(php)
            header = parse_plugin_header(f)
        self.assertIsNotNone(header)
        self.assertEqual(header.version, "2.45")
        self.assertEqual(header.text_domain, "toocheke-companion")


if __name__ == "__main__":
    unittest.main()


class TestScannerWordBoundaries(unittest.TestCase):
    def test_requires_word_not_lfi_and_prepare_not_sqli(self):
        from cog4_gates.engines.builtin_scanner import scan_workspace_builtin
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a.php").write_text(
                "<?php\n"
                "$m = sprintf( _x( 'Plugin requires fields', 'x' ) );\n"
                "$p = 'includes/settings.php';\n"
                "$sql = $wpdb->prepare( 'SELECT %d', $id );\n"
                "include $user_path;\n"
                "$wpdb->query( $sql );\n"
            )
            cands = scan_workspace_builtin(root)
        classes = [(c.class_id, c.line) for c in cands]
        self.assertIn(("local_file_inclusion", 5), classes)
        self.assertIn(("sql_injection", 6), classes)
        self.assertNotIn(("local_file_inclusion", 2), classes)
        self.assertNotIn(("local_file_inclusion", 3), classes)
        self.assertNotIn(("sql_injection", 4), classes)
