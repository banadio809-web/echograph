"""Unit tests for Skoruppa et al. (2017) PHP CPG strategies in cog3_graph/cpg_analyzer.py."""

from __future__ import annotations

import unittest

from cog3_graph.cpg_analyzer import (
    find_low_sources,
    resolve_unique_method_name,
    trace_backward_flows,
)


class TestCpgAnalyzer(unittest.TestCase):
    def test_top_level_file_node_traces_sql_flow(self) -> None:
        code = (
            "<?php\n"
            "$id = $_GET['id'];\n"
            "$sql = \"SELECT * FROM users WHERE id = '$id'\";\n"
            "$wpdb->query($sql);\n"
        )
        flows = trace_backward_flows({"index.php": code}, vuln_classes=("sql_injection",))
        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0].vuln_class, "sql_injection")
        self.assertIn("$_GET", flows[0].source_kind)
        self.assertEqual(flows[0].steps[0]["function"], "<file>")

    def test_interprocedural_jump_matches_paper_figure6(self) -> None:
        # Adapted from Skoruppa et al. (2017), Figure 6: $a flows into echo, $b does not.
        code = (
            "<?php\n"
            "function foo() {\n"
            "    $a = $_GET['a'];\n"
            "    $b = $_GET['b'];\n"
            "    bar($a, $b);\n"
            "}\n"
            "function bar($a, $b) {\n"
            "    echo $a;\n"
            "}\n"
        )
        flows = trace_backward_flows({"plugin.php": code}, vuln_classes=("xss",))
        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0].source_kind, "$_GET['a']")

    def test_sanitizer_stops_backward_flow(self) -> None:
        code = (
            "<?php\n"
            "function handler() {\n"
            "    $name = $_GET['name'];\n"
            "    $safe = esc_html($name);\n"
            "    echo $safe;\n"
            "}\n"
        )
        flows = trace_backward_flows({"safe.php": code}, vuln_classes=("xss",))
        self.assertEqual(flows, [])

    def test_server_source_modeling(self) -> None:
        self.assertEqual(find_low_sources("$_SERVER['HTTP_USER_AGENT']"), ["$_SERVER['HTTP_USER_AGENT']"])
        self.assertEqual(find_low_sources("$_SERVER['QUERY_STRING']"), ["$_SERVER['QUERY_STRING']"])
        self.assertEqual(find_low_sources("$_SERVER['DOCUMENT_ROOT']"), [])
        # Cookies are sources for server-side classes, not client-side XSS.
        self.assertEqual(find_low_sources("$_COOKIE['sid']", client_side=False), ["$_COOKIE['sid']"])
        self.assertEqual(find_low_sources("$_COOKIE['sid']", client_side=True), [])

    def test_high_impact_wordpress_sink_catalog(self) -> None:
        cases = {
            "arbitrary_file_read": "file_get_contents($_GET['path']);",
            "arbitrary_file_deletion": "wp_delete_file($_POST['path']);",
            "arbitrary_file_upload": "move_uploaded_file($_FILES['f'], $_POST['path']);",
            "rce": "eval($_POST['code']);",
            "auth_bypass": "wp_set_auth_cookie($_GET['uid']);",
            "priv_esc": "wp_update_user($_POST['user']);",
        }
        for vuln_class, sink in cases.items():
            with self.subTest(vuln_class=vuln_class):
                code = "<?php\nfunction handler() {\n    " + sink + "\n}\n"
                flows = trace_backward_flows(
                    {"fixture.php": code}, vuln_classes=(vuln_class,)
                )
                self.assertTrue(flows, f"No source-to-sink flow for {vuln_class}")

    def test_unique_method_name_fallback(self) -> None:
        method_index = {
            "unique_method": [42],
            "render": [10, 20],
        }
        self.assertEqual(resolve_unique_method_name("unique_method", method_index), 42)
        self.assertIsNone(resolve_unique_method_name("render", method_index))
        self.assertIsNone(resolve_unique_method_name("missing", method_index))


if __name__ == "__main__":
    unittest.main()
