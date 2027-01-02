"""Regression: cpg_scanner must not hang on pathological statements (funnel-builder)."""
from __future__ import annotations
import time
import unittest
from cog4_gates.engines.cpg_scanner import _build_functions, _split_statements


class CpgHangRegression(unittest.TestCase):
    def test_unterminated_quote_does_not_swallow_file(self):
        # An apostrophe in a comment leaves quote state open; statement
        # splitting must force-flush instead of buffering the whole file.
        lines = ["<?php", "// don't break this", "$a = 1;"]
        lines += [f"$x{i} = {i};" for i in range(2000)]
        t0 = time.time()
        stmts = _split_statements(lines)
        self.assertLess(time.time() - t0, 5.0)
        self.assertTrue(stmts)
        self.assertLessEqual(max(len(s[2]) for s in stmts), 401)

    def test_locate_substatement_haystack_prebuilt(self):
        # Multi-line function: sub-statements resolve to physical lines
        # and building stays fast even with many parts.
        body_lines = ["function demo($x) {", "  $a = $_GET['a'];"]
        body_lines += [f"  $v{i} = {i};" for i in range(300)]
        body_lines += ["  include $a;", "}"]
        t0 = time.time()
        stmts = _split_statements(body_lines)
        funcs = _build_functions(stmts)
        self.assertLess(time.time() - t0, 5.0)
        self.assertTrue(funcs)
        demo = next(f for f in funcs if f["name"] == "demo")
        self.assertTrue(any("include" in code for _, _, code, _ in demo["stmts"]))


if __name__ == "__main__":
    unittest.main()
