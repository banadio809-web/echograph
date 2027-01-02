"""Regression checks for scanner line-map reuse on high-match PHP files."""

from __future__ import annotations

import unittest

from cog4_gates.engines.builtin_scanner import _scan_file


class _CountingSource(str):
    def __new__(cls, value: str):
        instance = super().__new__(cls, value)
        instance.splitlines_calls = 0
        return instance

    def splitlines(self, keepends: bool = False):
        self.splitlines_calls += 1
        return super().splitlines(keepends)


class BuiltinScannerLineCacheTests(unittest.TestCase):
    def test_context_lines_are_split_once_per_source_file(self) -> None:
        source = _CountingSource(
            "<?php\n"
            + "".join(f"echo $_GET['value_{index}'];\n" for index in range(250))
        )

        candidates = _scan_file(source, "fixture.php", None, False)

        self.assertEqual(source.splitlines_calls, 1)
        self.assertEqual(len(candidates), 250)
        self.assertEqual(candidates[0].line, 2)
        self.assertEqual(candidates[-1].line, 251)


if __name__ == "__main__":
    unittest.main()
