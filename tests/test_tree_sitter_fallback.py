from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

from cog3_graph.tree_sitter_fallback import parse_tree_sitter_fallback, tree_sitter_php_version


_ROOT = Path(__file__).resolve().parents[1]
_VALID = _ROOT / "cog3_graph" / "bridge" / "fixtures" / "mixed-html.php"
_INVALID = _ROOT / "cog3_graph" / "bridge" / "fixtures" / "syntax-error.php"
_AVAILABLE = importlib.util.find_spec("tree_sitter") is not None and importlib.util.find_spec("tree_sitter_php") is not None


class TestTreeSitterFallback(unittest.TestCase):
    def test_missing_optional_parser_is_explicit(self) -> None:
        if _AVAILABLE:
            self.skipTest("Optional Tree-sitter dependency is installed; syntax canaries run instead.")
        parsed, status, message = parse_tree_sitter_fallback("fixture.php", _VALID.read_bytes())
        self.assertIsNone(parsed)
        self.assertEqual(status, "not_installed")
        self.assertIn("not installed", message or "")
        self.assertEqual(tree_sitter_php_version(), "not_installed")

    @unittest.skipUnless(_AVAILABLE, "Install .[tree-sitter-php] to exercise the optional parser fallback")
    def test_mixed_template_and_syntax_error_fixtures_are_distinguished(self) -> None:
        valid, valid_status, error = parse_tree_sitter_fallback("mixed-html.php", _VALID.read_bytes())
        self.assertIsNone(error)
        self.assertEqual(valid_status, "syntax_valid")
        self.assertEqual(valid["engine"], "tree-sitter-php+python-fallback-ast")

        invalid, invalid_status, invalid_error = parse_tree_sitter_fallback(
            "syntax-error.php", _INVALID.read_bytes()
        )
        self.assertIsNone(invalid_error)
        self.assertEqual(invalid_status, "syntax_error")
        self.assertEqual(invalid["tree_sitter_status"], "syntax_error")


if __name__ == "__main__":
    unittest.main()