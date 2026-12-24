"""EchoGraph Phase 7 fix 2: uopz.exit contract.

The sandbox must terminate on die/exit. uopz defaults uopz.exit=0,
which silently disables termination and produced the authz-safe
false confirmation. These tests pin both layers of the fix.
"""
import importlib.util
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PATCHER = REPO / "runtime_lab/echograph/patch_uopz_exit.py"
AGENT = REPO / "runtime_lab/echograph/agent.php"
DOCKERFILE = REPO / "runtime_lab/echograph/Dockerfile"


def load_patcher():
    spec = importlib.util.spec_from_file_location("patch_uopz_exit",
                                                  PATCHER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPatchUopzExit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_patcher()

    def test_inserts_into_agent_start(self):
        src = "<?php\nfunction eg_agent_start() {\n    $x = 1;\n}\n"
        out, changed = self.mod.patch_agent_text(src)
        self.assertTrue(changed)
        self.assertIn("uopz_allow_exit(true)", out)
        self.assertLess(out.index("uopz_allow_exit(true)"),
                        out.index("$x = 1"))

    def test_falls_back_to_register_wp_hooks(self):
        src = "function eg_agent_register_wp_hooks() {\n}\n"
        out, changed = self.mod.patch_agent_text(src)
        self.assertTrue(changed)
        self.assertIn("uopz_allow_exit(true)", out)

    def test_agent_patch_idempotent(self):
        src = "function eg_agent_start() {\n}\n"
        once, _ = self.mod.patch_agent_text(src)
        twice, changed = self.mod.patch_agent_text(once)
        self.assertFalse(changed)
        self.assertEqual(once, twice)

    def test_allow_exit_false_flipped(self):
        src = "uopz_allow_exit(false);\n"
        out, changed = self.mod.patch_agent_text(src)
        self.assertTrue(changed)
        self.assertIn("uopz_allow_exit(true)", out)
        self.assertNotIn("uopz_allow_exit(false)", out)

    def test_dockerfile_patch_idempotent(self):
        src = "FROM wordpress:php8.3-apache\n"
        once, changed = self.mod.patch_dockerfile_text(src)
        self.assertTrue(changed)
        self.assertIn("uopz.exit=1", once)
        twice, changed2 = self.mod.patch_dockerfile_text(once)
        self.assertFalse(changed2)
        self.assertEqual(once, twice)

    def test_real_agent_allows_exit(self):
        text = AGENT.read_text(encoding="utf-8")
        self.assertIn("uopz_allow_exit(true)", text,
                      "run runtime_lab/echograph/patch_uopz_exit.py")
        self.assertNotIn("uopz_allow_exit(false)", text)

    def test_real_dockerfile_sets_uopz_exit(self):
        text = DOCKERFILE.read_text(encoding="utf-8")
        self.assertIn("uopz.exit=1", text,
                      "run runtime_lab/echograph/patch_uopz_exit.py")


if __name__ == "__main__":
    unittest.main()
