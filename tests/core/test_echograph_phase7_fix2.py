"""EchoGraph Phase 7 fix 2 (S9-folded): uopz.exit contract.

History: patch_uopz_exit.py used to insert uopz_allow_exit(true) into
agent.php and uopz.exit=1 into the Dockerfile. S9 retired the mutator;
both layers are now permanent recorded config and this test pins them.
"""
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
AGENT = REPO / "experimental" / "echograph-lab" / "agent.php"
DOCKERFILE = REPO / "experimental" / "echograph-lab" / "Dockerfile"


class TestFoldedUopzExit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.agent = AGENT.read_text(encoding="utf-8")
        cls.dockerfile = DOCKERFILE.read_text(encoding="utf-8")

    def test_real_agent_allows_exit(self):
        self.assertIn("uopz_allow_exit(true)", self.agent)
        self.assertNotIn("uopz_allow_exit(false)", self.agent)
        # First line inside eg_agent_start, before any other guard logic.
        start = self.agent.index("function eg_agent_start")
        self.assertLess(start, self.agent.index("uopz_allow_exit(true)"))
        self.assertLess(self.agent.index("uopz_allow_exit(true)"),
                        self.agent.index("$agent['started']", start))

    def test_real_dockerfile_sets_uopz_exit(self):
        self.assertIn("uopz.exit=1", self.dockerfile)

    def test_mutator_gone(self):
        self.assertFalse(
            (REPO / "runtime_lab" / "echograph" / "patch_uopz_exit.py").exists())
        self.assertFalse(
            (REPO / "experimental" / "echograph-lab" / "patch_uopz_exit.py").exists())


if __name__ == "__main__":
    unittest.main()
