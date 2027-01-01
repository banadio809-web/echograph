"""EchoGraph Phase 7 fix 1 (S9-folded): die handler must terminate.

History: patch_die_handler.py used to rewrite the agent die handler in
place. S9 retired the mutators: the behaviour now lives in agent.php as
recorded config — eg_agent_die_handler() under EG_DIE_HANDLER_MODE
(compose env, default exit), registered on wp_die_handler /
wp_die_ajax_handler. PHASE7_FIX1 evidence is folded into agent.php.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AGENT = ROOT / "experimental" / "echograph-lab" / "agent.php"
COMPOSE = ROOT / "experimental" / "echograph-lab" / "docker-compose.yml"


class TestFoldedDieHandler(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = AGENT.read_text(encoding="utf-8")
        cls.compose = COMPOSE.read_text(encoding="utf-8")

    def test_real_agent_handler_terminates(self):
        self.assertIn("function eg_agent_die_handler", self.text)
        self.assertIn("EG_DIE_HANDLER_MODE", self.text)
        self.assertIn("if ($mode !== 'record') { exit; }", self.text)
        # Recorded before exit so capture survives termination.
        self.assertLess(self.text.index("eg_agent_emit('wp_die'"),
                        self.text.index("if ($mode !== 'record')"))

    def test_handler_registered_on_both_wp_die_filters(self):
        self.assertIn("add_filter('wp_die_handler', 'eg_agent_die_handler'", self.text)
        self.assertIn("add_filter('wp_die_ajax_handler', 'eg_agent_die_handler'", self.text)

    def test_die_mode_recorded_in_compose(self):
        self.assertIn("EG_DIE_HANDLER_MODE", self.compose)

    def test_mutator_gone(self):
        self.assertFalse(
            (ROOT / "runtime_lab" / "echograph" / "patch_die_handler.py").exists())
        self.assertFalse(
            (ROOT / "experimental" / "echograph-lab" / "patch_die_handler.py").exists())


if __name__ == "__main__":
    unittest.main()
