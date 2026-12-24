from __future__ import annotations

import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from cog5_agent.contracts import TokenBudgetTracker
from wp_audit_harness.__main__ import build_parser, main
from wp_audit_harness.pipeline import PipelineConfig


class TestCliNetworkMode(unittest.TestCase):
    @patch("wp_audit_harness.__main__.run_pipeline")
    def test_offline_is_the_default(self, run_pipeline: MagicMock) -> None:
        run_pipeline.return_value = SimpleNamespace(
            receipt_chain={}, to_dict=lambda: {}
        )

        self.assertEqual(main(["--plugin-dir", "unused-plugin"]), 0)

        config = run_pipeline.call_args.args[0]
        self.assertTrue(config.offline)

    @patch("wp_audit_harness.__main__.run_pipeline")
    def test_offline_flag_remains_supported(self, run_pipeline: MagicMock) -> None:
        run_pipeline.return_value = SimpleNamespace(
            receipt_chain={}, to_dict=lambda: {}
        )

        self.assertEqual(main(["--plugin-dir", "unused-plugin", "--offline"]), 0)

        config = run_pipeline.call_args.args[0]
        self.assertTrue(config.offline)

    @patch("wp_audit_harness.__main__.run_pipeline")
    def test_online_requires_explicit_opt_in(self, run_pipeline: MagicMock) -> None:
        run_pipeline.return_value = SimpleNamespace(
            receipt_chain={}, to_dict=lambda: {}
        )

        self.assertEqual(main(["--plugin-dir", "unused-plugin", "--online"]), 0)

        config = run_pipeline.call_args.args[0]
        self.assertFalse(config.offline)


class TestPipelineConfigLimits(unittest.TestCase):
    def make_config(self, **overrides: int) -> PipelineConfig:
        return PipelineConfig(
            out_dir=Path("out"),
            plugin_dir=Path("plugin"),
            **overrides,
        )

    def test_accepts_configured_limits_at_boundaries(self) -> None:
        self.assertEqual(self.make_config(max_tokens=1, context_lines=0).max_tokens, 1)
        self.assertEqual(
            self.make_config(max_tokens=1_000_000, context_lines=100).context_lines,
            100,
        )

    def test_rejects_out_of_range_token_budgets(self) -> None:
        for value in (0, -1, 1_000_001):
            with self.subTest(max_tokens=value), self.assertRaises(ValueError):
                self.make_config(max_tokens=value)

    def test_rejects_out_of_range_context_lines(self) -> None:
        for value in (-1, 101):
            with self.subTest(context_lines=value), self.assertRaises(ValueError):
                self.make_config(context_lines=value)

    def test_cli_rejects_invalid_token_budget(self) -> None:
        with self.assertRaises(SystemExit):
            build_parser().parse_args(["--plugin-dir", "unused-plugin", "--max-tokens", "0"])

    def test_tracker_rejects_invalid_token_budget(self) -> None:
        for value in (0, -1, 1_000_001, True):
            with self.subTest(max_tokens=value), self.assertRaises(ValueError):
                TokenBudgetTracker(max_tokens=value)


if __name__ == "__main__":
    unittest.main()