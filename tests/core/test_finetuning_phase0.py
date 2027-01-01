"""Report §1/§2/§3/§6 regressions: provenance, mock split, preflight, gold-7."""
from __future__ import annotations
import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch

from wp_audit_harness.pipeline import (
    PipelineConfig, adapt_survivors_for_cog6, engine_binary_status,
    missing_requested_engines, split_mock_survivors, stamp_survivor_provenance,
)
from cog6_export.models import SurvivorFinding

ROOT = Path(__file__).resolve().parents[2]

class ProvenanceTests(unittest.TestCase):
    def test_mock_rows_stamped_and_split_out(self):
        rows = stamp_survivor_provenance(
            [{"path_id": "p_1", "auth_context": "unknown"}],
            triage_mode="mock", config_fingerprint="fp1", engine_set=["builtin"])
        self.assertEqual(rows[0]["triage_mode"], "mock")
        self.assertFalse(rows[0]["reachability_evaluated"])
        verified, mock = split_mock_survivors(rows)
        self.assertEqual(verified, []); self.assertEqual(len(mock), 1)

    def test_real_rows_pass_through(self):
        rows = stamp_survivor_provenance(
            [{"path_id": "p_2"}], triage_mode="real", config_fingerprint="f", engine_set=[])
        self.assertTrue(rows[0]["reachability_evaluated"])
        verified, mock = split_mock_survivors(rows)
        self.assertEqual(len(verified), 1); self.assertEqual(mock, [])

    def test_schema_carries_rich_fields_and_unknown_stays_unknown(self):
        rec = {"path_id": "p_3", "vuln_class": "sqli", "auth_context": "unknown",
               "sink_symbol": "$wpdb->query()", "entry_point": "wp_ajax_x",
               "verified_citations": [{"file": "a.php", "line": 9, "verbatim": "x"}],
               "triage_mode": "real", "engine_set": ["builtin"], "confidence": 0.8}
        out = adapt_survivors_for_cog6([rec], {"slug": "demo", "version": "1"})[0]
        self.assertEqual(out["auth_context"], "unknown")
        self.assertEqual(out["entrypoint"], "wp_ajax_x")
        self.assertEqual(out["guards_observed"], rec["verified_citations"])
        f = SurvivorFinding.from_dict(out)
        self.assertEqual(f.triage_mode, "real"); self.assertEqual(f.score, 0.8)

    def test_preflight_fails_fast_on_missing_requested_engine(self):
        with tempfile.TemporaryDirectory() as t:
            cfg = PipelineConfig(out_dir=Path(t), run_psalm=True)
            with patch("wp_audit_harness.pipeline_cog7_hooks.shutil.which", return_value=None):
                self.assertEqual(missing_requested_engines(cfg), ["psalm"])

    def test_gold7_fixture_is_wellformed(self):
        data = json.loads((ROOT / "tests/core/fixtures/echograph/gold7.expected.json").read_text(encoding="utf-8"))
        self.assertEqual(len(data["gold_out"]), 7)
        self.assertTrue(all(v["expected"] == "OUT" and v["gate"] for v in data["gold_out"].values()))

if __name__ == "__main__":
    unittest.main()