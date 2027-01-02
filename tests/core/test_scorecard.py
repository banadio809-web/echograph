"""Tests for the active-testing scorecard report."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from wp_audit_harness.dashboard_export import build_scorecard, render_markdown


def test_scorecard_aggregates_sets_features_and_false_positive_reasons(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    runs.mkdir()
    out_dir = runs / "phase1" / "set_a" / "plugin-a"
    (out_dir / "cog6").mkdir(parents=True)
    (out_dir / "pipeline_summary.json").write_text(
        json.dumps({"counts": {"survivor_verdicts": 2, "actor_lattice_entries": 3, "actor_lattice_unknown_actor": 1}}),
        encoding="utf-8",
    )
    (out_dir / "run_manifest.json").write_text(
        json.dumps({"warnings": ["One or more dedupe checks are UNKNOWN; no clean conclusion is implied."]}),
        encoding="utf-8",
    )
    slices = [
        {"actor": "anonymous", "guard_verdict": {"verdict": "dominating_guard"},
         "sink_evidence": {"triage_priority": "normal", "class": "FILE_READ", "validity_flags": []}},
        {"actor": "unknown", "guard_verdict": {"verdict": "no_dominating_guard"},
         "sink_evidence": {"triage_priority": "low", "class": "FILE_UPLOAD", "validity_flags": ["php_stream_pseudo_file"]}},
    ]
    (out_dir / "cog6" / "triage_slices.jsonl").write_text(
        "\n".join(json.dumps(s) for s in slices) + "\n", encoding="utf-8"
    )
    with (runs / "phase1_runs.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f,
            fieldnames=["timestamp", "mode", "set", "filename", "plugin_slug", "commit", "config_hash",
                        "duration_seconds", "exit_code", "candidate_count", "out_dir", "error"],
        )
        w.writeheader()
        w.writerow({"timestamp": "t", "mode": "baseline_offline_mock", "set": "Set A", "filename": "plugin-a.zip",
                    "plugin_slug": "plugin-a", "commit": "c", "config_hash": "h", "duration_seconds": "12.5",
                    "exit_code": "0", "candidate_count": "2", "out_dir": "runs/phase1/set_a/plugin-a", "error": ""})
        w.writerow({"timestamp": "t", "mode": "baseline_offline_mock", "set": "Set A", "filename": "plugin-b.zip",
                    "plugin_slug": "plugin-b", "commit": "c", "config_hash": "h", "duration_seconds": "3.0",
                    "exit_code": "1", "candidate_count": "", "out_dir": "runs/phase1/set_a/plugin-b", "error": "boom"})

    card = build_scorecard(runs)
    set_card = card["sets"]["Set A"]
    assert set_card["total"] == 2
    assert set_card["ok"] == 1
    assert set_card["failed"] == 1
    assert set_card["survivors"] == 2
    assert set_card["features"]["survivor_verdicts"] == 2
    assert set_card["guard_verdicts"]["dominating_guard"] == 1
    assert set_card["validity_flags"]["php_stream_pseudo_file"] == 1
    assert set_card["false_positive_reasons"]["dominating_guard"] == 1
    assert set_card["false_positive_reasons"]["actor_unknown"] == 1
    assert "Set A" in render_markdown(card)
