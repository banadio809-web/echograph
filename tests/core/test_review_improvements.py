"""Regression tests for improvements derived from the flavor-run review."""

from __future__ import annotations

from pathlib import Path

from cog1_intake.noise_filter import filter_workspace
from wp_audit_harness.triage import build_slice


def test_bundled_library_directories_are_excluded(tmp_path: Path) -> None:
    root = tmp_path / "plugin"
    (root / "ac_vendor" / "php-di").mkdir(parents=True)
    (root / "redux-core" / "inc").mkdir(parents=True)
    (root / "main.php").write_text("<?php\n", encoding="utf-8")
    (root / "ac_vendor" / "php-di" / "lib.php").write_text("<?php\n", encoding="utf-8")
    (root / "redux-core" / "inc" / "framework.php").write_text("<?php\n", encoding="utf-8")

    result = filter_workspace(root)
    included = {item["path"] for item in result.included_php_files}
    excluded = {item["path"]: item["reason"] for item in result.excluded_paths}
    assert included == {"main.php"}
    assert excluded.get("ac_vendor/") == "vendor"
    assert excluded.get("redux-core/") == "vendor"


def test_triage_slice_marks_safe_sink_contexts_low_priority() -> None:
    source = "<?php\n$a = file_get_contents('php://input');\nupdate_option('fixed_key', $a);\n"
    stream = build_slice(
        {"candidate_id": "c1", "file_path": "x.php", "line_start": 2, "sink_type": "file_get_contents('php://input')"},
        source=source, source_file="x.php",
    )
    assert "php_stream_pseudo_file" in stream["sink_evidence"]["validity_flags"]
    assert stream["sink_evidence"]["triage_priority"] == "low"

    literal = build_slice(
        {"candidate_id": "c2", "file_path": "x.php", "line_start": 3, "sink_type": "update_option('fixed_key', $a)"},
        source=source, source_file="x.php",
    )
    assert "option_key_literal" in literal["sink_evidence"]["validity_flags"]
    assert literal["sink_evidence"]["triage_priority"] == "low"
