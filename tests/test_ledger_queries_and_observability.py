"""Tests for Plan 01 ledger queries and Plan 07 span tracing."""

from __future__ import annotations

from pathlib import Path

from cog1_intake.artifact_ledger import (
    append_intake_event,
    intake_summary,
    plugin_intake_history,
    read_intake_events,
)
from wp_audit_harness.observability import JsonlTracer, summarize_spans


def _event(ledger: Path, *, version: str, content_sha: str, last_updated: str = "2026-01-01") -> dict:
    return append_intake_event(
        ledger,
        run_id="run-1",
        slug="demo",
        version=version,
        last_updated=last_updated,
        source_url="https://example.invalid/demo.zip",
        zip_sha256=None,
        content_sha256=content_sha,
        source_kind="local",
    )


def test_ledger_query_helpers_track_history_and_reupload(tmp_path: Path) -> None:
    ledger = tmp_path / "intake_ledger.jsonl"
    first = _event(ledger, version="1.0.0", content_sha="a" * 64)
    second = _event(ledger, version="1.0.0", content_sha="a" * 64)
    third = _event(ledger, version="1.0.0", content_sha="b" * 64)
    fourth = _event(ledger, version="1.1.0", content_sha="b" * 64)

    assert [first["disposition"], second["disposition"], third["disposition"], fourth["disposition"]] == [
        "new",
        "unchanged",
        "same_version_reupload",
        "version_bump",
    ]
    events = read_intake_events(ledger)
    assert len(events) == 4
    history = plugin_intake_history(ledger, "DEMO")
    assert len(history) == 4
    assert history[-1]["observed_version"] == "1.1.0"
    summary = intake_summary(ledger)
    assert summary["event_count"] == 4
    assert summary["slug_count"] == 1
    assert summary["dispositions"]["same_version_reupload"] == 1
    assert len(summary["same_version_reuploads"]) == 1


def test_jsonl_tracer_records_and_summarizes_spans(tmp_path: Path) -> None:
    trace_path = tmp_path / "trace.jsonl"
    tracer = JsonlTracer(trace_path, run_id="test-run")
    with tracer.span("cog1", "intake", plugin="demo") as payload:
        payload["files"] = 3
    tracer.record(stage="cog1", name="intake", duration_ms=5.0, attrs={"plugin": "demo2"})
    tracer.record(stage="cog4", name="gate", duration_ms=12.5)

    summary = summarize_spans(trace_path)
    assert summary["cog1"]["count"] == 2
    assert summary["cog1"]["max_ms"] >= 5.0
    assert summary["cog4"]["count"] == 1
    assert summary["cog4"]["total_ms"] == 12.5
