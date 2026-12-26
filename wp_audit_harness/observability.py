"""Lightweight local span tracing for the harness (Plan 07 foundation).

Writes JSONL spans (stdlib only) so a run can be inspected without external
infrastructure. The interface is deliberately simple and can later be bridged
to OpenTelemetry without changing call sites.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

TRACE_ENV_VAR = "WP_AUDIT_TRACE_FILE"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class JsonlTracer:
    def __init__(self, path: Path | str | None = None, *, run_id: str | None = None) -> None:
        self.path = Path(path) if path is not None else None
        self.run_id = run_id or str(uuid.uuid4())
        self._trace_id = uuid.uuid4().hex

    def record(self, *, stage: str, name: str, duration_ms: float, attrs: dict[str, Any] | None = None) -> dict[str, Any]:
        span = {
            "ts": _utc_now(),
            "trace_id": self._trace_id,
            "run_id": self.run_id,
            "stage": stage,
            "name": name,
            "duration_ms": round(duration_ms, 3),
            "attrs": attrs or {},
        }
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(span, sort_keys=True) + "\n")
        return span

    @contextmanager
    def span(self, stage: str, name: str, **attrs: Any) -> Iterator[dict[str, Any]]:
        started = time.perf_counter()
        payload = dict(attrs)
        try:
            yield payload
        finally:
            self.record(
                stage=stage,
                name=name,
                duration_ms=(time.perf_counter() - started) * 1000.0,
                attrs=payload,
            )


def tracer_from_env() -> JsonlTracer:
    """Return a tracer writing to WP_AUDIT_TRACE_FILE when configured."""
    return JsonlTracer(os.environ.get(TRACE_ENV_VAR) or None)


def read_spans(path: Path | str) -> list[dict[str, Any]]:
    target = Path(path)
    if not target.is_file():
        return []
    spans: list[dict[str, Any]] = []
    for line in target.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            span = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(span, dict):
            spans.append(span)
    return spans


def summarize_spans(path: Path | str) -> dict[str, dict[str, float | int]]:
    """Aggregate count/total/max duration per stage."""
    summary: dict[str, dict[str, float | int]] = {}
    for span in read_spans(path):
        stage = str(span.get("stage") or "unknown")
        duration = float(span.get("duration_ms") or 0.0)
        bucket = summary.setdefault(stage, {"count": 0, "total_ms": 0.0, "max_ms": 0.0})
        bucket["count"] = int(bucket["count"]) + 1
        bucket["total_ms"] = round(float(bucket["total_ms"]) + duration, 3)
        bucket["max_ms"] = max(float(bucket["max_ms"]), duration)
    return summary
