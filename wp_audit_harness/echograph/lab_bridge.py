"""Bridge runtime_lab traces -> EchoGraph differential events.

runtime_lab (Lab A) emits an aggregate trace.json (ajax_actions,
rest_routes, shortcodes, cap_checks, option_writes) via its mu-plugin
tracer. The EchoGraph differential runner consumes a per-request JSONL
event stream (request_start/dispatch/sink/request_end) and, through the
provenance ledger, binds tokens to sink observations.

This module converts one Lab A trace document into that event shape so a
real Lab A run can feed run_differential without reviving retired Lab B.
Bridging is lossy by design: Lab A traces are aggregates (no per-request
slicing, no token values), so converted events carry the trace markers
with empty sink args -- provenance will (correctly) yield no token
observations and the differential stays inconclusive rather than
fabricating confirmation. A token-bearing Lab A (mu-plugin echoing
request values into option_writes/sinks) upgrades automatically.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _events_for_entry(entrypoint: str, sink_target: str,
                      site_file: str = "", site_line: int = 0) -> list[dict[str, Any]]:
    site: dict[str, Any] = {}
    if site_file:
        site["file"] = site_file
    if site_line:
        site["line"] = site_line
    sink_event: dict[str, Any] = {"kind": "sink", "target": sink_target,
                                  "execution_id": "labA-bridge", "seq": 1}
    if site:
        sink_event["site"] = site
    sink_event["args"] = [{"preview": ""}]
    return [
        {"kind": "request_start"},
        {"kind": "dispatch", "target": entrypoint,
         "callbacks": [{"callback": ""}]},
        sink_event,
        {"kind": "request_end"},
    ]


def trace_to_events(trace: dict[str, Any],
                      hypothesis: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Convert a Lab A trace document to differential events.

    Entrypoints and option writes are taken from the trace; when a
    hypothesis is supplied, its entrypoint/sink are matched so only the
    bridged entrypoint for that hypothesis is emitted.
    """
    events: list[dict[str, Any]] = []
    hyp_entry = str((hypothesis or {}).get("entrypoint_id") or "")
    manifest = (hypothesis or {}).get("manifest") or {}
    sink_hooks = manifest.get("sink_hooks") or []
    hyp_sink = ""
    if sink_hooks:
        hyp_sink = str(sink_hooks[0].get("target") or "")

    def _names(key: str) -> list[str]:
        out = []
        for item in trace.get(key) or []:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict):
                for k in ("action", "name", "route", "hook", "tag"):
                    if item.get(k):
                        out.append(str(item[k]))
                        break
        return out

    ajax = _names("ajax_actions")
    rest = _names("rest_routes")
    shorts = _names("shortcodes")
    entries: list[str] = []
    for a in ajax:
        entries.append(a if a.startswith("wp_ajax") else "wp_ajax_" + a)
    for r in rest:
        entries.append(r if r.startswith("/") else "/" + r)
    for s in shorts:
        entries.append("shortcode:" + s)
    if hyp_entry:
        entries = [e for e in entries if e == hyp_entry or hyp_entry.endswith(e)
                   or e.endswith(hyp_entry)] or [hyp_entry]
        if not entries:
            entries = [hyp_entry]
    sink_target = hyp_sink or "update_option"
    # option_writes present -> an options sink was observed in Lab A.
    writes = trace.get("option_writes") or []
    for entry in entries or ([hyp_entry] if hyp_entry else []):
        events.extend(_events_for_entry(entry, sink_target))
    _ = writes  # presence noted; args stay empty (see module docstring)
    return events


def trace_file_to_events(path: str | Path,
                             hypothesis: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("Lab A trace must be a JSON object")
    return trace_to_events(doc, hypothesis)


def write_events_jsonl(path: str | Path, events: list[dict[str, Any]]) -> int:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev) + "\n")
    return len(events)