"""EchoSpider event ingestion and labeling for EchoGraph (Cog 7).

Consumes EchoSpider JSONL events (from tools/echospider daemon + browser
workers) and produces receipt-backed exposure labels and obligation candidates.
Never promotes a label to verified; proof still requires the lab closure loop.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

from .contract import canonical_json, seal

EVENT_TYPES = frozenset({
    "plugin.activated", "surface.registered", "state.observed", "action.discovered",
    "nonce.observed", "endpoint.called", "data.returned", "setting.toggled",
    "surface.unlocked", "handler.unreachable", "canary.reflected", "canary.executed",
    "obligation.proposed", "coverage.updated", "exploration.completed",
    "role.discovered", "egress.blocked",
})
STANDARD_ROLES = frozenset({
    "anonymous", "subscriber", "contributor", "author", "editor",
    "administrator", "customer", "shop_manager",
})
CUSTOM_ROLE_RE = re.compile(r"^custom:[a-z0-9][a-z0-9_-]{0,62}$")
ROLES = STANDARD_ROLES
REQUIRED_FIELDS = (
    "schema_version", "event_id", "event_type", "plugin_slug", "plugin_version",
    "role", "observed_at", "provenance", "data",
)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def state_fingerprint(path: str, role: str, skeleton_hash: str,
                      flags: Sequence[str] = ()) -> str:
    payload = {"path": path, "role": role, "skeleton": skeleton_hash,
               "flags": list(flags)}
    return _sha256(json.dumps(payload, separators=(",", ":")))[:32]


def load_events(path: str | Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            events.append(item)
    return events


def validate_event(event: Mapping[str, Any]) -> list[str]:
    """Return validation errors for a single event (basic contract checks)."""
    errors: list[str] = []
    for field in REQUIRED_FIELDS:
        if field not in event:
            errors.append(f"missing field: {field}")
    if event.get("schema_version") != "1.0.0":
        errors.append("schema_version must be 1.0.0")
    if event.get("event_type") not in EVENT_TYPES:
        errors.append(f"unknown event_type: {event.get('event_type')}")
    role = event.get("role")
    if not isinstance(role, str) or not (
            role in ROLES or CUSTOM_ROLE_RE.fullmatch(role)):
        errors.append(f"unknown role: {event.get('role')}")
    if not isinstance(event.get("provenance"), dict) or "source" not in (event.get("provenance") or {}):
        errors.append("provenance.source required")
    if not isinstance(event.get("data"), dict):
        errors.append("data must be an object")
    return errors


def validate_events(events: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    errors = []
    count = 0
    for index, event in enumerate(events):
        count += 1
        for err in validate_event(event):
            errors.append(f"event[{index}]: {err}")
    return {"valid": len(errors) == 0, "count": count, "errors": errors}


def _event_baseline_signature(event: Mapping[str, Any]) -> str | None:
    event_type = event.get("event_type")
    if event_type not in {
            "surface.registered", "state.observed", "action.discovered",
            "nonce.observed", "endpoint.called", "data.returned"}:
        return None
    data = event.get("data") or {}
    source_url = (data.get("page_url") or data.get("state_url")
                  or data.get("url") or data.get("action") or "")
    try:
        path = urlsplit(str(source_url)).path or str(source_url)
    except ValueError:
        path = ""
    if event_type == "surface.registered":
        details = {key: data.get(key) for key in (
            "surface", "action", "route", "methods")}
    elif event_type == "state.observed":
        details = {key: data.get(key) for key in ("skeleton_hash", "title")}
    elif event_type == "action.discovered":
        details = {key: data.get(key) for key in (
            "kind", "method", "ajax_action", "fields", "nonce_fields")}
    elif event_type == "nonce.observed":
        details = {key: data.get(key) for key in ("name", "source_kind")}
    else:
        details = {key: data.get(key) for key in (
            "method", "status", "resource_type", "ajax_action")}
    if not any(value is not None for value in details.values()):
        return None
    return canonical_json({"event_type": event_type,
                           "role": event.get("role"),
                           "path": path,
                           "details": details})


def attribute_events_to_baseline(
        events: Iterable[Mapping[str, Any]],
        baseline_events: Iterable[Mapping[str, Any]] | None
        ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Annotate exact baseline matches; unavailable comparison stays unknown."""
    target_events = [dict(event) for event in events]
    if baseline_events is None:
        signatures = None
    else:
        signatures = {
            signature for event in baseline_events
            if (signature := _event_baseline_signature(event)) is not None}
    counts = {"baseline": 0, "plugin_specific": 0, "unresolved": 0}
    for event in target_events:
        signature = _event_baseline_signature(event)
        if signature is None or signatures is None:
            attribution = "unresolved"
        elif signature in signatures:
            attribution = "baseline"
        else:
            attribution = "plugin_specific"
        event["provenance"] = dict(event.get("provenance") or {})
        event["provenance"]["baseline_attribution"] = attribution
        event["provenance"]["baseline_match"] = (
            signature in signatures if signatures is not None and signature else None)
        counts[attribution] += 1
    return target_events, {
        "available": signatures is not None,
        "signature_count": len(signatures) if signatures is not None else 0,
        "event_counts": counts,
        "label_policy": "plugin_specific_only",
    }


def label_events(events: Iterable[Mapping[str, Any]],
                 plugin_slug: str | None = None) -> list[dict[str, Any]]:
    """Detect subscriber-visible nonces on admin-only actions, plus exposure summary.

    Returns sealed label records. A label is a candidate signal only.
    """
    events_list = list(events or [])
    priv_actions: set[str] = set()
    nopriv_actions: set[str] = set()
    actions_by_role: dict[str, list[dict[str, Any]]] = {}
    nonces_by_role: dict[str, list[dict[str, Any]]] = {}

    for event in events_list:
        attribution = (event.get("provenance") or {}).get(
            "baseline_attribution")
        if attribution and attribution != "plugin_specific":
            continue
        data = event.get("data") or {}
        if event.get("event_type") == "surface.registered":
            surface = data.get("surface")
            name = str(data.get("action") or "")
            if surface == "ajax_priv" and name:
                priv_actions.add(name)
            elif surface == "ajax_nopriv" and name:
                nopriv_actions.add(name)
        elif event.get("event_type") == "action.discovered":
            role = str(event.get("role") or "unknown")
            actions_by_role.setdefault(role, []).append(event)
        elif event.get("event_type") == "nonce.observed":
            role = str(event.get("role") or "unknown")
            nonces_by_role.setdefault(role, []).append(event)

    labels: list[dict[str, Any]] = []
    for role, actions in actions_by_role.items():
        if role == "administrator":
            continue
        role_nonces = nonces_by_role.get(role, [])
        for action in actions:
            data = action.get("data") or {}
            ajax_action = str(data.get("ajax_action") or "")
            nonce_fields = list(data.get("nonce_fields") or [])
            if not ajax_action:
                continue
            if ajax_action in priv_actions:
                label_kind = "subscriber_visible_nonce_on_admin_action"
                # Requires the same role to have observed a nonce on the page.
                matching_nonces = [
                    n for n in role_nonces
                    if str((n.get("data") or {}).get("value") or "")
                    and str((n.get("data") or {}).get("page_url") or "") ==
                    str(data.get("state_url") or "")
                ]
                if not matching_nonces:
                    matching_nonces = [n for n in role_nonces
                                       if str((n.get("data") or {}).get("value") or "")]
                if nonce_fields and matching_nonces:
                    record = {
                        "schema_version": "1.0.0",
                        "record_type": "echospider_label",
                        "label": label_kind,
                        "plugin_slug": plugin_slug or str(action.get("plugin_slug") or ""),
                        "plugin_version": str(action.get("plugin_version") or ""),
                        "role": role,
                        "handler": f"wp_ajax_{ajax_action}",
                        "ajax_action": ajax_action,
                        "nonce_fields": nonce_fields,
                        "state_url": data.get("state_url", ""),
                        "signal_level": "candidate",
                        "confidence": 0.8,
                        "evidence_event_ids": sorted({
                            str(action.get("event_id") or ""),
                            *[str(n.get("event_id") or "") for n in matching_nonces[:3]],
                        }),
                    }
                    labels.append(seal(record))
            elif ajax_action in nopriv_actions and role == "anonymous":
                continue

    # Deduplicate deterministic labels by (label, role, ajax_action).
    seen: set[tuple[str, str, str]] = set()
    unique: list[dict[str, Any]] = []
    for label in labels:
        key = (label["label"], label["role"], label["ajax_action"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(label)
    unique.sort(key=lambda r: (r["role"], r["ajax_action"]))
    return unique


def summarize_events(events: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    counts: dict[str, int] = {}
    roles: dict[str, int] = {}
    for event in events or []:
        counts[str(event.get("event_type"))] = counts.get(str(event.get("event_type")), 0) + 1
        roles[str(event.get("role"))] = roles.get(str(event.get("role")), 0) + 1
    return {"total": sum(counts.values()), "by_type": counts, "by_role": roles}
