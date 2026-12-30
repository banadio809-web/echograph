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
            "surface", "action", "route", "methods", "name", "hook")}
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
        "label_policy": "plugin_specific_or_unresolved_capped",
    }



def _label_record(*, kind_label: str, event: Mapping[str, Any], role: str,
                  entrypoint: Mapping[str, Any], confidence: float,
                  evidence_ids: Iterable[str], extra: Mapping[str, Any] | None = None,
                  plugin_slug: str | None = None) -> dict[str, Any]:
    attribution = str((event.get("provenance") or {}).get("baseline_attribution") or "plugin_specific")
    capped = confidence
    if attribution == "unresolved":
        capped = min(confidence, 0.5)
    record: dict[str, Any] = {
        "schema_version": "1.0.0",
        "record_type": "echospider_label",
        "label": kind_label,
        "plugin_slug": plugin_slug or str(event.get("plugin_slug") or ""),
        "plugin_version": str(event.get("plugin_version") or ""),
        "role": role,
        "handler": str(entrypoint.get("handler") or ""),
        "ajax_action": str(entrypoint.get("ajax_action") or ""),
        "entrypoint": dict(entrypoint),
        "baseline_attribution": attribution,
        "signal_level": "candidate",
        "confidence": round(float(capped), 2),
        "evidence_event_ids": sorted({str(x) for x in evidence_ids if str(x)}),
    }
    if extra:
        record.update(dict(extra))
    return seal(record)


def _entrypoint_for_ajax(action: str, surface: str = "ajax_priv") -> dict[str, Any]:
    kind = "ajax_nopriv" if surface == "ajax_nopriv" else "ajax"
    handler = f"wp_ajax_nopriv_{action}" if kind == "ajax_nopriv" else f"wp_ajax_{action}"
    return {"kind": kind, "id": action, "handler": handler, "ajax_action": action}


def label_events(events: Iterable[Mapping[str, Any]],
                 plugin_slug: str | None = None) -> list[dict[str, Any]]:
    """Produce exposure labels from EchoSpider events (candidate signals only).

    Taxonomy: subscriber_visible_nonce_on_admin_action (legacy nonce leak),
    anon_reachable_ajax_nopriv, low_role_reached_handler (endpoint.called 2xx),
    handler_unreachable_by_low_role (negative evidence), canary_reflected,
    canary_executed, sensitive_data_returned_to_low_role,
    setting_toggled_by_low_role, surface_exposed_{rest,shortcode,block,cron}.
    Events attributed "baseline" (stock WP) are excluded; "unresolved"
    (no baseline configured) stays eligible at capped confidence.
    """
    events_list = list(events or [])
    priv_actions: set[str] = set()
    nopriv_actions: set[str] = set()
    surfaces: list[dict[str, Any]] = []
    actions_by_role: dict[str, list[dict[str, Any]]] = {}
    nonces_by_role: dict[str, list[dict[str, Any]]] = {}
    endpoints_by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}

    for event in events_list:
        attribution = (event.get("provenance") or {}).get("baseline_attribution")
        if attribution == "baseline":
            continue
        data = event.get("data") or {}
        etype = event.get("event_type")
        if etype == "surface.registered":
            surface = str(data.get("surface") or "")
            name = str(data.get("action") or data.get("route") or data.get("name") or data.get("hook") or "")
            surfaces.append({"surface": surface, "name": name, "data": dict(data), "event": event})
            if surface == "ajax_priv" and name:
                priv_actions.add(name)
            elif surface == "ajax_nopriv" and name:
                nopriv_actions.add(name)
        elif etype == "action.discovered":
            role = str(event.get("role") or "unknown")
            actions_by_role.setdefault(role, []).append(event)
        elif etype == "nonce.observed":
            role = str(event.get("role") or "unknown")
            nonces_by_role.setdefault(role, []).append(event)
        elif etype in {"endpoint.called", "canary.reflected", "canary.executed", "data.returned", "setting.toggled"}:
            role = str(event.get("role") or "unknown")
            action = str(data.get("ajax_action") or "")
            route = str(data.get("route") or data.get("url") or "")
            key_action = action or route
            if key_action:
                endpoints_by_key.setdefault((role, key_action), []).append(event)

    labels: list[dict[str, Any]] = []

    def _endpoint_entry(ep_event: Mapping[str, Any]) -> dict[str, Any]:
        data = ep_event.get("data") or {}
        action = str(data.get("ajax_action") or "")
        route = str(data.get("route") or "")
        if action:
            surface = "ajax_nopriv" if action in nopriv_actions else "ajax_priv"
            return _entrypoint_for_ajax(action, surface)
        return {"kind": "rest" if route else "direct", "id": route,
                "handler": route, "route": route,
                "methods": list(data.get("methods") or [])}

    for (role, _key), eps in sorted(endpoints_by_key.items()):
        if role == "administrator":
            continue
        for ep in eps:
            data = ep.get("data") or {}
            etype = str(ep.get("event_type") or "")
            entrypoint = _endpoint_entry(ep)
            action = str(entrypoint.get("ajax_action") or "")
            status = data.get("status")
            try:
                status_i = int(status) if status is not None else None
            except (TypeError, ValueError):
                status_i = None
            is2xx = status_i is not None and 200 <= status_i < 300
            extra: dict[str, Any] = {"state_url": str(data.get("state_url") or data.get("url") or data.get("page_url") or "")}
            if isinstance(status, (int, float, str)):
                extra["status"] = status
            if etype == "canary.reflected":
                labels.append(_label_record(kind_label="canary_reflected", event=ep, role=role,
                                            entrypoint=entrypoint, confidence=0.85,
                                            evidence_ids=[ep.get("event_id")], extra=extra, plugin_slug=plugin_slug))
            elif etype == "canary.executed":
                labels.append(_label_record(kind_label="canary_executed", event=ep, role=role,
                                            entrypoint=entrypoint, confidence=0.95,
                                            evidence_ids=[ep.get("event_id")], extra=extra, plugin_slug=plugin_slug))
            elif etype == "data.returned":
                labels.append(_label_record(kind_label="sensitive_data_returned_to_low_role", event=ep, role=role,
                                            entrypoint=entrypoint, confidence=0.85,
                                            evidence_ids=[ep.get("event_id")], extra=extra, plugin_slug=plugin_slug))
            elif etype == "setting.toggled":
                labels.append(_label_record(kind_label="setting_toggled_by_low_role", event=ep, role=role,
                                            entrypoint=entrypoint, confidence=0.9,
                                            evidence_ids=[ep.get("event_id")], extra=extra, plugin_slug=plugin_slug))
            elif etype == "endpoint.called":
                if action and action in nopriv_actions and role == "anonymous":
                    labels.append(_label_record(kind_label="anon_reachable_ajax_nopriv", event=ep, role=role,
                                                entrypoint=entrypoint, confidence=0.9 if is2xx else 0.7,
                                                evidence_ids=[ep.get("event_id")], extra=extra, plugin_slug=plugin_slug))
                elif action and action in priv_actions and is2xx:
                    labels.append(_label_record(kind_label="low_role_reached_handler", event=ep, role=role,
                                                entrypoint=entrypoint, confidence=0.85,
                                                evidence_ids=[ep.get("event_id")], extra=extra, plugin_slug=plugin_slug))
                elif action and action in priv_actions and status_i in {0, 401, 403}:
                    labels.append(_label_record(kind_label="handler_unreachable_by_low_role", event=ep, role=role,
                                                entrypoint=entrypoint, confidence=0.7,
                                                evidence_ids=[ep.get("event_id")], extra=extra, plugin_slug=plugin_slug))
                elif entrypoint.get("route") and is2xx and role in {"anonymous", "subscriber", "contributor", "author", "customer"}:
                    labels.append(_label_record(kind_label="low_role_reached_handler", event=ep, role=role,
                                                entrypoint=entrypoint, confidence=0.8,
                                                evidence_ids=[ep.get("event_id")], extra=extra, plugin_slug=plugin_slug))

    seen_surface_labels: set[tuple[str, str, str, str]] = set()
    for surf in surfaces:
        surface = surf["surface"]; name = surf["name"]; event = surf["event"]
        role = str(event.get("role") or "anonymous")
        if not name:
            continue
        if surface == "ajax_nopriv":
            entrypoint = _entrypoint_for_ajax(name, "ajax_nopriv")
            key = ("anon_reachable_ajax_nopriv", "anonymous", name, "")
            if key not in seen_surface_labels:
                seen_surface_labels.add(key)
                labels.append(_label_record(kind_label="anon_reachable_ajax_nopriv", event=event, role="anonymous",
                                            entrypoint=entrypoint, confidence=0.75,
                                            evidence_ids=[event.get("event_id")], plugin_slug=plugin_slug))
        elif surface in {"rest", "rest_route", "shortcode", "block", "cron"}:
            kind_map = {"rest": "rest", "rest_route": "rest", "shortcode": "shortcode", "block": "block", "cron": "cron"}
            kind = kind_map[surface]
            entrypoint = {"kind": kind, "id": name, "handler": name}
            if kind == "rest":
                entrypoint["route"] = name
                entrypoint["methods"] = list(surf["data"].get("methods") or [])
                if surf["data"].get("permission_callback") is not None:
                    entrypoint["permission_callback"] = surf["data"].get("permission_callback")
            lbl = f"surface_exposed_{kind}"
            key = (lbl, role, name, kind)
            if key not in seen_surface_labels:
                seen_surface_labels.add(key)
                labels.append(_label_record(kind_label=lbl, event=event, role=role if role != "administrator" else "anonymous",
                                            entrypoint=entrypoint, confidence=0.6,
                                            evidence_ids=[event.get("event_id")], plugin_slug=plugin_slug))

    for role, actions in actions_by_role.items():
        if role == "administrator":
            continue
        role_nonces = nonces_by_role.get(role, [])
        for action_ev in actions:
            data = action_ev.get("data") or {}
            ajax_action = str(data.get("ajax_action") or "")
            nonce_fields = list(data.get("nonce_fields") or [])
            if not ajax_action or ajax_action not in priv_actions:
                continue
            if not nonce_fields:
                continue
            exact = [n for n in role_nonces
                     if str((n.get("data") or {}).get("name") or "") in nonce_fields
                     and str((n.get("data") or {}).get("value") or "")]
            same_page = [n for n in role_nonces
                         if str((n.get("data") or {}).get("value") or "")
                         and str((n.get("data") or {}).get("page_url") or "") == str(data.get("state_url") or "")]
            any_nonce = [n for n in role_nonces if str((n.get("data") or {}).get("value") or "")]
            if exact:
                matching, conf = exact, 0.8
            elif same_page:
                matching, conf = same_page, 0.65
            elif any_nonce:
                matching, conf = any_nonce, 0.5
            else:
                continue
            labels.append(_label_record(
                kind_label="subscriber_visible_nonce_on_admin_action", event=action_ev, role=role,
                entrypoint=_entrypoint_for_ajax(ajax_action, "ajax_priv"), confidence=conf,
                evidence_ids=[action_ev.get("event_id"), *[n.get("event_id") for n in matching[:3]]],
                extra={"nonce_fields": nonce_fields, "state_url": data.get("state_url", ""),
                       "nonce_binding": "exact_name" if exact else ("same_page" if same_page else "any_nonce")},
                plugin_slug=plugin_slug))

    seen: set[tuple[str, str, str, str]] = set()
    unique: list[dict[str, Any]] = []
    for label in labels:
        entrypoint = label.get("entrypoint") or {}
        key = (str(label.get("label")), str(label.get("role")),
               str(label.get("ajax_action") or entrypoint.get("id") or label.get("handler") or ""),
               str(entrypoint.get("kind") or ""))
        if key in seen:
            continue
        seen.add(key)
        unique.append(label)
    unique.sort(key=lambda r: (str(r.get("role")), str(r.get("ajax_action") or (r.get("entrypoint") or {}).get("id") or ""), str(r.get("label"))))
    return unique

def summarize_events(events: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    counts: dict[str, int] = {}
    roles: dict[str, int] = {}
    for event in events or []:
        counts[str(event.get("event_type"))] = counts.get(str(event.get("event_type")), 0) + 1
        roles[str(event.get("role"))] = roles.get(str(event.get("role")), 0) + 1
    return {"total": sum(counts.values()), "by_type": counts, "by_role": roles}
