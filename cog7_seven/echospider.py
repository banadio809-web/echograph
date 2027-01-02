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
    # Deep-probe oracle hits (authenticated route-specific probing; see
    # cog7_seven/deep_probe.py). Distinct from canary.* so baseline-diff
    # labeling never conflates a real oracle hit with a canary reflection.
    "probe.oracle_hit",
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


# --- Reproducible event identity -------------------------------------------
# event_id = sha256(canonical_json({plugin_slug, plugin_version, role,
# event_type, fingerprint, payload_hash, source, occurrence}))[:24]
# Occurrence indexes are derived by sorting the completed stream, so ids do
# not depend on emission order, process restarts, or which worker ran.
# See tools/echospider/contracts/event-id.md; Go and TS mirror this exactly.

def _event_payload_hash(event: Mapping[str, Any]) -> str:
    return _sha256(canonical_json(event.get("data") or {}))


def _event_identity_key(event: Mapping[str, Any]) -> tuple[str, ...]:
    provenance = event.get("provenance") or {}
    return (
        str(event.get("plugin_slug") or ""),
        str(event.get("plugin_version") or ""),
        str(event.get("role") or ""),
        str(event.get("event_type") or ""),
        str(event.get("fingerprint") or ""),
        _event_payload_hash(event),
        str(provenance.get("source") or ""),
    )


def mint_event_id(event: Mapping[str, Any], occurrence: int) -> str:
    """Deterministic event id for one event at one occurrence index."""
    key = _event_identity_key(event)
    body = {
        "plugin_slug": key[0],
        "plugin_version": key[1],
        "role": key[2],
        "event_type": key[3],
        "fingerprint": key[4],
        "payload_hash": key[5],
        "source": key[6],
        "occurrence": int(occurrence),
    }
    return _sha256(canonical_json(body))[:24]


def assign_event_ids(
    events: Iterable[Mapping[str, Any]],
    *,
    prior_events: Iterable[Mapping[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Return copies of events with reproducible ids assigned.

    Occurrence indexes come from sorting the completed stream by identity
    key; events identical to ones in prior_events (an existing stream file)
    continue after them. Input order never affects the assigned ids.
    """
    prior_counts: dict[tuple[str, ...], int] = {}
    for prior in prior_events:
        k = _event_identity_key(prior)
        prior_counts[k] = prior_counts.get(k, 0) + 1

    materialized = [dict(e) for e in events]
    order = sorted(
        range(len(materialized)),
        key=lambda i: _event_identity_key(materialized[i]),
    )
    counts = dict(prior_counts)
    for index in order:
        key = _event_identity_key(materialized[index])
        occurrence = counts.get(key, 0)
        materialized[index]["event_id"] = mint_event_id(materialized[index], occurrence)
        materialized[index]["occurrence"] = occurrence
        counts[key] = occurrence + 1
    return materialized


def verify_event_ids(
    events: Iterable[Mapping[str, Any]],
    *,
    prior_events: Iterable[Mapping[str, Any]] = (),
) -> list[str]:
    """Errors for events whose ids do not match the reproducible derivation."""
    materialized = [dict(e) for e in events]
    expected = assign_event_ids(materialized, prior_events=prior_events)
    errors: list[str] = []
    for index, (actual, want) in enumerate(zip(materialized, expected)):
        if str(actual.get("event_id") or "") != want["event_id"]:
            errors.append(f"event[{index}]: event_id mismatch")
    return errors


def sequence_state_from_events(
    events: Iterable[Mapping[str, Any]],
) -> dict[str, int]:
    """Persistable occurrence counts keyed by canonical identity key."""
    state: dict[str, int] = {}
    for event in events:
        key = "\x00".join(_event_identity_key(event))
        state[key] = state.get(key, 0) + 1
    return state


def save_sequence_state(state: Mapping[str, int], path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(state, sort_keys=True, indent=1) + "\n",
                      encoding="utf-8")
    return target


def load_sequence_state(path: str | Path) -> dict[str, int]:
    target = Path(path)
    if not target.is_file():
        return {}
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    return {str(k): int(v) for k, v in raw.items() if isinstance(v, (int, float))}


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
        if attribution == "baseline":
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
        # Index this role's observed nonces by page URL. A nonce only counts
        # toward an action when (a) it was observed on the SAME page as the
        # form (state_url == page_url) and (b) its observed name matches one
        # of the form's nonce_fields. The previous any-nonce-anywhere fallback
        # let a page-level REST nonce (wpApiSettings.nonce) label every admin
        # form on the page; that is exactly the flood this removes.
        # http_probe script-global nonces are named "<action>_nonce"-style or
        # plain "nonce"; accept an exact name match, or a name that contains
        # the field name (e.g. field "_wpnonce" observed as "my_wpnonce").
        def _nonce_matches(nonce_event: Mapping[str, Any]) -> bool:
            name = str((nonce_event.get("data") or {}).get("name") or "")
            return bool(name) and any(
                field and (name == field or field in name)
                for field in nonce_fields)

        for action in actions:
            data = action.get("data") or {}
            ajax_action = str(data.get("ajax_action") or "")
            nonce_fields = list(data.get("nonce_fields") or [])
            if not ajax_action:
                continue
            if ajax_action in priv_actions:
                label_kind = "subscriber_visible_nonce_on_admin_action"
                state_url = str(data.get("state_url") or "")
                same_page = [
                    n for n in role_nonces
                    if str((n.get("data") or {}).get("value") or "")
                    and str((n.get("data") or {}).get("page_url") or "") == state_url
                ]
                strong = [n for n in same_page if _nonce_matches(n)]
                # Weaker tier: same page, some other nonce field name. Still a
                # candidate (the page demonstrably leaks nonces to this role),
                # but lower confidence and explicitly marked.
                matching_nonces = strong or same_page
                if matching_nonces:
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
                        "confidence": (0.5 if attribution == "unresolved" else (0.85 if strong else 0.5)),
                        "baseline_attribution": attribution or "unresolved",
                        "match_strength": "field_and_page" if strong else "page_only",
                        "evidence_event_ids": sorted({
                            str(action.get("event_id") or ""),
                            *[str(n.get("event_id") or "") for n in matching_nonces[:3]],
                        }),
                    }
                    labels.append(seal(record))
            elif ajax_action in nopriv_actions and role == "anonymous":
                continue
            elif ajax_action not in priv_actions and ajax_action not in nopriv_actions:
                # No surface.registered evidence: fall back to entrypoint
                # kind recorded on the action event itself. http_probe
                # records handler="wp_ajax_<action>" (priv) for observed
                # forms; a nopriv marker there means public. Only label
                # when the handler proves priv (never guess from data).
                _handler = str(action.get("provenance", {}).get("handler") or "") if isinstance(action.get("provenance"), dict) else ""
                _is_priv = _handler.startswith("wp_ajax_") and "nopriv" not in _handler
                if _is_priv and role != "anonymous":
                    label_kind = "subscriber_visible_nonce_on_admin_action"
                    state_url = str(data.get("state_url") or "")
                    same_page2 = [
                        n for n in role_nonces
                        if str((n.get("data") or {}).get("value") or "")
                        and str((n.get("data") or {}).get("page_url") or "") == state_url
                    ]
                    strong2 = [n for n in same_page2 if _nonce_matches(n)]
                    matching2 = strong2 or same_page2
                    if matching2:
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
                            "confidence": 0.85 if strong2 else 0.5,
                            "baseline_attribution": attribution or "unresolved",
                            "match_strength": "field_and_page" if strong2 else "page_only",
                            "evidence_event_ids": sorted({
                                str(action.get("event_id") or ""),
                                *[str(n.get("event_id") or "") for n in matching2[:3]],
                            }),
                        }
                        labels.append(seal(record))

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
