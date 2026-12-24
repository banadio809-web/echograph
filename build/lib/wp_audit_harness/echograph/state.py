"""Actor/nonce state differential (Phase 7).

Unauthorized state write proof is not a grammar breakout; it is
a guard differential. Five attempts, each with its own token so
a write is attributable to exactly one actor/nonce combination:

- admin_valid_nonce        authorized control, must write
- subscriber_valid_nonce   capability probe
- subscriber_nonce_absent  nonce probe
- subscriber_nonce_invalid nonce probe
- anonymous_nonce_absent   authentication boundary

A subscriber write under any nonce mode proves the capability
check is missing (a capability check would block regardless of
nonce). A subscriber write with absent/invalid nonce also
proves the nonce check is missing. Admin writes while every
subscriber attempt is blocked refutes the candidate: the guard
is what causes the difference.

State effect evidence is the plugin-scope sink observation
(update_option with the attempt token) and/or the storage_write
event for the hypothesis storage chain containing the token.
"""
from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any, Callable

from .provenance import ProvenanceLedger
from .runner import _events_since, derive_template
from .safety import SafetyGovernor
from .stored import WpSession, _storage_events, _token_in_events
from .tokens import make_token

ATTEMPTS = (
    ("admin_valid_nonce", "eg_administrator", "valid"),
    ("subscriber_valid_nonce", "eg_subscriber", "valid"),
    ("subscriber_nonce_absent", "eg_subscriber", "absent"),
    ("subscriber_nonce_invalid", "eg_subscriber", "invalid"),
    ("anonymous_nonce_absent", None, "absent"),
)
INVALID_NONCE = "eg-invalid-nonce"


def _guard_response(status: int, body: str) -> str | None:
    text = body.strip()
    if text in ("-1", "0"):
        return "wp_die_" + text
    if '"success":false' in text.replace(" ", ""):
        return "json_error"
    if status in (401, 403):
        return "http_" + str(status)
    return None


def run_state_differential(
        hypothesis: dict[str, Any], base_url: str,
        events_path: str | Path,
        form_path: str = "/?pagename=eg-notice",
        password: str = "eg-sandbox-only",
        session_factory: Callable[[], Any] | None = None,
        ledger_path: str | Path | None = None) -> dict[str, Any]:
    SafetyGovernor().check_target(base_url)
    template = derive_template(hypothesis)
    parameter = str(hypothesis.get("source_path") or "value")
    chain = list(hypothesis.get("storage_chain") or
                 (hypothesis.get("manifest") or {})
                 .get("storage_observe") or [])
    ledger = ProvenanceLedger(ledger_path)
    entries: dict[str, dict[str, Any]] = {}
    for name, _user, _mode in ATTEMPTS:
        token = make_token(
            str(hypothesis.get("hypothesis_id")), parameter,
            "benign", execution_id=name)
        entry = {"token": token, "parameter": parameter,
                 "variant": "benign", "value": token}
        entries[name] = entry
        ledger.issue(str(hypothesis.get("hypothesis_id")), entry,
                     execution_id=name)
    factory = session_factory or (lambda: WpSession(base_url))
    path = Path(events_path)
    _, offset = _events_since(path, 0)
    sessions: dict[str, Any] = {}
    logins: dict[str, bool] = {}

    def session_for(username: str | None):
        key = username or "anonymous"
        if key not in sessions:
            session = factory()
            if username:
                logins[key] = bool(
                    session.login(username, password))
            sessions[key] = session
        return sessions[key]

    attempts = []
    for name, username, nonce_mode in ATTEMPTS:
        entry = entries[name]
        session = session_for(username)
        started = time.time()
        nonce = None
        if nonce_mode == "valid" and username:
            from .stored import harvest_nonce
            _status, page = session.get(form_path)
            _, offset = _events_since(path, offset)
            nonce = harvest_nonce(page)
        params = dict(template["params"])
        params[parameter] = entry["value"]
        if nonce_mode == "valid" and nonce:
            params["_wpnonce"] = nonce
        elif nonce_mode == "invalid":
            params["_wpnonce"] = INVALID_NONCE
        status, body = session.post(template["path"], params)
        events, offset = _events_since(path, offset)
        observations = ledger.observe_events(
            events,
            plugin_slug=str(hypothesis.get("plugin_slug")))
        plugin_obs = [o for o in observations
                      if o.token == entry["token"]
                      and o.detail.get("site_scope") == "plugin"]
        writes = _storage_events(events, "storage_write", chain)
        write_token = _token_in_events(writes, entry["token"])
        dispatch = [str(e.get("target")) for e in events
                    if e.get("kind") == "dispatch"]
        attempts.append({
            "attempt": name,
            "actor": username or "anonymous",
            "nonce_mode": nonce_mode,
            "nonce_harvested": bool(nonce),
            "token": entry["token"],
            "status": status,
            "body_preview": body[:200],
            "body_sha256": hashlib.sha256(
                body.encode()).hexdigest(),
            "dispatch": dispatch,
            "guard_response": _guard_response(status, body),
            "sink_observations": [o.detail for o in plugin_obs],
            "storage_write": bool(writes),
            "storage_write_token": write_token,
            "state_effect": bool(plugin_obs or write_token),
            "elapsed_seconds": round(time.time() - started, 3),
        })

    by_name = {a["attempt"]: a for a in attempts}
    admin = by_name["admin_valid_nonce"]
    subscriber = [a for a in attempts
                  if a["actor"] == "eg_subscriber"]
    anonymous = by_name["anonymous_nonce_absent"]
    subscriber_wrote = [a for a in subscriber
                        if a["state_effect"]]
    nonce_probe_wrote = [
        a for a in subscriber_wrote
        if a["nonce_mode"] in ("absent", "invalid")]
    dispatch_seen = any(
        str(hypothesis.get("entrypoint_id")) in a["dispatch"]
        for a in attempts)
    admin_wrote = bool(admin["state_effect"])
    all_subscriber_blocked = all(
        not a["state_effect"] for a in subscriber)

    if subscriber_wrote and nonce_probe_wrote:
        classification = "missing_capability_and_nonce"
    elif subscriber_wrote:
        classification = "missing_capability"
    elif admin_wrote and all_subscriber_blocked:
        classification = "guard_effective"
    else:
        classification = "inconclusive"

    def item(ok: bool, evidence: str, pending: bool = False):
        return {"status": "pending" if pending else
                ("supported" if ok else "unsupported"),
                "evidence": evidence}

    obligations = {
        "O1": item(
            dispatch_seen or admin_wrote,
            "dispatch " + str(hypothesis.get("entrypoint_id"))
            + " observed" if dispatch_seen else
            "authorized control reached sink; dispatch event "
            "not observed"),
        "O2": item(
            admin_wrote,
            "authorized control token written to "
            + (",".join(chain) or "state sink")
            if admin_wrote else
            "authorized control did not write; sink wiring "
            "unproven"),
        "O3": item(
            bool(admin["sink_observations"]
                 or admin["storage_write_token"]),
            "sink reached with token provenance at "
            + str((admin["sink_observations"] or [{}])[0]
                  .get("site"))),
        "O4": item(
            bool(subscriber_wrote),
            "subscriber state effect in "
            + ",".join(a["attempt"] for a in subscriber_wrote)
            if subscriber_wrote else
            "no subscriber attempt produced a state effect"),
        "O5": item(
            bool(admin_wrote
                 and not anonymous["state_effect"]
                 and (subscriber_wrote
                      or all_subscriber_blocked)),
            "admin wrote, anonymous blocked, subscriber "
            + ("wrote (" + classification + ")"
               if subscriber_wrote else
               "blocked in every nonce mode")
            if admin_wrote else
            "no authorized baseline; differential unproven"),
        "O6": item(False, "state minimized replay pending",
                   pending=True),
    }
    supported = [c for c in ("O1", "O2", "O3", "O4", "O5")
                 if obligations[c]["status"] == "supported"]
    if len(supported) == 5:
        verdict = "confirmed_candidate"
    elif (admin_wrote and all_subscriber_blocked
          and obligations["O4"]["status"] == "unsupported"):
        verdict = "refuted_candidate"
    else:
        verdict = "inconclusive"
    return {
        "hypothesis_id": hypothesis.get("hypothesis_id"),
        "plugin_slug": hypothesis.get("plugin_slug"),
        "actor": hypothesis.get("actor"),
        "oracle": "state",
        "mode": "actor_nonce_differential",
        "classification": classification,
        "form_path": form_path,
        "storage_chain": chain,
        "template": template,
        "logins": logins,
        "attempts": attempts,
        "obligations": obligations,
        "verdict": verdict,
    }
