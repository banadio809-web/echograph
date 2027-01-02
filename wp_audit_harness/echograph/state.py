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

An attempt supports a state effect only when a read-back observer sees
the unique request token in the bound state key. Instrumented sink and
storage_write events corroborate that observation but cannot replace it.
Every attempt starts and ends with a verified snapshot restore. A separate
guarded negative-control request must be blocked and leave its canary unchanged.
"""
from __future__ import annotations

import hashlib
import re
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable

from .provenance import ProvenanceLedger
from .oracles import state_oracle
from .runner import _events_since, derive_template
from .safety import ResourceCaps, SafetyError, SafetyGovernor
from .stored import (
    WpSession, _storage_events, _token_in_events, harvest_nonce,
    recipe_nonce_parameter)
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


def _pending_obligations(reason: str) -> dict[str, dict[str, str]]:
    return {code: {"status": "pending", "evidence": reason}
            for code in ("O1", "O2", "O3", "O4", "O5", "O6")}


def _restore_snapshot(snapshot: dict[str, Any],
                      restore: Callable[[dict[str, Any]], dict[str, Any]]
                      ) -> dict[str, Any]:
    try:
        receipt = restore(snapshot)
    except Exception as exc:
        return {"verified": False, "error": "%s: %s" % (
            type(exc).__name__, exc)}
    verified = bool(
        isinstance(receipt, dict)
        and receipt.get("restored") is True
        and receipt.get("snapshot_id") == snapshot["snapshot_id"]
        and receipt.get("state_hash") == snapshot["state_hash"])
    return {"verified": verified,
            "snapshot_id": snapshot["snapshot_id"],
            "state_hash": receipt.get("state_hash")
            if isinstance(receipt, dict) else None,
            "receipt": receipt}


def _validate_negative_control(control: dict[str, Any],
                               governor: SafetyGovernor) -> dict[str, Any]:
    if not isinstance(control, dict) or control.get("guarded") is not True:
        raise ValueError("a separate guarded negative-control recipe is required")
    actor = control.get("actor")
    if actor not in {"anonymous", "subscriber", "contributor", "author",
                     "editor", "administrator"}:
        raise ValueError("negative-control actor is not a supported lab role")
    state_key = control.get("state_key")
    request = control.get("request") or {}
    if not isinstance(request, dict):
        raise ValueError("negative-control request must be an object")
    method = str(request.get("method") or "").upper()
    path = governor.check_local_path(request.get("path"))
    params = request.get("params") or {}
    if not isinstance(state_key, str) or not state_key.strip():
        raise ValueError("negative control needs a state_key")
    if method not in {"GET", "POST"} or not isinstance(params, dict):
        raise ValueError("negative control needs a GET/POST request recipe")
    if not all(isinstance(key, str) and isinstance(value, str)
               for key, value in params.items()):
        raise ValueError("negative-control parameters must be string pairs")
    nonce_mode = control.get("nonce_mode", "absent")
    if nonce_mode not in {"absent", "invalid"}:
        raise ValueError("negative-control nonce mode must be absent or invalid")
    nonce_parameter = str(control.get("nonce_parameter") or "_wpnonce")
    if not re.fullmatch(r"[A-Za-z0-9_.\[\]-]{1,128}", nonce_parameter):
        raise ValueError("negative-control nonce parameter is invalid")
    return {"actor": actor, "state_key": state_key,
            "guarded": True, "request": {"method": method,
                                           "path": path,
                                           "params": dict(params)},
            "nonce_mode": nonce_mode,
            "nonce_parameter": nonce_parameter}


def _observed_state(state_observe: Callable[[str], dict[str, Any]],
                    key: str) -> dict[str, Any]:
    value = state_observe(key)
    if not isinstance(value, dict):
        raise ValueError("state observer must return a keyed object")
    if key not in value:
        return {key: None}
    return value


def run_state_differential(
        hypothesis: dict[str, Any], base_url: str,
        events_path: str | Path,
        form_path: str = "/?pagename=eg-notice",
        password: str = "eg-sandbox-only",
        session_factory: Callable[[], Any] | None = None,
        ledger_path: str | Path | None = None,
        state_snapshot: Callable[[], dict[str, Any]] | None = None,
        state_restore: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        state_observe: Callable[[str], dict[str, Any]] | None = None,
        guarded_negative_control: dict[str, Any] | None = None,
        caps: ResourceCaps | None = None,
        request_timeout: float = 15.0) -> dict[str, Any]:
    governor = SafetyGovernor()
    governor.check_target(base_url)
    form_path = governor.check_local_path(form_path)
    caps = caps or ResourceCaps()
    governor.check_budget(len(ATTEMPTS) + 1, 0,
                          len(ATTEMPTS) * 2 + 3, caps)
    if request_timeout <= 0 or request_timeout > 60:
        raise ValueError("request timeout must be between 0 and 60 seconds")
    template = derive_template(hypothesis)
    parameter = str(hypothesis.get("source_path") or "value")
    nonce_parameter = recipe_nonce_parameter(hypothesis)
    chain = list(hypothesis.get("storage_chain") or
                 (hypothesis.get("manifest") or {})
                 .get("storage_observe") or [])
    state_key = (chain[0] if chain else
                 ((hypothesis.get("request_recipe") or {})
                  .get("expected_effect") or {}).get("target"))
    common = {
        "hypothesis_id": hypothesis.get("hypothesis_id"),
        "plugin_slug": hypothesis.get("plugin_slug"),
        "actor": hypothesis.get("actor"),
        "oracle": "state",
        "mode": "actor_nonce_differential",
        "classification": "inconclusive",
        "form_path": form_path,
        "state_key": state_key,
        "storage_chain": chain,
        "template": template,
    }
    if (not callable(state_snapshot) or not callable(state_restore)
            or not callable(state_observe) or not state_key):
        reason = ("state snapshot/restore/readback adapters and a state key "
                  "are required; no requests sent")
        return {**common, "attempts": [],
                "obligations": _pending_obligations(reason),
                "cleanup": {"verified": False, "reason": reason},
                "verdict": "inconclusive"}
    try:
        negative_control = _validate_negative_control(
            guarded_negative_control, governor)
    except (TypeError, ValueError, SafetyError) as exc:
        reason = str(exc) + "; no requests sent"
        return {**common, "attempts": [],
                "obligations": _pending_obligations(reason),
                "cleanup": {"verified": False, "reason": reason},
                "verdict": "inconclusive"}
    try:
        _observed_state(state_observe, state_key)
    except Exception as exc:
        reason = "state readback failed before requests: %s: %s" % (
            type(exc).__name__, exc)
        return {**common, "attempts": [],
                "obligations": _pending_obligations(reason),
                "cleanup": {"verified": False, "reason": reason},
                "verdict": "inconclusive"}
    try:
        snapshot = state_snapshot()
    except Exception as exc:
        reason = "baseline snapshot failed: %s: %s" % (
            type(exc).__name__, exc)
        return {**common, "attempts": [],
                "obligations": _pending_obligations(reason),
                "cleanup": {"verified": False, "reason": reason},
                "verdict": "inconclusive"}
    if (not isinstance(snapshot, dict) or not snapshot.get("snapshot_id")
            or not snapshot.get("state_hash")):
        reason = "baseline snapshot requires snapshot_id and state_hash"
        return {**common, "attempts": [],
                "obligations": _pending_obligations(reason),
                "cleanup": {"verified": False, "reason": reason},
                "verdict": "inconclusive"}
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
    factory = session_factory or (
        lambda: WpSession(
            base_url, timeout=request_timeout,
            max_response_bytes=caps.max_response_bytes))
    path = Path(events_path)
    _, offset = _events_since(path, 0, caps.max_event_bytes)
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

    def execute_attempt(name: str, username: str | None,
                        nonce_mode: str, offset: int
                        ) -> tuple[dict[str, Any], int]:
        entry = entries[name]
        session = session_for(username)
        started = time.time()
        before_state = _observed_state(state_observe, state_key)
        nonce = None
        if nonce_mode == "valid" and username:
            _status, page = session.get(form_path)
            if not isinstance(page, str) or len(page.encode("utf-8")) > \
                    caps.max_response_bytes:
                raise SafetyError("sandbox response byte cap exceeded")
            _, offset = _events_since(path, offset, caps.max_event_bytes)
            nonce = harvest_nonce(page, nonce_parameter)
        params = dict(template["params"])
        params[parameter] = entry["value"]
        if nonce_mode == "valid" and nonce:
            params[nonce_parameter] = nonce
        elif nonce_mode == "invalid":
            params[nonce_parameter] = INVALID_NONCE
        status, body = session.post(template["path"], params)
        if not isinstance(body, str) or len(body.encode("utf-8")) > \
                caps.max_response_bytes:
            raise SafetyError("sandbox response byte cap exceeded")
        events, offset = _events_since(path, offset, caps.max_event_bytes)
        after_state = _observed_state(state_observe, state_key)
        observed_effect = state_oracle(
            before_state, after_state, state_key, entry["token"])
        observations = ledger.observe_events(
            events, plugin_slug=str(hypothesis.get("plugin_slug")))
        plugin_obs = [o for o in observations
                      if o.token == entry["token"]
                      and o.detail.get("site_scope") == "plugin"]
        writes = _storage_events(events, "storage_write", chain)
        write_token = _token_in_events(writes, entry["token"])
        dispatch = [str(e.get("target")) for e in events
                    if e.get("kind") == "dispatch"]
        return ({
            "attempt": name,
            "actor": username or "anonymous",
            "nonce_mode": nonce_mode,
            "nonce_harvested": bool(nonce),
            "token": entry["token"],
            "status": status,
            "body_preview": body[:200],
            "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
            "dispatch": dispatch,
            "guard_response": _guard_response(status, body),
            "sink_observations": [o.detail for o in plugin_obs],
            "storage_write": bool(writes),
            "storage_write_token": write_token,
            "state_oracle": observed_effect,
            "state_effect": observed_effect["effect_supported"],
            "instrumented_state_effect": bool(plugin_obs or write_token),
            "elapsed_seconds": round(time.time() - started, 3),
        }, offset)

    attempts = []
    restore_receipts = []
    reset_count = 0
    error = None
    guarded_control_result = None
    started_all = time.monotonic()
    def perform_attempts():
        nonlocal offset, reset_count, error, guarded_control_result
        for name, username, nonce_mode in ATTEMPTS:
            governor.check_budget(len(attempts) + 1,
                                  time.monotonic() - started_all,
                                  reset_count + 1, caps)
            pre_reset = _restore_snapshot(snapshot, state_restore)
            reset_count += 1
            restore_receipts.append({"attempt": name, "phase": "before",
                                     **pre_reset})
            if not pre_reset["verified"]:
                error = "baseline reset failed before " + name
                break
            _, offset = _events_since(path, offset, caps.max_event_bytes)
            try:
                attempt, offset = execute_attempt(
                    name, username, nonce_mode, offset)
            except Exception as exc:
                error = "%s: %s" % (type(exc).__name__, exc)
                attempt = None
            post_reset = _restore_snapshot(snapshot, state_restore)
            reset_count += 1
            restore_receipts.append({"attempt": name, "phase": "after",
                                     **post_reset})
            _, offset = _events_since(path, offset, caps.max_event_bytes)
            if attempt is not None:
                attempt["baseline_reset"] = pre_reset
                attempt["post_attempt_restore"] = post_reset
                attempts.append(attempt)
            governor.check_budget(len(attempts),
                                  time.monotonic() - started_all,
                                  reset_count, caps)
            if not post_reset["verified"]:
                error = "baseline restore failed after " + name
                break
            if error:
                break
        if error or len(attempts) != len(ATTEMPTS):
            return
        governor.check_budget(len(ATTEMPTS) + 1,
                              time.monotonic() - started_all,
                              reset_count + 1, caps)
        control_reset = _restore_snapshot(snapshot, state_restore)
        reset_count += 1
        restore_receipts.append({"phase": "before_negative_control",
                                 **control_reset})
        if not control_reset["verified"]:
            error = "baseline reset failed before guarded negative control"
            return
        control_key = negative_control["state_key"]
        control_before = _observed_state(state_observe, control_key)
        control_actor = negative_control["actor"]
        control_username = (None if control_actor == "anonymous" else
                            "eg_" + control_actor)
        control_session = session_for(control_username)
        request = negative_control["request"]
        control_params = dict(request["params"])
        if negative_control["nonce_mode"] == "invalid":
            control_params[negative_control["nonce_parameter"]] = INVALID_NONCE
        else:
            control_params.pop(negative_control["nonce_parameter"], None)
        if request["method"] == "POST":
            control_status, control_body = control_session.post(
                request["path"], control_params)
        else:
            query = urllib.parse.urlencode(control_params)
            control_path = request["path"] + (
                ("&" if "?" in request["path"] else "?") + query
                if query else "")
            control_path = governor.check_local_path(control_path)
            control_status, control_body = control_session.get(control_path)
        if (not isinstance(control_body, str)
                or len(control_body.encode("utf-8")) > caps.max_response_bytes):
            raise SafetyError("negative-control response byte cap exceeded")
        control_events, offset = _events_since(
            path, offset, caps.max_event_bytes)
        control_after = _observed_state(state_observe, control_key)
        control_oracle = state_oracle(
            control_before, control_after, control_key)
        guard = _guard_response(control_status, control_body)
        post_control_reset = _restore_snapshot(snapshot, state_restore)
        reset_count += 1
        restore_receipts.append({"phase": "after_negative_control",
                                 **post_control_reset})
        _, offset = _events_since(path, offset, caps.max_event_bytes)
        guarded_control_result = {
            "actor": control_actor,
            "state_key": control_key,
            "request": request,
            "status": control_status,
            "body_preview": control_body[:200],
            "guard_response": guard,
            "state_oracle": control_oracle,
            "dispatch": [str(event.get("target")) for event in control_events
                         if event.get("kind") == "dispatch"],
            "passed": (not control_oracle["changed"] and guard is not None),
            "restore": post_control_reset,
        }
        governor.check_budget(len(ATTEMPTS) + 1,
                              time.monotonic() - started_all,
                              reset_count, caps)
        if not post_control_reset["verified"]:
            error = "baseline restore failed after guarded negative control"
        elif not guarded_control_result["passed"]:
            error = "guarded negative control did not prove a blocked no-effect"

    try:
        perform_attempts()
    finally:
        final_restore = _restore_snapshot(snapshot, state_restore)
    reset_count += 1
    restore_receipts.append({"phase": "final", **final_restore})
    if not final_restore["verified"] and not error:
        error = "final baseline restore failed"
    complete = (len(attempts) == len(ATTEMPTS)
                and all(receipt["verified"] for receipt in restore_receipts)
                and bool(guarded_control_result
                         and guarded_control_result["passed"]))

    if not complete:
        reason = error or "state differential/cleanup was incomplete"
        return {**common,
                "logins": logins,
                "attempts": attempts,
                "restore_receipts": restore_receipts,
                "guarded_negative_control": guarded_control_result,
                "cleanup": {"verified": False,
                            "snapshot_id": snapshot["snapshot_id"],
                            "state_hash": snapshot["state_hash"],
                            "final_restore": final_restore,
                            "reason": reason},
                "obligations": _pending_obligations(reason),
                "verdict": "inconclusive"}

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
            bool(admin["state_oracle"]["effect_supported"]),
            "read-back observed the unique authorized control token at "
            + str(admin["state_oracle"]["key"])),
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
                       or all_subscriber_blocked)
                 and guarded_control_result["passed"]),
             "admin wrote, anonymous blocked, subscriber "
             + ("wrote (" + classification + ")"
                if subscriber_wrote else
                "blocked in every nonce mode")
             + "; separate guarded control blocked without effect"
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
        "restore_receipts": restore_receipts,
        "guarded_negative_control": guarded_control_result,
        "cleanup": {"verified": True,
                    "snapshot_id": snapshot["snapshot_id"],
                    "state_hash": snapshot["state_hash"],
                    "final_restore": final_restore},
        "logins": logins,
        "attempts": attempts,
        "obligations": obligations,
        "verdict": verdict,
    }
