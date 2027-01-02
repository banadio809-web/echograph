"""Authz O6 minimized state replay + contradictory-evidence invariant.

Phase 7 fix 3. Two pieces:

1. Contradictory-evidence invariant. An attempt that both produced
   a guard response (wp_die -1/0, JSON error, HTTP >= 400, or a
   success body with admin-ajax's trailing 0 glued on) and a state
   effect is internally inconsistent: a guard that terminated
   cannot also have written. That shape means the sandbox lied
   (the uopz.exit=0 fall-through produced exactly this), so the
   verdict is forced to inconclusive, never confirmed and never
   refuted, until the run is repeated in a sound sandbox.

2. Minimized state replay (O6 for unauthorized_state_write).
   Takes the strongest subscriber attempt from a prior state
   differential (nonce absent beats invalid beats valid), then
   replays fresh with the smallest request that still proves the
   claim: subscriber session, no nonce parameter at all, only the
   template params plus the token parameter. A fresh token is
   issued so the storage write is attributable to the replay, not
   to the earlier run. An anonymous control with the same shape
   must stay blocked. O6 is supported only when the minimized
   subscriber request writes, anonymous does not, and neither
   attempt is contradictory.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .runner import _events_since, derive_template
from .safety import SafetyGovernor

NONCE_RANK = {"absent": 0, "invalid": 1, "valid": 2}
TRAILING_ZERO = re.compile(r"\}\s*0\s*$")


def classify_guard(status: int, body: str) -> str | None:
    text = (body or "").strip()
    if text == "-1":
        return "wp_die_-1"
    if text == "0":
        return "wp_die_0"
    if TRAILING_ZERO.search(text) and '"success":true' in text:
        return "trailing_zero_after_success"
    try:
        payload = json.loads(text)
    except (ValueError, TypeError):
        payload = None
    if isinstance(payload, dict) and payload.get("success") is False:
        return "json_error"
    if status and status >= 400:
        return "http_%d" % status
    return None


def attempt_contradiction(attempt: dict[str, Any]) -> dict | None:
    """Return contradiction detail, or None when consistent."""
    if not attempt.get("state_effect"):
        return None
    guard = attempt.get("guard_response")
    status = attempt.get("status") or 0
    body = str(attempt.get("body_preview") or "")
    trailing = bool(TRAILING_ZERO.search(body.strip())
                    and '"success":true' in body)
    if guard or status >= 400 or trailing:
        return {
            "attempt": attempt.get("attempt"),
            "actor": attempt.get("actor"),
            "guard_response": guard or (
                "trailing_zero_after_success" if trailing
                else "http_%d" % status),
            "status": status,
            "state_effect": True,
        }
    return None


def contradictory_attempts(result: dict[str, Any]) -> list[dict]:
    out = []
    for attempt in result.get("attempts") or []:
        detail = attempt_contradiction(attempt)
        if detail:
            out.append(detail)
    return out


def apply_contradiction_invariant(
        result: dict[str, Any]) -> dict[str, Any]:
    """Force inconclusive when guard and state evidence conflict."""
    contradictions = contradictory_attempts(result)
    if not contradictions:
        return result
    patched = copy.deepcopy(result)
    patched["original_verdict"] = result.get("verdict")
    patched["original_classification"] = result.get("classification")
    patched["verdict"] = "inconclusive"
    patched["classification"] = "contradictory_evidence"
    patched["contradictions"] = contradictions
    names = ",".join(str(c["attempt"]) for c in contradictions)
    obligations = patched.setdefault("obligations", {})
    for code in ("O4", "O5"):
        obligations[code] = {
            "status": "unsupported",
            "evidence": ("guard response with state effect in "
                         + names + "; sandbox termination unsound, "
                         "rerun required"),
        }
    obligations["O6"] = {
        "status": "pending",
        "evidence": "blocked by contradictory evidence in " + names,
    }
    return patched


def choose_minimized_attempt(
        run_result: dict[str, Any]) -> dict[str, Any] | None:
    """Strongest subscriber write: absent nonce, then invalid."""
    candidates = []
    for attempt in run_result.get("attempts") or []:
        actor = str(attempt.get("actor") or "")
        if "subscriber" not in actor:
            continue
        if not attempt.get("state_effect"):
            continue
        if attempt_contradiction(attempt):
            continue
        rank = NONCE_RANK.get(str(attempt.get("nonce_mode")), 3)
        candidates.append(
            (rank, len(str(attempt.get("token") or "")), attempt))
    if not candidates:
        return None
    return sorted(candidates, key=lambda c: (c[0], c[1]))[0][2]


def _fresh_token(hypothesis_id: Any, seed: Any, label: str) -> str:
    digest = hashlib.sha256(
        ("%s|%s|%s" % (hypothesis_id, seed, label)).encode()
    ).hexdigest()
    return "eg_" + digest[:16]


def _token_state_effect(events: list[dict], token: str,
                        chain: list[str]) -> bool:
    for event in events:
        if event.get("kind") not in ("storage_write", "sink"):
            continue
        target = str(event.get("target") or "")
        if chain and target not in chain \
                and target != "update_option":
            continue
        for arg in event.get("args") or []:
            if token in str(arg.get("preview") or ""):
                return True
        if token in str(event.get("value_preview") or ""):
            return True
    return False


def _ps_quote(text: str) -> str:
    return '"' + text.replace("`", "``").replace('"', '`"') \
        .replace("$", "`$") + '"'


def _curl_bundle(base_url: str, template: dict[str, Any],
                 params: dict[str, str], username: str,
                 password: str) -> list[str]:
    base = base_url.rstrip("/")
    login = ["curl.exe -s -c eg-cookies.txt -b eg-cookies.txt",
             _ps_quote(base + "/wp-login.php")]
    for key, value in (("log", username), ("pwd", password),
                       ("wp-submit", "Log In"),
                       ("redirect_to", "/"), ("testcookie", "1")):
        login.append("--data-urlencode")
        login.append(_ps_quote(key + "=" + value))
    post = ["curl.exe -s -b eg-cookies.txt -X",
            str(template.get("method", "POST")),
            _ps_quote(base + str(template["path"]))]
    for key in sorted(params):
        post.append("--data-urlencode")
        post.append(_ps_quote(key + "=" + params[key]))
    return [" ".join(login), " ".join(post)]


def _prior_supported(run_result: dict[str, Any]) -> bool:
    prior = run_result.get("obligations") or {}
    return all((prior.get(code) or {}).get("status") == "supported"
               for code in ("O1", "O2", "O3", "O4", "O5"))


def replay_state_minimized(
        hypothesis: dict[str, Any], run_result: dict[str, Any],
        base_url: str, events_path: str | Path,
        ledger_path: str | Path | None = None,
        session_factory=None,
        form_path: str = "/?pagename=eg-notice",
        username: str = "eg_subscriber",
        password: str = "eg-sandbox-only") -> dict[str, Any]:
    SafetyGovernor().check_target(base_url)
    base = {
        "hypothesis_id": hypothesis.get("hypothesis_id"),
        "plugin_slug": hypothesis.get("plugin_slug"),
        "mode": "state_minimized_replay",
    }
    contradictions = contradictory_attempts(run_result)
    if contradictions:
        return {**base,
                "contradictions": contradictions,
                "O6": {"status": "unsupported",
                       "evidence": "prior run contradictory; "
                                   "rerun differential first"},
                "verdict": "inconclusive",
                "classification": "contradictory_evidence"}
    chosen = choose_minimized_attempt(run_result)
    if chosen is None:
        verdict = ("refuted_candidate"
                   if run_result.get("verdict") == "refuted_candidate"
                   else "inconclusive")
        return {**base,
                "O6": {"status": "unsupported",
                       "evidence": "no subscriber state effect in "
                                   "prior run; nothing to replay"},
                "verdict": verdict,
                "classification": run_result.get("classification")}

    template = derive_template(hypothesis)
    parameter = str(hypothesis.get("source_path") or "message")
    chain = list(run_result.get("storage_chain")
                 or hypothesis.get("storage_chain") or [])
    token = _fresh_token(hypothesis.get("hypothesis_id"),
                         chosen.get("token"), "state-replay")
    params = dict(template.get("params") or {})
    params[parameter] = token

    if ledger_path:
        from .provenance import ProvenanceLedger
        ledger = ProvenanceLedger(ledger_path)
        ledger.issue(str(hypothesis.get("hypothesis_id")),
                     {"parameter": parameter, "token": token,
                      "value": token, "variant": "benign"})

    if session_factory is None:
        from .stored import WpSession
        session_factory = lambda: WpSession(base_url)  # noqa: E731

    events_file = Path(events_path)

    def offset_now() -> int:
        return events_file.stat().st_size \
            if events_file.exists() else 0

    session = session_factory()
    logged_in = session.login(username, password)
    nonce_available = False
    try:
        from .stored import harvest_nonce
        _, page = session.get(form_path)
        nonce_available = harvest_nonce(page) is not None
    except Exception:
        nonce_available = False
    offset = offset_now()
    status, body = session.post(str(template["path"]), params)
    events, offset = _events_since(events_file, offset)
    subscriber = {
        "actor": username,
        "status": status,
        "body_preview": body[:200],
        "guard_response": classify_guard(status, body),
        "state_effect": _token_state_effect(events, token, chain),
        "logged_in": bool(logged_in),
        "nonce_available_on_form": nonce_available,
        "nonce_sent": False,
        "params": params,
    }

    anon_token = _fresh_token(hypothesis.get("hypothesis_id"),
                              chosen.get("token"), "state-replay-anon")
    anon_params = dict(params)
    anon_params[parameter] = anon_token
    anon_session = session_factory()
    offset = offset_now()
    a_status, a_body = anon_session.post(
        str(template["path"]), anon_params)
    a_events, offset = _events_since(events_file, offset)
    anonymous = {
        "actor": "anonymous",
        "status": a_status,
        "body_preview": a_body[:200],
        "guard_response": classify_guard(a_status, a_body),
        "state_effect": _token_state_effect(
            a_events, anon_token, chain),
        "params": anon_params,
    }

    replay_contradictions = [
        d for d in (attempt_contradiction(
                        {**subscriber, "attempt": "replay_subscriber"}),
                    attempt_contradiction(
                        {**anonymous, "attempt": "replay_anonymous"}))
        if d]
    reproduced = bool(subscriber["state_effect"]
                      and not subscriber["guard_response"]
                      and status < 400)
    anon_blocked = not anonymous["state_effect"]
    o6_supported = bool(reproduced and anon_blocked
                        and not replay_contradictions)

    if replay_contradictions:
        verdict, classification = "inconclusive", \
            "contradictory_evidence"
    elif anonymous["state_effect"]:
        verdict, classification = "inconclusive", \
            "anonymous_state_effect"
    elif o6_supported and _prior_supported(run_result):
        verdict = "confirmed"
        classification = run_result.get("classification")
    elif o6_supported:
        verdict = "confirmed_candidate"
        classification = run_result.get("classification")
    else:
        verdict, classification = "inconclusive", \
            "replay_not_reproduced"

    return {
        **base,
        "template": template,
        "source_attempt": chosen.get("attempt"),
        "source_nonce_mode": chosen.get("nonce_mode"),
        "minimized": {
            "actor": username,
            "nonce_mode": "absent",
            "parameter": parameter,
            "token": token,
            "params": params,
            "dropped": ["nonce parameter",
                        "all non-template parameters"],
            "curl": _curl_bundle(base_url, template, params,
                                 username, password),
        },
        "subscriber_replay": subscriber,
        "anonymous_control": anonymous,
        "contradictions": replay_contradictions,
        "O6": {
            "status": "supported" if o6_supported else "unsupported",
            "evidence": (
                "fresh subscriber request with no nonce wrote "
                + token + " to " + ",".join(chain or ["storage"])
                + "; anonymous control blocked"
                if o6_supported else
                "minimized replay did not reproduce subscriber "
                "write with anonymous blocked"),
        },
        "verdict": verdict,
        "classification": classification,
    }


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI, same flags as replay --state."""
    import argparse
    from .runner import select_hypothesis
    parser = argparse.ArgumentParser(prog="echograph-state-replay")
    parser.add_argument("hypotheses")
    parser.add_argument("--slug", default=None)
    parser.add_argument("--hypothesis-id", default=None)
    parser.add_argument("--run", required=True)
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    parser.add_argument("--events", required=True)
    parser.add_argument("--ledger", default=None)
    parser.add_argument("--out", default=None)
    parser.add_argument("--form-path", default="/?pagename=eg-notice")
    args = parser.parse_args(argv)
    payload = json.loads(Path(args.hypotheses).read_text(
        encoding="utf-8"))
    hypothesis = select_hypothesis(
        payload, plugin_slug=args.slug,
        hypothesis_id=args.hypothesis_id)
    run_result = json.loads(Path(args.run).read_text(
        encoding="utf-8"))
    result = replay_state_minimized(
        hypothesis, run_result, args.base_url, args.events,
        ledger_path=args.ledger, form_path=args.form_path)
    text = json.dumps(result, indent=2, sort_keys=True)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
