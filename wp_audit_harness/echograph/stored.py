"""Cross-request stored differential (Phase 6) and
stored minimized replay (Phase 7, O6).

Stored XSS and similar classes split the proof across requests:
an authenticated writer stores the token, a later reader renders
it. This runner logs in as the hypothesis actor, harvests the
form nonce from the reader page, writes each variant through
the writer entrypoint, then reads the reader page and feeds the
reader events through the provenance ledger.

Attribution for the echo sink: the agent emits the whole output
buffer with site output_buffer, so plugin-scope filtering cannot
apply. An echo observation counts only when the same reader
request also contains a storage_read for the hypothesis storage
chain, and the writer request contains the matching
storage_write with the token. Reach plus control plus chain.
"""
from __future__ import annotations

import hashlib
import html
import http.cookiejar
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any
from urllib.request import HTTPRedirectHandler

from .provenance import ProvenanceLedger
from .runner import _events_since, derive_template, token_entries
from .safety import ResourceCaps, SafetyError, SafetyGovernor

BREAKOUT = {"tag_breakout", "script_context"}
CONTAINED = {"text_node", "escaped", "attribute_context"}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, new_url):
        return None


class WpSession:
    """Minimal cookie session for the local sandbox only."""

    def __init__(self, base_url: str, timeout: float = 15.0,
                 max_response_bytes: int = 1024 * 1024):
        SafetyGovernor().check_target(base_url)
        parsed = urllib.parse.urlsplit(base_url)
        if (parsed.username or parsed.password or parsed.query
                or parsed.fragment or timeout <= 0 or timeout > 60
                or max_response_bytes <= 0):
            raise SafetyError("unsafe sandbox URL or request timeout")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect())

    def _request(self, method: str, path: str,
                 params: dict[str, str] | None = None):
        path = SafetyGovernor().check_local_path(path)
        url = self.base_url + path
        SafetyGovernor().check_target(url)
        data = None
        headers = {"User-Agent": "EchoGraph/0.6"}
        if method == "POST":
            data = urllib.parse.urlencode(params or {}).encode()
            headers["Content-Type"] = \
                "application/x-www-form-urlencoded"
        request = urllib.request.Request(
            url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(request,
                                  timeout=self.timeout) as resp:
                body = resp.read(self.max_response_bytes + 1)
                if len(body) > self.max_response_bytes:
                    raise SafetyError("sandbox response byte cap exceeded")
                return resp.status, body.decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            body = exc.read(self.max_response_bytes + 1)
            if len(body) > self.max_response_bytes:
                raise SafetyError("sandbox error response byte cap exceeded")
            return exc.code, body.decode("utf-8", "replace")

    def get(self, path: str):
        return self._request("GET", path)

    def post(self, path: str, params: dict[str, str]):
        return self._request("POST", path, params)

    def login(self, username: str, password: str) -> bool:
        self.get("/wp-login.php")
        self.post("/wp-login.php", {
            "log": username, "pwd": password,
            "wp-submit": "Log In", "redirect_to": "/",
            "testcookie": "1"})
        return any(c.name.startswith("wordpress_logged_in")
                   for c in self.jar)


def harvest_nonce(document: str,
                  field_name: str = "_wpnonce") -> str | None:
    if not re.fullmatch(r"[A-Za-z0-9_.\[\]-]{1,128}", field_name):
        return None
    for tag in re.findall(r"<input\b[^>]*>", document, flags=re.IGNORECASE):
        attributes = {}
        for match in re.finditer(
                r"([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*"
                r"(['\"])(.*?)\2", tag, flags=re.IGNORECASE):
            attributes[match.group(1).lower()] = html.unescape(match.group(3))
        if attributes.get("name") == field_name and attributes.get("value"):
            return attributes["value"]
    return None


def recipe_nonce_parameter(hypothesis: dict[str, Any]) -> str:
    recipe = (hypothesis.get("request_recipe")
              or (hypothesis.get("genome_constraints") or {}).get(
                  "request_recipe")
              or (hypothesis.get("manifest") or {}).get("request_recipe")
              or {})
    authentication = recipe.get("authentication") or {}
    nonce = authentication.get("nonce") or {}
    parameter = str(nonce.get("parameter") or "_wpnonce")
    return (parameter if re.fullmatch(
        r"[A-Za-z0-9_.\[\]-]{1,128}", parameter) else "_wpnonce")


def _storage_events(events, kind, chain):
    out = []
    for event in events:
        if event.get("kind") != kind:
            continue
        target = str(event.get("target") or "")
        if not chain or target in chain:
            out.append(event)
    return out


def _token_in_events(events, token):
    for event in events:
        for arg in event.get("args") or []:
            if token in str(arg.get("preview") or ""):
                return True
    return False


def _write_read(hypothesis, session, template, parameter, chain,
                ledger, path, offset, reader_path, entry, value,
                max_event_bytes=8 * 1024 * 1024,
                max_response_bytes=1024 * 1024):
    """One writer request plus one reader request.

    Harvests a fresh form nonce from the reader page before
    writing, slices agent events per request, and returns the
    run record plus the new events offset.
    """
    started = time.time()
    nonce_parameter = recipe_nonce_parameter(hypothesis)
    status, page = session.get(reader_path)
    if max(len(page.encode("utf-8")), 0) > max_response_bytes:
        raise SafetyError("sandbox response byte cap exceeded")
    _, offset = _events_since(path, offset, max_event_bytes)
    nonce = harvest_nonce(page, nonce_parameter)
    params = dict(template["params"])
    params[parameter] = value
    if nonce:
        params[nonce_parameter] = nonce
    writer_status, writer_body = session.post(
        template["path"], params)
    if max(len(writer_body.encode("utf-8")), 0) > max_response_bytes:
        raise SafetyError("sandbox response byte cap exceeded")
    writer_events, offset = _events_since(path, offset, max_event_bytes)
    reader_status, reader_body = session.get(reader_path)
    if max(len(reader_body.encode("utf-8")), 0) > max_response_bytes:
        raise SafetyError("sandbox response byte cap exceeded")
    reader_events, offset = _events_since(path, offset, max_event_bytes)
    observations = ledger.observe_events(
        reader_events,
        plugin_slug=str(hypothesis.get("plugin_slug")))
    reads = _storage_events(reader_events, "storage_read", chain)
    writes = _storage_events(writer_events, "storage_write", chain)
    echo_obs = [o for o in observations
                if o.detail.get("target") == "echo"
                and o.token == entry["token"]]
    if not reads:
        echo_obs = []
    dispatch = [str(e.get("target")) for e in writer_events
                if e.get("kind") == "dispatch"]
    run = {
        "token": entry["token"],
        "value": value,
        "nonce_harvested": bool(nonce),
        "writer_status": writer_status,
        "writer_body_preview": writer_body[:200],
        "reader_status": reader_status,
        "reader_body_sha256": hashlib.sha256(
            reader_body.encode()).hexdigest(),
        "dispatch": dispatch,
        "storage_write": bool(writes),
        "storage_write_token": _token_in_events(
            writes, entry["token"]),
        "storage_read": bool(reads),
        "observations": [o.detail for o in echo_obs],
        "oracle_states": sorted({
            (o.detail.get("oracle") or {}).get("state")
            for o in echo_obs} - {None}),
        "elapsed_seconds": round(time.time() - started, 3),
    }
    return run, offset


def run_stored_differential(
        hypothesis: dict[str, Any], base_url: str,
        events_path: str | Path,
        reader_path: str = "/?pagename=eg-bio",
        username: str = "eg_subscriber",
        password: str = "eg-sandbox-only",
        session: Any = None,
        ledger_path: str | Path | None = None,
        caps: ResourceCaps | None = None,
        timeout: float = 15.0) -> dict[str, Any]:
    governor = SafetyGovernor()
    governor.check_target(base_url)
    reader_path = governor.check_local_path(reader_path)
    caps = caps or ResourceCaps()
    if timeout <= 0 or timeout > 60:
        raise SafetyError("request timeout must be between 0 and 60 seconds")
    governor.check_budget(8, 0, 0, caps)
    template = derive_template(hypothesis)
    parameter = str(hypothesis.get("source_path") or "value")
    chain = list(hypothesis.get("storage_chain") or
                 (hypothesis.get("manifest") or {})
                 .get("storage_observe") or [])
    entries = {e["variant"]: e for e in token_entries(hypothesis)
               if e.get("parameter") == parameter}
    ledger = ProvenanceLedger(ledger_path)
    for entry in entries.values():
        ledger.issue(str(hypothesis.get("hypothesis_id")), entry)
    if session is None:
        session = WpSession(
            base_url, timeout=timeout,
            max_response_bytes=caps.max_response_bytes)
    logged_in = session.login(username, password)
    path = Path(events_path)
    _, offset = _events_since(path, 0, caps.max_event_bytes)
    runs = []
    started = time.monotonic()
    for variant in ("benign", "html"):
        governor.check_budget(2 + 3 * (len(runs) + 1),
                              time.monotonic() - started, 0, caps)
        run, offset = _write_read(
            hypothesis, session, template, parameter, chain,
            ledger, path, offset, reader_path, entries[variant],
            str(entries[variant]["value"]), caps.max_event_bytes,
            caps.max_response_bytes)
        run["variant"] = variant
        runs.append(run)
    governor.check_budget(8, time.monotonic() - started, 0, caps)
    obligations = _obligations(hypothesis, runs, logged_in)
    verdict = _verdict(obligations)
    return {
        "hypothesis_id": hypothesis.get("hypothesis_id"),
        "plugin_slug": hypothesis.get("plugin_slug"),
        "actor": hypothesis.get("actor"),
        "oracle": "html",
        "mode": "stored_cross_request",
        "logged_in": logged_in,
        "reader_path": reader_path,
        "storage_chain": chain,
        "template": template,
        "evidence_boundary": "allowlisted_local_sandbox",
        "runs": runs,
        "resource_usage": {"executions": 8,
                           "wall_seconds": round(
                               time.monotonic() - started, 3),
                           "max_event_bytes": caps.max_event_bytes,
                           "max_response_bytes": caps.max_response_bytes},
        "obligations": obligations,
        "verdict": verdict,
    }


def _obligations(hypothesis, runs, logged_in):
    by_variant = {r["variant"]: r for r in runs}
    benign = by_variant.get("benign") or {}
    probe = by_variant.get("html") or {}
    entrypoint = hypothesis.get("entrypoint_id")
    dispatch_seen = any(entrypoint in (r["dispatch"] or [])
                        for r in runs)
    benign_states = set(benign.get("oracle_states") or [])
    probe_states = set(probe.get("oracle_states") or [])
    breakout = probe_states & BREAKOUT
    contained = benign_states & CONTAINED
    chain_ok = all(r["storage_write_token"] and r["storage_read"]
                   for r in runs)
    def item(ok, evidence, pending=False):
        return {"status": "pending" if pending else
                ("supported" if ok else "unsupported"),
                "evidence": evidence}
    return {
        "O1": item(bool(logged_in and dispatch_seen),
                   "actor login and dispatch "
                   + str(entrypoint) + " observed"
                   if logged_in and dispatch_seen else
                   "login=" + str(logged_in)
                   + " dispatch_seen=" + str(dispatch_seen)),
        "O2": item(bool(benign.get("storage_write_token")
                        and benign.get("observations")),
                   "benign token written to storage and rendered"
                   if benign.get("observations") else
                   "benign token not rendered at echo sink"),
        "O3": item(bool(chain_ok and any(
                       r["observations"] for r in runs)),
                   "storage write/read chain with echo provenance"
                   if chain_ok else
                   "storage chain incomplete"),
        "O4": item(bool(breakout),
                   "probe oracle states "
                   + ",".join(sorted(breakout)) if breakout else
                   "no breakout oracle state; probe states "
                   + ",".join(sorted(probe_states))),
        "O5": item(bool(contained and (breakout or (
                       probe.get("observations")
                       and probe_states <= CONTAINED))),
                   "benign contained "
                   + ",".join(sorted(contained))
                   + (" versus probe breakout "
                      + ",".join(sorted(breakout)) if breakout
                      else " and probe contained "
                      + ",".join(sorted(probe_states)))),
        "O6": item(False, "stored minimized replay pending",
                   pending=True),
    }


def _verdict(obligations):
    supported = {code for code, item in obligations.items()
                 if item["status"] == "supported"}
    if {"O1", "O2", "O3", "O4", "O5"} <= supported:
        return "confirmed_candidate"
    if {"O1", "O2", "O3", "O5"} <= supported:
        return "refuted_candidate"
    return "inconclusive"


def _stored_curl_sequence(base_url, template, parameter, value,
                          reader_path, username,
                          nonce_parameter="_wpnonce"):
    """Human replay sequence. Stored proof needs a logged-in
    session and a harvested nonce, so this is a sequence with a
    cookie jar, not one curl. Sandbox only."""
    from .replay import _ps_quote
    base = base_url.rstrip("/")
    writer_params = dict(template.get("params") or {})
    writer_params[parameter] = value
    writer_params[nonce_parameter] = "<harvested-from-reader-page>"
    parts = ["curl.exe -s -c eg-cookies.txt -b eg-cookies.txt",
             "-X POST", _ps_quote(base + str(template["path"]))]
    for key in sorted(writer_params):
        parts.append("--data-urlencode")
        parts.append(_ps_quote(key + "=" + writer_params[key]))
    return [
        "curl.exe -s -c eg-cookies.txt -b eg-cookies.txt "
        + _ps_quote(base + "/wp-login.php"),
        "curl.exe -s -c eg-cookies.txt -b eg-cookies.txt -X POST "
        + _ps_quote(base + "/wp-login.php")
        + " --data-urlencode " + _ps_quote("log=" + username)
        + " --data-urlencode "
        + _ps_quote("pwd=<sandbox-password>")
        + " --data-urlencode "
        + _ps_quote("wp-submit=Log In")
        + " --data-urlencode " + _ps_quote("testcookie=1"),
        "curl.exe -s -b eg-cookies.txt "
        + _ps_quote(base + reader_path)
        + "  # harvest _wpnonce from the form",
        " ".join(parts),
        "curl.exe -s -b eg-cookies.txt "
        + _ps_quote(base + reader_path)
        + "  # reader render: token plus breakout suffix",
    ]


def replay_stored_minimized(
        hypothesis: dict[str, Any], run_result: dict[str, Any],
        base_url: str, events_path: str | Path,
        reader_path: str = "/?pagename=eg-bio",
        username: str = "eg_subscriber",
        password: str = "eg-sandbox-only",
        session: Any = None,
        ledger_path: str | Path | None = None,
        max_trim_attempts: int = 24,
        caps: ResourceCaps | None = None,
        timeout: float = 15.0) -> dict[str, Any]:
    """O6 for stored hypotheses.

    Fresh login, benign control write/read, probe write/read,
    then chunk-trim the suffix after the token (8, 4, 2, 1)
    while the reader echo observation stays in a breakout
    state. The token itself is never trimmed.
    """
    governor = SafetyGovernor()
    governor.check_target(base_url)
    reader_path = governor.check_local_path(reader_path)
    caps = caps or ResourceCaps()
    if max_trim_attempts < 0 or timeout <= 0 or timeout > 60:
        raise SafetyError("invalid replay trim or timeout budget")
    governor.check_budget(8, 0, 0, caps)
    trim_limit = min(max_trim_attempts,
                     max(0, (caps.max_executions - 8) // 3))
    if run_result.get("verdict") != "confirmed_candidate":
        raise ValueError(
            "stored replay needs a confirmed_candidate run; got "
            + str(run_result.get("verdict")))
    probe_run = next(
        (r for r in run_result.get("runs") or []
         if r.get("variant") == "html"), {})
    if not (set(probe_run.get("oracle_states") or []) & BREAKOUT):
        raise ValueError(
            "no breakout probe in prior stored run; "
            "nothing to replay")
    template = derive_template(hypothesis)
    parameter = str(hypothesis.get("source_path") or "value")
    chain = list(hypothesis.get("storage_chain") or
                 (hypothesis.get("manifest") or {})
                 .get("storage_observe") or [])
    entries = {e["variant"]: e for e in token_entries(hypothesis)
               if e.get("parameter") == parameter}
    ledger = ProvenanceLedger(ledger_path)
    for entry in entries.values():
        ledger.issue(str(hypothesis.get("hypothesis_id")), entry)
    if session is None:
        session = WpSession(
            base_url, timeout=timeout,
            max_response_bytes=caps.max_response_bytes)
    logged_in = session.login(username, password)
    path = Path(events_path)
    _, offset = _events_since(path, 0, caps.max_event_bytes)
    started = time.monotonic()

    benign_entry = entries["benign"]
    benign, offset = _write_read(
        hypothesis, session, template, parameter, chain, ledger,
        path, offset, reader_path, benign_entry,
        str(benign_entry["value"]), caps.max_event_bytes,
        caps.max_response_bytes)

    probe_entry = entries["html"]
    token = str(probe_entry["token"])
    value = str(probe_entry["value"])
    probe, offset = _write_read(
        hypothesis, session, template, parameter, chain, ledger,
        path, offset, reader_path, probe_entry, value,
        caps.max_event_bytes, caps.max_response_bytes)
    reproduced = bool(set(probe["oracle_states"]) & BREAKOUT)

    trim_attempts = []
    chunk = 8
    while (reproduced and chunk >= 1
           and len(trim_attempts) < trim_limit):
        if not value.startswith(token) \
                or len(value) - chunk <= len(token):
            chunk //= 2
            continue
        candidate = value[:-chunk]
        governor.check_budget(8 + 3 * (len(trim_attempts) + 1),
                              time.monotonic() - started, 0, caps)
        attempt, offset = _write_read(
            hypothesis, session, template, parameter, chain,
            ledger, path, offset, reader_path, probe_entry,
            candidate, caps.max_event_bytes, caps.max_response_bytes)
        accepted = bool(set(attempt["oracle_states"]) & BREAKOUT)
        trim_attempts.append({
            "value": candidate,
            "oracle_states": attempt["oracle_states"],
            "accepted": accepted,
        })
        if accepted:
            value = candidate
            probe = attempt
        else:
            chunk //= 2

    governor.check_budget(8 + 3 * len(trim_attempts),
                          time.monotonic() - started, 0, caps)

    benign_contained = bool(
        set(benign["oracle_states"]) & CONTAINED)
    final_breakout = bool(set(probe["oracle_states"]) & BREAKOUT)
    o6_supported = bool(logged_in and benign_contained
                        and reproduced and final_breakout)
    prior = run_result.get("obligations") or {}
    prior_supported = all(
        (prior.get(code) or {}).get("status") == "supported"
        for code in ("O1", "O2", "O3", "O4", "O5"))
    return {
        "hypothesis_id": hypothesis.get("hypothesis_id"),
        "plugin_slug": hypothesis.get("plugin_slug"),
        "mode": "stored_cross_request",
        "reader_path": reader_path,
        "template": template,
        "evidence_boundary": "allowlisted_local_sandbox",
        "logged_in": logged_in,
        "benign": {
            "parameter": parameter,
            "value": benign_entry["value"],
            "oracle_states": benign["oracle_states"],
            "curl_sequence": _stored_curl_sequence(
                base_url, template, parameter,
                str(benign_entry["value"]), reader_path, username,
                recipe_nonce_parameter(hypothesis)),
        },
        "minimized_probe": {
            "variant": "html",
            "parameter": parameter,
            "token": token,
            "value": value,
            "oracle_states": probe["oracle_states"],
            "trim_attempts": trim_attempts,
            "curl_sequence": _stored_curl_sequence(
                base_url, template, parameter, value,
                reader_path, username, recipe_nonce_parameter(hypothesis)),
        },
        "O6": {
            "status": "supported" if o6_supported
                      else "unsupported",
            "evidence": (
                "fresh login; benign contained and minimized "
                "stored probe " + repr(value)
                + " reproduced breakout "
                + ",".join(probe["oracle_states"])
                if o6_supported else
                "stored replay did not reproduce contained "
                "benign plus breakout probe"),
        },
        "resource_usage": {
            "executions": 8 + 3 * len(trim_attempts),
            "trim_limit": trim_limit,
            "requested_trim_attempts": max_trim_attempts,
            "wall_seconds": round(time.monotonic() - started, 3),
            "max_event_bytes": caps.max_event_bytes,
            "max_response_bytes": caps.max_response_bytes,
        },
        "verdict": ("confirmed" if o6_supported
                    and prior_supported
                    else run_result.get("verdict",
                                        "inconclusive")),
    }
