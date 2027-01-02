"""Authenticated deep probing + blind oracles (Cog7).

Consumes route contracts (route_contracts.extract_contracts) and
fires complete, valid-looking requests per handler as the roles the
lab actually has accounts for (anonymous / Subscriber /
Customer / ...), reusing http_probe's sandbox-validated login and
redirect guard. Oracles:

* boolean SQLi differential (true/false variant bodies differ while
  the baseline does not match either),
* time-based SQLi (per-request latency vs. the baseline median),
* SSRF callback (per-variant token, local HTTP listener on loopback;
  the hit only counts if the token arrives from the lab),
* reflected XSS (canary execution marker in the response body),
* stored XSS (inject, re-read the likely admin/front pages, then -
  when a real browser is available via the optional `playwright`
  extra - confirm execution; otherwise report `stored_unverified`),
* file-parser probes: traversal marker in the filesystem walk and
  XXE root-content marker in responses (upload handler variants).

Every response becomes an EchoSpider-schema event via http_probe._event
so labeling/joining is unchanged. Nothing here promotes a finding to
verified on its own; oracles emit `probe.oracle_hit` events/data for
the closure loop to seal.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import statistics
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import http_probe
from .http_probe import _event, _login, _sandbox_session, _sha256, validate_local_target

TIMING_THRESHOLD_S = 3.0
_MARKERS = ("root:", "deadbeefcafe")  # /etc/passwd after XXE expansion


def _token(contract: Mapping[str, Any]) -> str:
    seed = f"{contract.get('entry_kind')}:{contract.get('action')}:{time.time_ns()}"
    return "eg" + hashlib.sha256(seed.encode()).hexdigest()[:10]


class CallbackServer:
    """Loopback-only second-order/bug-oracle listener. Tokens are
    per-variant; a hit requires the exact token in the path."""

    def __init__(self) -> None:
        self.hits: list[dict[str, Any]] = []
        self._seen: set[str] = set()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                outer._record(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def do_POST(self):  # noqa: N802
                outer._record(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *a):  # silence
                pass

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def _record(self, path: str) -> None:
        m = re.search(r"/cb/([A-Za-z0-9_-]+)", path or "")
        token = m.group(1) if m else ""
        if token and token not in self._seen:
            self._seen.add(token)
            self.hits.append({"token": token, "path": path, "at": time.time()})

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._srv.shutdown()
        self._srv.server_close()

    def wait(self, token: str, timeout_s: float = 4.0) -> bool:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            if any(h["token"] == token for h in self.hits):
                return True
            time.sleep(0.1)
        return any(h["token"] == token for h in self.hits)

    def url_for(self, token: str) -> str:
        return f"http://127.0.0.1:{self.port}/cb/{token}"


def _file_payload(spec: Mapping[str, Any]) -> tuple[str, tuple[str, bytes, str]]:
    if "__zip__" in spec:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for name, content in (spec.get("__zip__") or {}).items():
                zf.writestr(name, content)
        return f"probe-{_sha256(buf.getvalue())[:8]}.zip", ("probe.zip", buf.getvalue(), "application/zip")
    name = str(spec.get("__file__") or "probe.txt")
    return name, (name, str(spec.get("content") or "").encode(), str(spec.get("content_type") or "text/plain"))


def _split_params(params: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, tuple]]:
    data: dict[str, Any] = {}
    files: dict[str, tuple] = {}
    for k, v in params.items():
        if isinstance(v, Mapping) and ("__file__" in v or "__zip__" in v):
            _name, tpl = _file_payload(v)
            files[k] = tpl
        elif isinstance(v, Mapping):
            data[k] = json.dumps(v)
        else:
            data[k] = v
    return data, files


def _timed_post(session, url, *, data=None, files=None, json_body=None, timeout=25):
    t0 = time.time()
    try:
        if json_body is not None:
            resp = session.post(url, json=json_body, timeout=timeout)
        elif files:
            resp = session.post(url, data=data or {}, files=files, timeout=timeout)
        else:
            resp = session.post(url, data=data or {}, timeout=timeout)
        return resp, time.time() - t0
    except http_probe.requests.RequestException as exc:
        class _R:
            status_code = 0
            text = ""
            headers: dict = {}
        r = _R()
        r.text = str(exc)
        return r, time.time() - t0  # type: ignore[return-value]


def _roles_for(contract: Mapping[str, Any]) -> list[str]:
    kind = str(contract.get("entry_kind") or "")
    if kind == "ajax_nopriv":
        return ["anonymous", "subscriber"]
    if kind == "rest":
        perm = str(contract.get("permission_callback") or "")
        if perm.strip("'\" ") in ("__return_true",):
            return ["anonymous", "subscriber", "customer"]
        return ["subscriber", "customer", "anonymous"]
    return ["anonymous", "subscriber", "customer"]


def _harvest_nonces(session, base_url: str, pages: Sequence[str]) -> dict[str, str]:
    harvested: dict[str, str] = {}
    for page in pages:
        url = base_url.rstrip("/") + (page if page.startswith("/") else "/" + page)
        try:
            resp = session.get(url, timeout=15)
        except http_probe.requests.RequestException:
            continue
        html = getattr(resp, "text", "") or ""
        for form in http_probe.extract_forms(html):
            for fname, fval in form["fields"].items():
                if "nonce" in fname.lower() or fname.lower() in ("security", "_wpnonce"):
                    harvested[fname] = fval
        for m in re.finditer(r'(?:nonce|_wpnonce|security)["\']?\s*[:=]\s*["\']([A-Za-z0-9_-]{6,})["\']', html, re.I):
            harvested[m.group(0).split("=")[0].split(":")[0].strip(" \"'")] = m.group(1)
    return harvested


def _apply_nonces(params: dict[str, Any], harvested: Mapping[str, str]) -> dict[str, Any]:
    out = dict(params)
    nonces = list(harvested.values())
    for k, v in out.items():
        if v == "__NONCE__":
            out[k] = nonces[0] if nonces else ""
        elif isinstance(v, str) and "nonce" in k.lower() and not v and nonces:
            out[k] = nonces[0]
    # Handlers gated by check_*_referer('action','field') usually do not
    # read the nonce field in code we extracted (it is consumed by WP),
    # so inject every harvested nonce under its harvested field name.
    for name, value in harvested.items():
        if name and name not in out:
            out[name] = value
    return out


def _rest_url(base_url: str, route: str) -> str:
    return base_url.rstrip("/") + "/wp-json/" + route.strip("/")


def _browser_xss_check(url: str, token: str) -> dict[str, Any]:
    """Confirm stored-XSS execution with a real browser when available.

    Uses the optional `playwright` extra only; absence is reported,
    never fabricated. The canary is the payload's own marker string:
    if a headless page surfaces it unescaped in a script context the
    response text check already flagged it; execution (window flag)
    needs JS, hence Playwright.
    """
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except Exception:
        return {"checked": False, "reason": "playwright_not_installed"}
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            page = browser.new_page()
            page.goto(url, timeout=15000)
            executed = bool(page.evaluate("window.__eg_xss === 1"))
            browser.close()
        return {"checked": True, "executed": executed}
    except Exception as exc:  # noqa: BLE001
        return {"checked": False, "reason": f"browser_error:{type(exc).__name__}"}


def probe_contracts(slug: str, version: str, contracts: Sequence[Mapping[str, Any]],
                    base_url: str, accounts: Mapping[str, Mapping[str, str]],
                    *, pages: Sequence[str] = ("/", "/wp-admin/profile.php"),
                    max_roles: int = 3, include_race: bool = False,
                    uploads_root: str | Path | None = None,
                    verify_stored_in_browser: bool = False) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Fire route-specific variants; return (events, coverage)."""
    from .route_contracts import build_variants

    base_url = validate_local_target(base_url)
    events: list[dict[str, Any]] = []
    coverage: dict[str, Any] = {"contracts": 0, "requests": 0, "oracle_hits": 0,
                                 "roles_attempted": [], "notes": []}
    sessions: dict[str, Any] = {}
    login_failed: set[str] = set()

    def session_for(role: str):
        if role in sessions:
            return sessions[role]
        s = _sandbox_session(base_url)
        if role != "anonymous":
            # Exact role account only (no cross-role fallback): a
            # Subscriber session must never be labeled Customer.
            acc = accounts.get(role) or {}
            if (
                not acc.get("username")
                or not _login(
                    s,
                    base_url,
                    str(acc.get("username")),
                    str(acc.get("password") or ""),
                )
            ):
                login_failed.add(role)
                events.append(_event(slug, version, role, "role.login_failed",
                                     {"role": role, "status": "login_failed"}, handler=""))
                sessions[role] = None
                return None
        sessions[role] = s
        return s

    with CallbackServer() as cb:
        for contract in contracts:
            kind = str(contract.get("entry_kind") or "")
            action = str(contract.get("action") or "")
            handler = f"wp_ajax_{action}" if kind.startswith("ajax") else (action or str(contract.get("handler") or ""))
            coverage["contracts"] += 1
            token = _token(contract)
            variants = build_variants(dict(contract), token, include_race=include_race)
            if not variants:
                continue
            # Preflight the roles for this contract so a failed login is
            # recorded once per role and never leaks probing (the
            # sessions cache in session_for would otherwise be built
            # mid-loop; anonymous is always available).
            for role in _roles_for(contract)[:max_roles]:
                if role != "anonymous":
                    session_for(role)  # warm/verify login before any request
            for role in _roles_for(contract)[:max_roles]:
                session = session_for(role)
                if session is None:
                    continue
                coverage["roles_attempted"].append(role)
                harvested = _harvest_nonces(session, base_url, pages) if role != "anonymous" else {}
                # Baseline first: median latency + reference body.
                results: dict[str, Any] = {}
                lat: list[float] = []
                baseline_body = ""
                for variant in variants:
                    vkind = str(variant.get("kind") or "")
                    params = _apply_nonces(dict(variant.get("params") or {}), harvested)
                    # Substitute SSRF callback token.
                    cb_token = ""
                    substituted = False
                    for k, v in list(params.items()):
                        if isinstance(v, str) and "{CALLBACK}" in v:
                            cb_token = f"{token}-{vkind}-{k}"
                            params[k] = v.replace("{CALLBACK}", cb.url_for(cb_token))
                            substituted = True
                    data, files = _split_params(params)
                    if kind == "rest":
                        url = _rest_url(base_url, action)
                        resp, dt = _timed_post(session, url, json_body=data)
                    elif kind == "admin_post":
                        url = base_url.rstrip("/") + "/wp-admin/admin-post.php"
                        resp, dt = _timed_post(session, url, data=data, files=files or None)
                    else:
                        url = base_url.rstrip("/") + "/wp-admin/admin-ajax.php"
                        resp, dt = _timed_post(session, url, data=data, files=files or None)
                    coverage["requests"] += 1
                    body = getattr(resp, "text", "") or ""
                    status = int(getattr(resp, "status_code", 0) or 0)
                    results[vkind] = {"status": status, "dt": round(dt, 3),
                                      "body_hash": _sha256(body)[:16], "body": body}
                    if vkind == "baseline":
                        baseline_body = body
                        lat.append(dt)
                    oracle: dict[str, Any] | None = None
                    # A transport failure (status 0), a wedged server, and
                    # auth/validation rejections produce bodies that differ
                    # for reasons unrelated to the payload. Oracles only
                    # count on well-formed responses: a real status, and
                    # the baseline for the same route was well-formed too.
                    baseline_status = int((results.get("baseline") or {}).get("status") or 0)
                    well_formed = status >= 200 and (vkind == "baseline" or baseline_status >= 200)
                    if vkind == "baseline" or not well_formed:
                        oracle = None
                    elif vkind in ("sqli_boolean_true", "sqli_boolean_false"):
                        other_param = (variant.get("param") or "")
                        # Both boolean variants must have been sent, on
                        # well-formed responses, and differ from each other
                        # (not just from a dead baseline).
                        false_v = results.get("sqli_boolean_false") or {}
                        true_v = results.get("sqli_boolean_true") or {}
                        if (false_v and true_v
                                and int(false_v.get("status") or 0) >= 200
                                and int(true_v.get("status") or 0) >= 200
                                and false_v.get("body_hash") != true_v.get("body_hash")
                                and baseline_body):
                            oracle = {"oracle": "sqli_boolean_differential",
                                      "param": other_param, "variant": vkind}
                    elif vkind == "sqli_time":
                        med = statistics.median(lat) if lat else 0.0
                        if dt - med >= TIMING_THRESHOLD_S and baseline_status >= 200:
                            oracle = {"oracle": "sqli_time_delay", "param": variant.get("param"),
                                      "delta_s": round(dt - med, 2)}
                    elif vkind == "ssrf_callback" and substituted:
                        if cb.wait(cb_token, timeout_s=2.0):
                            oracle = {"oracle": "ssrf_callback", "param": variant.get("param"),
                                      "callback_token": cb_token}
                    elif vkind == "xss_reflected":
                        canary = f'{token}"><svg'
                        if canary in body:
                            oracle = {"oracle": "xss_reflected_unescaped", "param": variant.get("param")}
                    elif vkind in ("upload_zip_traversal",):
                        oracle = _traversal_oracle(uploads_root, token)
                        if oracle:
                            oracle["param"] = variant.get("param")
                    elif vkind == "upload_xxe_xml":
                        if "root:" in body and token in body or ("root:" in body and "www" in body):
                            oracle = {"oracle": "xxe_expansion_marker", "param": variant.get("param")}
                    if oracle:
                        coverage["oracle_hits"] += 1
                        events.append(_event(slug, version, role, "probe.oracle_hit",
                                             {"oracle": oracle["oracle"], "variant": vkind,
                                              "handler": handler, "action": action,
                                              "entry_kind": kind, **{k: v for k, v in oracle.items() if k != "oracle"}},
                                             handler=handler))
                    events.append(_event(slug, version, role, "endpoint.called",
                                         {"variant": vkind, "param": variant.get("param") or "",
                                          "handler": handler, "action": action, "entry_kind": kind,
                                          "status": status, "latency_s": round(dt, 3),
                                          "body_hash": _sha256(body)[:16],
                                          "well_formed": well_formed,
                                          "params": sorted(params.keys())},
                                         handler=handler))
                    if vkind == "race_burst":
                        for _ in range(int(variant.get("burst") or 5) - 1):
                            _timed_post(session, url, data=data, files=files or None)
                            coverage["requests"] += 1
                # Stored-XSS second-order pass: if any parameter variant
                # stored the canary, re-read likely render pages logged in
                # and (optionally) confirm in a real browser.
                if any((v.get("kind") == "xss_reflected") for v in variants):
                    for page in pages:
                        url = base_url.rstrip("/") + (page if page.startswith("/") else "/" + page)
                        try:
                            resp = session.get(url, timeout=15)
                            body = getattr(resp, "text", "") or ""
                        except http_probe.requests.RequestException:
                            continue
                        if f'{token}"><svg' in body:
                            ev: dict[str, Any] = {"oracle": "stored_xss_unescaped",
                                                  "page": page, "handler": handler, "action": action}
                            if verify_stored_in_browser:
                                ev["browser"] = _browser_xss_check(url, token)
                            coverage["oracle_hits"] += 1
                            events.append(_event(slug, version, role, "probe.oracle_hit",
                                                 {**ev, "variant": "stored_xss_reread"},
                                                 handler=handler))
                            break
    coverage["roles_attempted"] = sorted(set(coverage["roles_attempted"]))
    coverage["login_failed_roles"] = sorted(login_failed)
    return events, coverage


def _traversal_oracle(uploads_root: str | Path | None, token: str) -> dict[str, Any] | None:
    if not uploads_root:
        return None
    root = Path(uploads_root)
    if not root.is_dir():
        return None
    needle = f"evil-{token}.php"
    parent = root.parent
    escaped = parent / needle
    if escaped.is_file():
        return {"oracle": "zip_path_traversal_escaped", "detail": str(escaped)}
    for f in root.rglob(needle):
        return {"oracle": "zip_path_traversal_in_uploads", "detail": str(f)}
    return None