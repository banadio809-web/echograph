"""Fast EchoSpider HTTP probe batch.

For each plugin with scanner findings:
  activate (Go daemon / WP-CLI) -> probe pages over plain HTTP as subscriber
  and anonymous -> emit EchoSpider-schema events -> label -> join static
  candidates -> obligations.

No browser launch; Playwright remains the deep/JS fallback.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

import requests
from urllib.parse import urljoin, urlparse

from .contract import canonical_json
from .echospider import label_events
from .echospider_pipeline import join_labels_with_static
from .scanner_bridge import findings_to_candidates
from .resolver import resolve_container, resolve_daemon, resolve_db_container, resolve_docker_bin
from wp_audit_harness.echograph.safety import SafetyError, SafetyGovernor

FORM_RE = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
INPUT_RE = re.compile(r"<input\b[^>]*>", re.I)
ATTR_RE = re.compile(r'([\w-]+)\s*=\s*["\']([^"\']*)["\']', re.I)


# --- Sandbox guardrails (mirror SafetyGovernor / Go validateSandboxURL) ---
_GOVERNOR = SafetyGovernor()


def validate_base_url(base_url: str) -> str:
    """Return the normalized base URL or raise ValueError if not a sandbox.

    Same contract as the main pipeline: http/https only, allowlisted local
    host, no credentials/query/fragment. The fast probe logs in with real
    credentials, so this gate runs before any request is issued.
    """
    try:
        _GOVERNOR.check_target(base_url)
    except SafetyError as exc:
        raise ValueError(f"refusing non-sandbox base_url: {exc}") from exc
    return base_url.rstrip("/")


def _guard_redirects(session: requests.Session, base_url: str) -> requests.Session:
    """Re-validate every redirect hop against the sandbox allowlist.

    requests follows redirects by default with no origin check; a lab page
    30x-ing off-origin would silently carry session cookies elsewhere.
    Same-origin (scheme+host+port) hops stay allowed; anything else raises.
    """
    base = urlparse(base_url)
    origin = (base.scheme.lower(), base.hostname.lower() if base.hostname else "", base.port)

    def _hook(resp: requests.Response, *args: Any, **kwargs: Any) -> None:
        if resp.is_redirect or resp.is_permanent_redirect:
            target = resp.headers.get("Location", "")
            if not target:
                return
            absol = urljoin(resp.url or base_url, target)
            try:
                _GOVERNOR.check_target(absol)
            except SafetyError as exc:
                raise ValueError(f"redirect to non-sandbox URL blocked: {exc}") from exc
            parsed = urlparse(absol)
            hop_origin = (parsed.scheme.lower(),
                          parsed.hostname.lower() if parsed.hostname else "",
                          parsed.port)
            if hop_origin != origin:
                raise ValueError("redirect to a different origin blocked: " + absol)

    # Test doubles / duck-typed sessions may lack hooks; only a real
    # requests.Session gets the redirect guard.
    hooks = getattr(session, "hooks", None)
    if isinstance(hooks, dict):
        hooks.setdefault("response", []).append(_hook)
    return session


def _sandbox_session(base_url: str) -> requests.Session:
    return _guard_redirects(requests.Session(), base_url)


def _redact_nonce(value: str) -> str:
    """Nonce values are live credentials (valid for the 12h WP tick).

    Artifacts record presence only: the labeler needs name/source/page,
    never the value. Keep a short fingerprint for correlation without
    exposing a usable nonce.
    """
    if not value:
        return ""
    return "sha256:" + _sha256(value)[:16]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _event(slug: str, version: str, role: str, event_type: str,
           data: dict[str, Any], source: str = "browser_worker",
           handler: str = "") -> dict[str, Any]:
    if source == "browser_probe":
        source = "browser_worker"
    body = {
        "schema_version": "1.0.0",
        "event_type": event_type,
        "plugin_slug": slug,
        "plugin_version": version,
        "role": role,
        "data": data,
        "source": source,
        "handler": handler,
    }
    return {
        "schema_version": "1.0.0",
        "event_id": _sha256(canonical_json(body))[:24],
        "event_type": event_type,
        "plugin_slug": slug,
        "plugin_version": version,
        "role": role,
        "observed_at": _now(),
        "provenance": {"source": source, "handler": handler},
        "data": data,
    }


def extract_forms(html: str) -> list[dict[str, Any]]:
    forms: list[dict[str, Any]] = []
    for match in FORM_RE.finditer(html or ""):
        block = match.group(0)
        open_tag = block[: block.find(">") + 1]
        attrs = {k.lower(): v for k, v in ATTR_RE.findall(open_tag)}
        fields: dict[str, str] = {}
        for im in INPUT_RE.finditer(match.group(1)):
            ia = {k.lower(): v for k, v in ATTR_RE.findall(im.group(0))}
            name = ia.get("name", "")
            if name:
                fields[name] = ia.get("value", "")
        forms.append({
            "id": attrs.get("id", ""),
            "action": attrs.get("action", ""),
            "method": attrs.get("method", "get").lower(),
            "fields": fields,
        })
    return forms


def candidate_actions_from_findings(findings: Sequence[Mapping[str, Any]]) -> tuple[set[str], list[dict[str, Any]]]:
    candidates, _ = findings_to_candidates(findings)
    actions: set[str] = set()
    for cand in candidates:
        entry = cand.get("entrypoint") or {}
        # Scanner-bridge kinds: "ajax" (from ajax_priv/nopriv) and "direct"
        # (kind-less entries, which keep their wp_ajax_* id). Accept both;
        # for "direct" require the id to actually look like an ajax hook.
        kind = str(entry.get("kind") or "")
        if kind not in ("ajax", "direct"):
            continue
        eid = str(entry.get("id") or "")
        if kind == "direct" and not eid.startswith("wp_ajax"):
            continue
        if eid.startswith("wp_ajax_nopriv_"):
            eid = eid[len("wp_ajax_nopriv_"):]
        elif eid.startswith("wp_ajax_"):
            eid = eid[len("wp_ajax_"):]
        if not eid or "*" in eid:
            continue
        actions.add(eid)
    return actions, candidates


def validate_local_target(base_url: str, *, resolver=None) -> str:
    """Refuse any non-local target BEFORE credentials are sent.

    Mirrors tools/echospider/daemon/main.go validateSandboxURL, strengthened:
    host must be localhost, a loopback IP (127.0.0.0/8 or ::1), or a hostname
    resolving ONLY to loopback addresses. DNS failure or mixed/non-loopback
    answers refuse. Scheme must be http/https; no userinfo/query/fragment.
    Returns normalized base_url (no trailing slash). Raises ValueError.
    """
    raw = str(base_url or "")
    parsed = urlparse(raw)
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(f"refusing non-local/sandbox target {raw!r}: target must be an allowlisted local sandbox URL")
    host = parsed.hostname.strip("[]").lower()
    allowed = False
    if host == "localhost":
        allowed = True
    else:
        try:
            ip = ipaddress.ip_address(host)
            allowed = ip.is_loopback
        except ValueError:
            ip = None
        if not allowed and ip is None:
            resolve = resolver or (lambda h, p, *a, **k: socket.getaddrinfo(h, p, proto=socket.IPPROTO_TCP))
            try:
                infos = resolve(host, parsed.port or (443 if parsed.scheme == "https" else 80))
            except Exception as exc:
                raise ValueError(f"refusing target {raw!r}: DNS resolution failed for {host!r}") from exc
            addrs = []
            for info in infos or []:
                try:
                    addrs.append(info[4][0])
                except Exception:
                    continue
            if not addrs:
                raise ValueError(f"refusing target {raw!r}: DNS resolution returned no addresses for {host!r}")
            try:
                allowed = all(ipaddress.ip_address(a).is_loopback for a in addrs)
            except ValueError:
                allowed = False
    if not allowed:
        raise ValueError(f"refusing non-local target {raw!r}: host {host!r} is not localhost/loopback-only")
    return raw.rstrip("/")

def _login(session: requests.Session, base_url: str, username: str, password: str) -> bool:
    # Fail closed, but as a login failure (callers treat False = no session):
    # a non-sandbox base must never receive credentials.
    try:
        base_url = validate_base_url(base_url)
    except ValueError:
        return False
    if not username:
        return False
    try:
        session.get(base_url + "/wp-login.php", timeout=15)
        resp = session.post(
            base_url + "/wp-login.php",
            data={"log": username, "pwd": password, "wp-submit": "Log In", "testcookie": "1"},
            timeout=15,
            allow_redirects=False,
        )
        # Follow a same-origin 30x manually (wordpress_logged_in cookie is
        # already set by the POST); the response hook re-validates any
        # hop, and we refuse to chase cross-origin redirects with creds.
        if resp.is_redirect or resp.is_permanent_redirect:
            target = resp.headers.get("Location", "")
            if target:
                absol = urljoin(base_url + "/wp-login.php", target)
                _GOVERNOR.check_target(absol)
                if urlparse(absol).hostname != urlparse(base_url).hostname:
                    return False
                # Follow is best-effort only: the logged-in cookie is
                # already set by the POST. WP landing pages redirect
                # again with query strings (e.g. profile.php ->
                # ?updated=true) which the sandbox governor rejects in
                # the redirect hook; that must not fail a good login.
                try:
                    session.get(absol, timeout=15, allow_redirects=False)
                except Exception:
                    pass
        # WP names the auth cookie wordpress_logged_in_<md5(siteurl)>,
        # so an exact-name check fails every real login. A non-redirect
        # <400 is not enough either (login form re-renders with 200 on
        # bad creds): require the logged-in cookie by prefix.
        cookie_names = ";".join(session.cookies.keys())
        return resp.status_code < 400 and "wordpress_logged_in" in cookie_names and any(
            n.startswith("wordpress_logged_in") for n in session.cookies.keys())
    except (requests.RequestException, SafetyError, ValueError):
        return False


def _discover_admin_pages(session: requests.Session, base_url: str, max_pages: int = 20) -> list[str]:
    pages: list[str] = []
    seen: set[str] = set()
    try:
        resp = session.get(base_url.rstrip("/") + "/wp-admin/", timeout=20)
    except requests.RequestException:
        return pages
    html = resp.text or ""
    for href in re.findall(r"href=[\"']([^\"']+)[\"']", html):
        href = href.replace("&amp;", "&")
        low = href.lower()
        if "action=" in low or "delete" in low or "nonce" in low:
            continue
        url = urljoin(base_url.rstrip("/") + "/wp-admin/", href)
        if not url.startswith(base_url.rstrip("/") + "/wp-admin/"):
            continue
        if "page=" not in url and "admin.php" not in url:
            continue
        if url in seen:
            continue
        seen.add(url)
        pages.append(url)
        if len(pages) >= max_pages:
            break
    return pages


def _candidate_roles(candidates: Sequence[Mapping[str, Any]]) -> list[str]:
    order = ["anonymous", "subscriber", "contributor", "author", "editor"]
    roles = {"anonymous"}
    for cand in candidates:
        actor = str(cand.get("actor") or "")
        if actor in order:
            roles.add(actor)
    if len(roles) == 1:
        roles.add("subscriber")
    return [r for r in order if r in roles]


def _extract_script_actions(html: str, actions: set[str]) -> list[tuple[str, str, str]]:
    found: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for action in actions:
        start = 0
        while True:
            idx = html.find(action, start)
            if idx < 0:
                break
            window = html[max(0, idx - 400): idx + 400]
            m = re.search(r"(?:nonce|data-nonce)[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_-]+)[\"']", window, re.I)
            if m:
                key = (action, m.group(1))
                if key not in seen:
                    seen.add(key)
                    found.append((action, "nonce", m.group(1)))
            start = idx + len(action)
    return found


def _match_action(value: str, actions: set[str]) -> str | None:
    if value in actions:
        return value
    for a in actions:
        if len(a) >= 4 and (value.endswith(a) or a.endswith(value)):
            return a
    return None


def _discover_frontend_pages(session: requests.Session, base_url: str, max_pages: int = 10) -> list[str]:
    base = base_url.rstrip("/")
    pages = ["/"]
    try:
        resp = session.get(base + "/", timeout=20)
    except requests.RequestException:
        return pages
    for href in re.findall(r"href=[\"']([^\"']+)[\"']", resp.text or ""):
        href = href.replace("&amp;", "&")
        low = href.lower()
        if href.startswith("#") or low.startswith("mailto:") or low.startswith("javascript:"):
            continue
        if any(tok in low for tok in ("wp-admin", "wp-login", "logout", "action=", "delete", "nonce=", "feed")):
            continue
        url = urljoin(base + "/", href).split("#")[0]
        if not url.startswith(base + "/"):
            continue
        rel = url[len(base):] or "/"
        if rel in pages:
            continue
        pages.append(rel)
        if len(pages) >= max_pages:
            break
    return pages


def probe_plugin(
    slug: str,
    version: str,
    findings: Sequence[Mapping[str, Any]],
    base_url: str,
    accounts: Mapping[str, Mapping[str, str]],
    pages: Sequence[str] = ("/",),
    *,
    deep: bool = False,
    plugin_dir: str | Path | None = None,
    uploads_root: str | Path | None = None,
    include_race: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    base_url = validate_local_target(base_url)
    login_failed_roles: list[str] = []
    actions, candidates = candidate_actions_from_findings(findings)
    events: list[dict[str, Any]] = []
    # NOTE: no fabricated "introspection"/surface.registered events from static
    # findings. Labels must come only from real browser/HTTP observations below.

    discovered: list[str] = []
    admin_acc = accounts.get("administrator") or accounts.get("admin") or {}
    if admin_acc.get("username"):
        admin_session = _sandbox_session(base_url)
        if _login(admin_session, base_url, str(admin_acc.get("username")),
                  str(admin_acc.get("password") or "")):
            discovered = _discover_admin_pages(admin_session, base_url, max_pages=20)

    try:
        anon_session = _sandbox_session(base_url)
        front_pages = _discover_frontend_pages(anon_session, base_url, max_pages=10)
    except Exception:
        front_pages = ["/"]

    roles = _candidate_roles(candidates)
    role_status: dict[str, str] = {}
    for role in roles:
        session = _sandbox_session(base_url)
        if role != "anonymous":
            acc = accounts.get(role) or accounts.get("subscriber") or {}
            if acc.get("username"):
                if not _login(session, base_url, str(acc.get("username")), str(acc.get("password") or "")):
                    login_failed_roles.append(role)
                    role_status[role] = "login_failed"
                    events.append(_event(slug, version, role, "role.login_failed", {
                        "role": role, "status": "login_failed",
                    }, handler=""))
                    continue
            else:
                login_failed_roles.append(role)
                role_status[role] = "login_failed"
                events.append(_event(slug, version, role, "role.login_failed", {
                    "role": role, "status": "login_failed",
                }, handler=""))
                continue
        role_status[role] = "ok"
        target_urls: list[str] = []
        for page in list(pages) + list(front_pages):
            target_urls.append(base_url.rstrip("/") + (page if page.startswith("/") else "/" + page))
        if role != "anonymous":
            target_urls.extend(discovered)
        seen_urls: set[str] = set()
        for url in target_urls:
            if url in seen_urls:
                continue
            seen_urls.add(url)
            try:
                resp = session.get(url, timeout=20)
            except requests.RequestException:
                continue
            if resp.status_code >= 400:
                continue
            html = resp.text or ""
            path_only = urlparse(url).path or "/"
            skeleton = _sha256(re.sub(r"\s+", " ", html))[:32]
            events.append(_event(slug, version, role, "state.observed", {
                "url": url, "path": path_only, "status": resp.status_code,
                "body_length": len(html), "skeleton_hash": skeleton,
            }, handler=""))
            for form in extract_forms(html):
                fields = form["fields"]
                action_val = fields.get("action", "")
                matched = _match_action(action_val, actions) if action_val else None
                if not matched:
                    continue
                nonce_fields = [k for k in fields if "nonce" in k.lower()]
                events.append(_event(slug, version, role, "action.discovered", {
                    "kind": "form_submit",
                    "action": form["action"],
                    "method": form["method"],
                    "form_id": form["id"],
                    "ajax_action": matched,
                    "fields": sorted(fields.keys()),
                    "nonce_fields": nonce_fields,
                    "state_url": url,
                }, handler="wp_ajax_" + matched))
                for nf in nonce_fields:
                    events.append(_event(slug, version, role, "nonce.observed", {
                        "name": nf, "value": _redact_nonce(fields.get(nf, "")),
                        "source_kind": "hidden_input", "page_url": url, "role": role,
                    }, handler="wp_ajax_" + matched))
            for action_val, nf, nv in _extract_script_actions(html, actions):
                events.append(_event(slug, version, role, "action.discovered", {
                    "kind": "script_localized",
                    "ajax_action": action_val,
                    "nonce_fields": [nf],
                    "state_url": url,
                }, handler="wp_ajax_" + action_val))
                events.append(_event(slug, version, role, "nonce.observed", {
                    "name": nf, "value": _redact_nonce(nv), "source_kind": "script_global",
                    "page_url": url, "role": role,
                }, handler="wp_ajax_" + action_val))
        events.append(_event(slug, version, role, "exploration.completed", {
            "role": role, "states": len(seen_urls), "methods": "http_probe",
        }, handler=""))

    if deep:
        # Authenticated, route-specific probing: real handler parameters
        # (deep_probe consumes contracts extracted from the plugin source
        # or, when no dir is given, synthesized from the static findings).
        # Events merge into the same stream and go through the same
        # login-failure filter below, so unauthenticated observations can
        # never be labeled as a logged-in role.
        try:
            from .deep_probe import probe_contracts
            from .route_contracts import extract_contracts
            if plugin_dir is not None:
                contracts = extract_contracts(plugin_dir)
            else:
                contracts = []
                for cand in candidates:
                    entry = cand.get("entrypoint") or {}
                    cid = str(entry.get("id") or "")
                    kind = str(entry.get("kind") or "")
                    if kind == "rest" or cid.startswith("rest:"):
                        contracts.append({"entry_kind": "rest", "action": cid.replace("rest:", "").lstrip("/"),
                                          "handler": cid, "reads": [], "sinks": []})
                    elif kind == "ajax" or cid.startswith("wp_ajax"):
                        contracts.append({
                            "entry_kind": "ajax",
                            "action": cid.replace("wp_ajax_nopriv_", "").replace(
                                "wp_ajax_", ""
                            ),
                            "handler": cid,
                            "reads": [],
                            "sinks": [],
                        })
            deep_events, deep_cov = probe_contracts(
                slug, version, contracts, base_url, accounts,
                pages=tuple(pages) + tuple(front_pages),
                include_race=include_race, uploads_root=uploads_root,
            )
            events.extend(deep_events)
            events.append(_event(slug, version, "anonymous", "coverage.updated",
                                 {"deep_probe": deep_cov}, handler=""))
        except Exception as exc:  # noqa: BLE001
            events.append(_event(slug, version, "anonymous", "handler.unreachable",
                                 {"reason": f"deep_probe_error:{type(exc).__name__}:{exc}"},
                                 handler=""))
    # Defense-in-depth: never label observations gathered under a failed login.
    events = [
        e
        for e in events
        if e.get("role") not in login_failed_roles
        or e.get("event_type") == "role.login_failed"
    ]
    labels = label_events([e for e in events if e.get("event_type") != "role.login_failed"], plugin_slug=slug)
    joined, obligations = join_labels_with_static(labels, candidates)
    from .echospider import assign_event_ids
    events = assign_event_ids(events)
    return events, labels, joined, obligations


def _write_private(path: Path, text: str) -> None:
    """Write an artifact 0600 (events/labels can carry credential-adjacent
    data); atomic via tmp+replace so readers never see partial files."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    _chmod_private(tmp)
    for attempt in range(8):
        try:
            os.replace(tmp, path)
            break
        except PermissionError:
            time.sleep(0.25 * (attempt + 1))
    else:
        tmp.write_text(text, encoding="utf-8")
    _chmod_private(path)


def _append_private(path: Path):
    """Open-append context manager that creates the file 0600."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    _chmod_private(path)
    return os.fdopen(fd, "a", encoding="utf-8")


def _chmod_private(path: Path) -> None:
    try:
        path.chmod(0o600)
    except OSError:
        pass

def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for attempt in range(8):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            time.sleep(0.25 * (attempt + 1))
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _read_findings(path: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                findings.append(item)
    return findings


def _safe(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in name)


def _zip_top_folder(zip_path: Path) -> str:
    try:
        with zipfile.ZipFile(zip_path) as zf:
            for name in zf.namelist():
                if name and not name.endswith("/"):
                    return name.split("/")[0]
    except Exception:
        pass
    return ""


def _deactivate(container: str, folder: str) -> None:
    if not folder:
        return
    try:
        subprocess.run(
            ["docker", "exec", container, "wp", "plugin", "deactivate", folder, "--allow-root"],
            capture_output=True, text=True, timeout=30,
        )
    except Exception:
        pass


def _ensure_docker() -> bool:
    _docker = resolve_docker_bin()
    if not _docker:
        return False
    for attempt in range(3):
        try:
            r = subprocess.run([_docker, "ps", "--format", "{{.Names}}"],
                               capture_output=True, text=True, timeout=20)
            if r.returncode == 0:
                return True
        except Exception:
            pass
        if attempt == 0:
            try:
                pass  # S4: never launch a host-specific Docker Desktop path; if docker is absent, stay unavailable
            except Exception:
                pass
        time.sleep(15)
    return False


def _ensure_lab(container: str, base_url: str) -> bool:
    if not _ensure_docker():
        return False
    try:
        r = subprocess.run([resolve_docker_bin() or "docker", "ps", "--format", "{{.Names}}"],
                           capture_output=True, text=True, timeout=20)
        names = set(r.stdout.split())
    except Exception:
        names = set()
    if container not in names:
        try:
            subprocess.run([resolve_docker_bin() or "docker", "start", resolve_db_container(), container],
                           capture_output=True, text=True, timeout=60)
        except Exception:
            return False
    for _ in range(15):
        try:
            rr = _sandbox_session(base_url).get(base_url.rstrip("/") + "/wp-login.php", timeout=5)
            if rr.status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(2)
    return False


def run_fast_batch(
    findings_path: Path,
    plugins_dir: Path,
    out_dir: Path,
    accounts_path: Path,
    daemon_path: Path | None = None,
    base_url: str = "http://localhost:8089",
    container: str | None = None,
    limit: int = 0,
    pages: Sequence[str] = ("/", "/wp-admin/profile.php"),
    *,
    deep: bool = False,
    include_race: bool = False,
) -> dict[str, Any]:
    base_url = validate_local_target(base_url)
    out_dir.mkdir(parents=True, exist_ok=True)
    daemon_path = resolve_daemon(daemon_path)
    if daemon_path is None:
        _bm = {
            "status": "unavailable",
            "cog7": "unavailable",
            "reason": (
                "echospider daemon not found "
                "(set WP_AUDIT_ECHOSPIDER_BIN or build tools/echospider/daemon)"
            ),
            "plugins_processed": 0,
        }
        _write_json_atomic(out_dir / "bookmark.json", _bm)
        return _bm
    container = resolve_container(container)
    bookmark_path = out_dir / "bookmark.json"
    joiners_path = out_dir / "joiners.jsonl"
    labels_all_path = out_dir / "labels_all.jsonl"
    accounts = json.loads(Path(accounts_path).read_text(encoding="utf-8")) if Path(accounts_path).is_file() else {}

    bookmark = {}
    if bookmark_path.is_file():
        try:
            bookmark = json.loads(bookmark_path.read_text(encoding="utf-8"))
        except Exception:
            bookmark = {}
    processed: set[str] = set(bookmark.get("processed_plugin_keys") or [])
    labels_count = int(bookmark.get("labels_found") or 0)
    joiners_count = int(bookmark.get("joiners_found") or 0)
    obligations_count = int(bookmark.get("obligations") or 0)
    skipped_no_zip = int(bookmark.get("skipped_no_zip") or 0)
    errors = int(bookmark.get("errors") or 0)

    findings = _read_findings(findings_path)
    grouped: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        slug = str(f.get("plugin_slug") or "unknown")
        ver = str(f.get("plugin_version") or "")
        grouped.setdefault(f"{slug}@{ver}", []).append(f)

    keys = sorted(grouped)
    if limit > 0:
        keys = keys[:limit]

    started = time.time()
    new_done = 0
    new_joiners = 0
    for key in keys:
        if key in processed:
            continue
        if not _ensure_lab(container, base_url):
            bookmark.update({
                "updated_at": _now(),
                "last_plugin": key, "last_result": "lab_unavailable",
                "errors": errors + 1,
            })
            _write_json_atomic(bookmark_path, bookmark)
            break
        group = grouped[key]
        slug = str(group[0].get("plugin_slug") or "unknown")
        version = str(group[0].get("plugin_version") or "")
        zip_path = plugins_dir / f"{slug}.{version}.zip"
        plugin_out = out_dir / "plugins" / _safe(f"{slug}_{version}")
        plugin_out.mkdir(parents=True, exist_ok=True)

        if not zip_path.is_file():
            # NOT processed: a later run retries once the zip appears.
            skipped_no_zip += 1
            bookmark.update({
                "updated_at": _now(), "plugins_total": len(grouped),
                "plugins_processed": len(processed), "skipped_no_zip": skipped_no_zip,
                "last_plugin": key, "last_result": "skipped_no_zip",
                "processed_plugin_keys": sorted(processed),
            })
            _write_json_atomic(bookmark_path, bookmark)
            continue

        activation_path = plugin_out / "activation.jsonl"
        status = "ok"
        try:
            act = subprocess.run([
                str(daemon_path), "activate",
                "--container", container,
                "--plugin-zip", str(zip_path),
                "--slug", slug,
                "--version", version,
                "--out", str(activation_path),
            ], capture_output=True, text=True, timeout=180)
            if act.returncode != 0:
                status = "activation_failed"
                errors += 1
            else:
                # Extract the plugin dir from the activated zip for
                # route contracts (deep mode). The daemon extracts into
                # the container, not here; extract a read-only copy to a
                # temp staging dir for static analysis only.
                staged_dir = None
                if deep:
                    import tempfile
                    staged_dir = Path(tempfile.mkdtemp(prefix="eg-deep-"))
                    try:
                        with zipfile.ZipFile(zip_path) as _zf:
                            for _member in _zf.infolist():
                                _target = (staged_dir / _member.filename).resolve()
                                if not str(_target).startswith(str(staged_dir.resolve())):
                                    continue  # zip-slip guard (same rule as local_lab._safe_extract)
                                if _member.is_dir():
                                    _target.mkdir(parents=True, exist_ok=True)
                                else:
                                    _target.parent.mkdir(parents=True, exist_ok=True)
                                    with _zf.open(_member) as _src, _target.open("wb") as _out:
                                        import shutil as _sh2
                                        _sh2.copyfileobj(_src, _out)
                    except Exception:
                        staged_dir = None
                try:
                    events, labels, joined, obligations = probe_plugin(
                        slug, version, group, base_url, accounts, pages,
                        deep=deep, plugin_dir=staged_dir,
                        include_race=include_race,
                    )
                finally:
                    if staged_dir is not None:
                        import shutil as _sh
                        _sh.rmtree(staged_dir, ignore_errors=True)
                # Per-plugin coverage verdict (never silent-complete).
                try:
                    from .coverage_report import build_coverage_report
                    from .route_contracts import extract_contracts as _ec, plugin_dependencies as _pd
                    _contracts = _ec(staged_dir) if (deep and staged_dir and staged_dir.is_dir()) else []
                    _deps = _pd(staged_dir) if (deep and staged_dir and staged_dir.is_dir()) else {}
                    _probed = sorted({str(e.get("data", {}).get("action") or "")
                                      for e in events if e.get("event_type") == "endpoint.called"})
                    _roles_ok = sorted({str(e.get("role") or "") for e in events
                                        if e.get("event_type") == "exploration.completed"})
                    _roles_failed = sorted({str(e.get("role") or "") for e in events
                                            if e.get("event_type") == "role.login_failed"})
                    _report = build_coverage_report(
                        slug, version, activation_status=status,
                        contracts=_contracts, probed_actions=_probed,
                        roles_ok=_roles_ok, roles_login_failed=_roles_failed,
                        dependencies=_deps,
                        oracle_hits=sum(1 for e in events if e.get("event_type") == "probe.oracle_hit"),
                        requests=sum(1 for e in events if e.get("event_type") == "endpoint.called"),
                    )
                    _write_private(plugin_out / "coverage.json", json.dumps(_report, indent=2, sort_keys=True))
                except Exception:
                    pass
                _write_private(
                    plugin_out / "events.jsonl",
                    "\n".join(json.dumps(e, sort_keys=True) for e in events) + "\n",
                )
                _write_private(
                    plugin_out / "labels.jsonl",
                    "\n".join(
                        json.dumps(label, sort_keys=True) for label in labels
                    )
                    + ("\n" if labels else ""),
                )
                _write_private(
                    plugin_out / "joined_candidates.jsonl",
                    "\n".join(
                        json.dumps(j, sort_keys=True) for j in joined
                    )
                    + ("\n" if joined else ""),
                )
                _write_private(
                    plugin_out / "obligations.jsonl",
                    "\n".join(
                        json.dumps(o, sort_keys=True) for o in obligations
                    )
                    + ("\n" if obligations else ""),
                )
                labels_count += len(labels)
                obligations_count += len(obligations)
                if labels:
                    with _append_private(labels_all_path) as fh:
                        for label in labels:
                            fh.write(json.dumps(label, sort_keys=True) + "\n")
                matched = [j for j in joined if j.get("static_candidate_id")]
                joiners_count += len(matched)
                new_joiners += len(matched)
                if matched:
                    with _append_private(joiners_path) as fh:
                        for j in matched:
                            fh.write(json.dumps(j, sort_keys=True) + "\n")
                status = "ok"
        except Exception as exc:  # noqa: BLE001
            status = f"error:{type(exc).__name__}"
            errors += 1
        finally:
            _deactivate(container, _zip_top_folder(zip_path))

        if status == "ok":
            processed.add(key)
            new_done += 1
        else:
            errors += 1
            failed = bookmark.get("failed_plugins")
            if not isinstance(failed, list):
                failed = []
            if key not in failed:
                failed.append(key)
            bookmark["failed_plugins"] = failed
        bookmark.update({
            "schema_version": "1.0.0",
            "record_type": "echospider_fast_bookmark",
            "source_findings": str(findings_path),
            "out_dir": str(out_dir),
            "joiners_path": str(joiners_path),
            "labels_all_path": str(labels_all_path),
            "updated_at": _now(),
            "plugins_total": len(grouped),
            "plugins_processed": len(processed),
            "new_this_run": new_done,
            "labels_found": labels_count,
            "joiners_found": joiners_count,
            "new_joiners_this_run": new_joiners,
            "obligations": obligations_count,
            "skipped_no_zip": skipped_no_zip,
            "errors": errors,
            "last_plugin": key,
            "last_result": status,
            "processed_plugin_keys": sorted(processed),
            "elapsed_s": round(time.time() - started, 1),
        })
        _write_json_atomic(bookmark_path, bookmark)

    bookmark.update({
        "updated_at": _now(),
        "plugins_total": len(grouped),
        "plugins_processed": len(processed),
        "new_this_run": new_done,
        "labels_found": labels_count,
        "joiners_found": joiners_count,
        "new_joiners_this_run": new_joiners,
        "obligations": obligations_count,
        "skipped_no_zip": skipped_no_zip,
        "errors": errors,
        "processed_plugin_keys": sorted(processed),
        "elapsed_s": round(time.time() - started, 1),
    })
    _write_json_atomic(bookmark_path, bookmark)
    return bookmark


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="echospider-fast")
    p.add_argument("--findings", required=True)
    p.add_argument("--plugins-dir", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--accounts", required=True)
    p.add_argument(
        "--daemon",
        default=None,
        help="daemon path (default: WP_AUDIT_ECHOSPIDER_BIN > PATH > bundled build)",
    )
    p.add_argument("--base-url", default="http://localhost:8089")
    p.add_argument(
        "--container",
        default=None,
        help="lab container (default: WP_AUDIT_ECHOSPIDER_CONTAINER or resolver default)",
    )
    p.add_argument("--limit", type=int, default=0)
    p.add_argument("--pages", default="/,/wp-admin/profile.php")
    p.add_argument(
        "--deep",
        action="store_true",
        help=(
            "authenticated route-specific probing with blind oracles "
            "(Subscriber/Customer roles from --accounts)"
        ),
    )
    p.add_argument("--include-race", action="store_true", help="with --deep: add race-burst variant per route")
    args = p.parse_args(argv)
    try:
        validate_base_url(args.base_url)
    except ValueError as exc:
        p.error(str(exc))

    result = run_fast_batch(
        findings_path=Path(args.findings),
        plugins_dir=Path(args.plugins_dir),
        out_dir=Path(args.out),
        accounts_path=Path(args.accounts),
        daemon_path=Path(args.daemon) if args.daemon else None,
        base_url=args.base_url,
        container=args.container,
        limit=args.limit,
        pages=tuple(p.strip() for p in args.pages.split(",") if p.strip()),
        deep=args.deep,
        include_race=args.include_race,
    )
    print(json.dumps({
        "plugins_total": result.get("plugins_total"),
        "plugins_processed": result.get("plugins_processed"),
        "new_this_run": result.get("new_this_run"),
        "labels_found": result.get("labels_found"),
        "joiners_found": result.get("joiners_found"),
        "new_joiners_this_run": result.get("new_joiners_this_run"),
        "skipped_no_zip": result.get("skipped_no_zip"),
        "errors": result.get("errors"),
        "bookmark": str(Path(args.out) / "bookmark.json"),
    }, indent=2))
    # S2 unified exit codes: 1 = any record error; clean run = 0.
    return 1 if result.get("errors") else 0


if __name__ == "__main__":
    raise SystemExit(main())
