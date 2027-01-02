"""Differential runner (Phase 4, EG-401 to EG-406).

Substitutes echo token values into a derived request template,
executes benign versus probe variants against the local sandbox,
slices agent events per request, feeds them through the
provenance ledger, and emits obligation evidence O1 to O5.
O6 minimized replay stays pending until Phase 5.

The runner never decides alone: verdict is confirmed_candidate
only when reachability, control, provenance, grammar effect, and
differential causality are all supported.
"""
from __future__ import annotations

import hashlib
import json
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler
from urllib.parse import urlparse

from .provenance import ProvenanceLedger
from .recipes import validate_request_path, validate_request_recipe
from .safety import ResourceCaps, SafetyError, SafetyGovernor
from .tokens import token_set

Transport = Callable[[str, str, dict[str, str], float],
                     tuple[int, str]]

VARIANTS_BY_ORACLE = {
    "sql": ["benign", "quote", "comment", "boolean"],
    "html": ["benign", "html"],
    "state": ["benign"],
}
BREAKOUT_STATES = {
    "quote_breakout", "comment_truncation", "boolean_injection",
    "unquoted", "tag_breakout", "script_context",
}
CONTAINED_STATES = {"contained_literal", "text_node", "escaped",
                    "attribute_context"}


def derive_template(hypothesis: dict[str, Any]) -> dict[str, Any]:
    manifest = hypothesis.get("manifest") or {}
    constraints = hypothesis.get("genome_constraints") or {}
    recipe = (hypothesis.get("request_recipe")
              or constraints.get("request_recipe")
              or manifest.get("request_recipe"))
    if recipe:
        validate_request_recipe(recipe, require_complete=True)
        params = {
            parameter["name"]: str(parameter.get("fixed_value") or "")
            for parameter in recipe.get("parameters") or []
            if parameter.get("location") in ("query", "form", "json")
        }
        return {"method": recipe["method"],
                "path": validate_request_path(recipe["path"]),
                "params": params,
                "recipe_id": recipe["recipe_id"]}
    entrypoint = str(hypothesis.get("entrypoint_id") or "")
    kind = str(hypothesis.get("entrypoint_kind") or "")
    for prefix, path in (
            ("wp_ajax_nopriv_", "/wp-admin/admin-ajax.php"),
            ("wp_ajax_", "/wp-admin/admin-ajax.php"),
            ("admin_post_nopriv_", "/wp-admin/admin-post.php"),
            ("admin_post_", "/wp-admin/admin-post.php")):
        if entrypoint.startswith(prefix):
            template = {"method": "POST", "path": path,
                        "params": {"action": entrypoint[len(prefix):]}}
            template["path"] = validate_request_path(template["path"])
            return template
    if kind == "rest" and entrypoint.startswith("/"):
        path = (entrypoint if entrypoint.startswith("/wp-json/") else
                "/wp-json" + entrypoint)
        return {"method": "POST", "path": validate_request_path(path),
                "params": {}}
    raise ValueError(
        "cannot derive request template for entrypoint "
        + entrypoint + "; supply a template override")


def oracle_kind(hypothesis: dict[str, Any]) -> str:
    manifest = hypothesis.get("manifest") or {}
    for hook in manifest.get("sink_hooks") or []:
        if hook.get("oracle"):
            kind = str(hook["oracle"])
            return {"dom": "html"}.get(kind, kind)
    return {"sqli": "sql", "xss": "html"}.get(
        str(hypothesis.get("vuln_class")), "state")


def token_entries(hypothesis: dict[str, Any]) -> list[dict[str, Any]]:
    manifest = hypothesis.get("manifest") or {}
    entries = manifest.get("echo_tokens") or []
    if entries:
        return list(entries)
    parameter = str(hypothesis.get("source_path") or "value")
    return token_set(str(hypothesis.get("hypothesis_id")), [parameter])


def default_transport(method: str, url: str,
                      params: dict[str, str],
                      timeout: float,
                      max_response_bytes: int = 1024 * 1024
                      ) -> tuple[int, str]:
    SafetyGovernor().check_target(url)
    data = urllib.parse.urlencode(params).encode("utf-8")
    request = urllib.request.Request(
        url, data=data if method == "POST" else None,
        headers={"User-Agent": "EchoGraph/0.4",
                 "Content-Type": "application/x-www-form-urlencoded"},
        method=method)
    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, new_url):
            return None

    try:
        opener = urllib.request.build_opener(NoRedirect())
        with opener.open(request, timeout=timeout) as resp:
            body = resp.read(max_response_bytes + 1)
            if len(body) > max_response_bytes:
                raise SafetyError("HTTP response byte budget exceeded")
            return resp.status, body.decode("utf-8", "replace")
    except HTTPError as exc:
        body = exc.read(max_response_bytes + 1)
        if len(body) > max_response_bytes:
            raise SafetyError("HTTP error response byte budget exceeded")
        return exc.code, body.decode("utf-8", "replace")


def _events_since(path: Path, offset: int,
                  max_bytes: int = 8 * 1024 * 1024) -> tuple[list[dict], int]:
    if not path.exists():
        return [], 0
    size = path.stat().st_size
    if size < offset:
        offset = 0
    if size - offset > max_bytes:
        raise SafetyError("event evidence byte budget exceeded")
    events = []
    with path.open("rb") as fh:
        fh.seek(offset)
        raw = fh.read()
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events, size


def run_differential(hypothesis: dict[str, Any], base_url: str,
                     events_path: str | Path,
                     transport: Transport | None = None,
                     variants: list[str] | None = None,
                     template: dict[str, Any] | None = None,
                     ledger_path: str | Path | None = None,
                     timeout: float = 15.0,
                     caps: ResourceCaps | None = None) -> dict[str, Any]:
    SafetyGovernor().check_target(base_url)
    parsed_base = urlparse(base_url)
    if parsed_base.username or parsed_base.password or parsed_base.query \
            or parsed_base.fragment:
        raise SafetyError("sandbox base URL cannot contain credentials/query/fragment")
    caps = caps or ResourceCaps()
    if timeout <= 0 or timeout > 60:
        raise SafetyError("request timeout must be between 0 and 60 seconds")
    if transport is None:
        def transport_with_caps(method, url, params, timeout):
            return default_transport(
                method, url, params, timeout, caps.max_response_bytes)

        transport = transport_with_caps
    template = template or derive_template(hypothesis)
    if not isinstance(template, dict):
        raise ValueError("request template must be an object")
    template = dict(template)
    template["method"] = str(template.get("method", "POST")).upper()
    if template["method"] not in ("GET", "POST"):
        raise SafetyError("request method must be GET or POST")
    template["path"] = validate_request_path(template.get("path"))
    if not isinstance(template.get("params", {}), dict):
        raise ValueError("request template params must be an object")
    kind = oracle_kind(hypothesis)
    wanted = variants or VARIANTS_BY_ORACLE.get(kind, ["benign"])
    SafetyGovernor().check_budget(len(wanted), 0, 0, caps)
    entries = {e["variant"]: e for e in token_entries(hypothesis)}
    ledger = ProvenanceLedger(ledger_path)
    for entry in entries.values():
        ledger.issue(str(hypothesis.get("hypothesis_id")), entry)
    events_file = Path(events_path)
    offset = events_file.stat().st_size if events_file.exists() else 0
    runs = []
    started_all = time.monotonic()
    for variant in wanted:
        SafetyGovernor().check_budget(
            len(runs) + 1, time.monotonic() - started_all, 0, caps)
        entry = entries.get(variant)
        if entry is None:
            continue
        params = dict(template.get("params") or {})
        params[str(entry["parameter"])] = str(entry["value"])
        url = base_url.rstrip("/") + str(template["path"])
        started = time.time()
        status, body = transport(str(template.get("method", "POST")),
                                 url, params, timeout)
        if not isinstance(body, str) or len(body.encode("utf-8")) > \
                caps.max_response_bytes:
            raise SafetyError("HTTP response byte budget exceeded")
        events, offset = _events_since(
            events_file, offset, caps.max_event_bytes)
        observations = ledger.observe_events(
            events, plugin_slug=hypothesis.get("plugin_slug"))
        plugin_obs = [o for o in observations
                      if o.detail.get("site_scope") == "plugin"
                      and o.variant == variant]
        runs.append({
            "variant": variant,
            "parameter": entry["parameter"],
            "token": entry["token"],
            "status": status,
            "body_sha256": hashlib.sha256(
                body.encode("utf-8")).hexdigest(),
            "body_preview": body[:200],
            "elapsed_seconds": round(time.time() - started, 3),
            "events": len(events),
            "dispatch": [e.get("target") for e in events
                         if e.get("kind") == "dispatch"],
            "agent_degraded": [e.get("reason") for e in events
                               if e.get("kind") == "agent_degraded"],
            "observations": [o.detail for o in plugin_obs],
            "oracle_states": [
                (o.detail.get("oracle") or {}).get("state")
                for o in plugin_obs],
        })
    obligations = _obligations(hypothesis, runs)
    supported = [c for c in ("O1", "O2", "O3", "O4", "O5")
                 if obligations[c]["status"] == "supported"]
    if len(supported) == 5:
        verdict = "confirmed_candidate"
    elif (obligations["O2"]["status"] == "supported"
          and obligations["O4"]["status"] == "unsupported"):
        verdict = "refuted_candidate"
    else:
        verdict = "inconclusive"
    recipe = (hypothesis.get("request_recipe")
              or (hypothesis.get("genome_constraints") or {}).get(
                  "request_recipe")
              or (hypothesis.get("manifest") or {}).get("request_recipe"))
    return {
        "hypothesis_id": hypothesis.get("hypothesis_id"),
        "plugin_slug": hypothesis.get("plugin_slug"),
        "actor": hypothesis.get("actor"),
        "oracle": kind,
        "template": template,
        "request_recipe_id": recipe.get("recipe_id") if recipe else None,
        "evidence_boundary": "allowlisted_local_sandbox",
        "runs": runs,
        "obligations": obligations,
        "verdict": verdict,
    }


def _obligations(hypothesis: dict[str, Any],
                 runs: list[dict[str, Any]]) -> dict[str, Any]:
    entrypoint = hypothesis.get("entrypoint_id")
    by_variant = {r["variant"]: r for r in runs}
    benign = by_variant.get("benign") or {}
    probes = [r for r in runs if r["variant"] != "benign"]
    dispatch_seen = any(entrypoint in (r["dispatch"] or [])
                        for r in runs)
    benign_states = set(benign.get("oracle_states") or [])
    probe_states = set()
    for probe in probes:
        probe_states.update(probe.get("oracle_states") or [])
    breakout = probe_states & BREAKOUT_STATES
    contained = benign_states & CONTAINED_STATES
    response_differs = any(
        p["body_sha256"] != benign.get("body_sha256") for p in probes)
    def item(ok: bool, evidence: str, pending: bool = False):
        return {"status": "pending" if pending else
                ("supported" if ok else "unsupported"),
                "evidence": evidence}
    return {
        "O1": item(dispatch_seen,
                   "dispatch " + str(entrypoint) + " observed"
                   if dispatch_seen else "dispatch not observed"),
        "O2": item(bool(benign.get("observations")),
                   "benign token observed at plugin sink"
                   if benign.get("observations")
                   else "benign token not observed at plugin sink"),
        "O3": item(any(r["observations"] for r in runs),
                   "sink reached with token provenance"),
        "O4": item(bool(breakout),
                   "probe oracle states " + ",".join(sorted(breakout))
                   if breakout else
                   "no breakout oracle state; probe states "
                   + ",".join(sorted(probe_states))),
        "O5": item(bool(contained and (breakout or (
                       probes and all(p["observations"]
                                      for p in probes)
                       and probe_states <= CONTAINED_STATES))),
                   "benign contained " + ",".join(sorted(contained))
                   + (" versus probe breakout "
                      + ",".join(sorted(breakout)) if breakout
                      else " and probes contained "
                      + ",".join(sorted(probe_states)))
                   + ("; response differs" if response_differs
                      else "; response same")),
        "O6": item(False, "minimized replay pending Phase 5",
                   pending=True),
    }


def select_hypothesis(payload: dict[str, Any],
                      plugin_slug: str | None = None,
                      hypothesis_id: str | None = None
                      ) -> dict[str, Any]:
    for hypothesis in payload.get("hypotheses") or []:
        if hypothesis_id and hypothesis.get(
                "hypothesis_id") != hypothesis_id:
            continue
        if plugin_slug and hypothesis.get(
                "plugin_slug") != plugin_slug:
            continue
        return hypothesis
    raise ValueError("no hypothesis matched slug="
                     + str(plugin_slug) + " id=" + str(hypothesis_id))
