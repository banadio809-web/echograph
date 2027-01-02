"""Bridge the Go/PHP fast scanner findings into EchoGraph candidate schema.

The utility at ``Downloads/wp-audit-utility`` emits ``findings.ndjson`` with
entry/sink/privilege/guard_analysis/call_graph/code_slice. This module maps
each finding to the EchoGraph candidate envelope (``origin=echograph_adapter``)
and, optionally, to closure bindings for the isolated-lab loop.

The bridge is deterministic and fail-closed: malformed findings are reported,
not promoted. Feature-flagged via ``WP_AUDIT_SCANNER_BRIDGE=1`` when wired into
the pipeline.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .contract import canonical_json, seal
from .obligations import ObligationSpec
from wp_audit_harness.source_evidence import extract_source_evidence

PRIVILEGE_MAP = {
    "unauth": "anonymous",
    "unauthenticated": "anonymous",
    "anonymous": "anonymous",
    "subscriber": "subscriber",
    "contributor": "contributor",
    "author": "author",
    "editor": "editor",
    "admin": "administrator",
    "administrator": "administrator",
    "shop_manager": "shop_manager",
    "unknown": "unknown",
}


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _id(*parts: Any) -> str:
    return _sha256_text(canonical_json(list(parts)))[:32]


def _permission_callback(entry: Mapping[str, Any]) -> dict[str, Any]:
    """Structured permission_callback (never str(dict) garbage)."""
    pc = entry.get("permission_callback")
    if pc is None:
        extra = entry.get("extra") or {}
        pc = extra.get("permission_callback") if isinstance(extra, Mapping) else None
    if isinstance(pc, Mapping):
        return {"type": str(pc.get("type") or "unresolved"),
                "name": str(pc.get("name") or ""),
                "class": str(pc.get("class") or ""),
                "method": str(pc.get("method") or "")}
    if isinstance(pc, (list, tuple)):
        return {"type": "array_callable", "name": "::".join(str(x) for x in pc)}
    if isinstance(pc, str) and pc:
        return {"type": "string", "name": pc}
    return {"type": "none", "name": ""}


def _entry(entry: Mapping[str, Any]) -> dict[str, Any]:
    raw_kind = str(entry.get("kind") or "direct")
    # EchoGraph entrypoint kinds are a strict enum; normalize scanner kinds.
    # raw_kind is preserved so nopriv semantics survive (ajax_nopriv,
    # admin_post_nopriv) instead of collapsing to a generic entry.
    kind_map = {
        "ajax_priv": "ajax",
        "ajax_nopriv": "ajax",
        "admin_post": "admin_post",
        "admin_post_priv": "admin_post",
        "admin_post_nopriv": "admin_post",
        "rest": "rest",
        "rest_explicit": "rest",
        "shortcode": "shortcode",
        "cron": "cron",
        "block": "block",
        "block_render": "block",
        "direct": "direct",
        "activation": "direct",
        "deactivation": "direct",
        "uninstall": "direct",
        "public_hook": "direct",
        "hook": "direct",
    }
    kind = kind_map.get(raw_kind, "direct")
    nopriv = raw_kind in {"ajax_nopriv", "admin_post_nopriv"} or bool(entry.get("nopriv"))
    hook = str(entry.get("hook") or entry.get("id") or "")
    callback = entry.get("callback") or {}
    callback_name = ""
    if isinstance(callback, dict):
        callback_name = str(callback.get("function") or callback.get("method")
                          or callback.get("name") or "")
    elif isinstance(callback, str):
        callback_name = callback
    result = {
        "kind": kind,
        "raw_kind": raw_kind,
        "nopriv": nopriv,
        "id": hook,
        "callback": callback_name,
        "callback_state": "resolved" if callback_name else "unknown",
        "permission_callback": _permission_callback(entry),
        "permission_callback_name": _permission_callback(entry).get("name", ""),
        "file": str(entry.get("file") or ""),
        "line": int(entry.get("line") or 0),
    }
    for key in ("method", "route"):
        if entry.get(key) is not None:
            result[key] = entry[key]
    if entry.get("methods"):
        result["methods"] = entry["methods"]
    return result


def _guards(finding: Mapping[str, Any]) -> list[dict[str, Any]]:
    guard = finding.get("guard_analysis") or {}
    observed: list[dict[str, Any]] = []
    caps = guard.get("caps_dominating") or []
    for cap in caps:
        observed.append({"kind": "capability", "dominates": True,
                         "detail": str(cap), "cap": str(cap)})
    meta_caps = guard.get("meta_caps_dominating") or []
    meta_objects = set(str(x) for x in (guard.get("meta_cap_objects_dominating") or []))
    for cap in meta_caps:
        observed.append({"kind": "capability", "dominates": True,
                         "detail": "meta:" + str(cap), "cap": str(cap),
                         "meta_cap": True,
                         "meta_cap_object": str(cap) in meta_objects})
    if guard.get("nonce_dominating"):
        observed.append({"kind": "nonce", "dominates": True, "detail": "nonce"})
    if guard.get("referer_dominating"):
        observed.append({"kind": "referer", "dominates": True, "detail": "referer"})
    if guard.get("logged_in_only"):
        observed.append({"kind": "logged_in", "dominates": True, "detail": "logged_in"})
    # Entry-level permission_callback (PHP emits it on the entry, not in
    # guard_analysis): __return_true means explicitly public.
    entry = finding.get("entry") or {}
    pc = _permission_callback(entry) if isinstance(entry, Mapping) else {"type": "none"}
    if pc.get("type") == "return_true" or pc.get("name") == "__return_true":
        observed.append({"kind": "permission_callback", "dominates": False,
                         "detail": "public:__return_true", "public": True})
    elif pc.get("name"):
        observed.append({"kind": "permission_callback", "dominates": True,
                         "detail": str(pc.get("name")), "permission_callback": pc})
    for trap in guard.get("traps") or []:
        observed.append({"kind": "capability", "dominates": False,
                         "detail": f"trap:{trap}"})
    for missing in guard.get("missing") or []:
        observed.append({"kind": "capability", "dominates": False,
                         "detail": f"missing:{missing}"})
    return observed


def _request_parameters(finding: Mapping[str, Any]) -> list[dict[str, Any]]:
    code = str(finding.get("code_slice") or "")
    patterns = (
        re.compile(r"\$_(GET|POST|REQUEST|COOKIE|FILES)\s*\[\s*"
                   r"(['\"])([A-Za-z0-9_.\[\]-]{1,128})\2\s*\]"),
        re.compile(r"->\s*(get_param|get_json_params|get_body_params)\s*"
                   r"\(\s*(['\"])([A-Za-z0-9_.\[\]-]{1,128})\2\s*\)"),
    )
    locations = {"GET": "query", "POST": "form", "REQUEST": "unknown",
                 "COOKIE": "cookie", "FILES": "file"}
    out = []
    seen = set()
    for pattern_index, pattern in enumerate(patterns):
        for match in pattern.finditer(code):
            if pattern_index == 0:
                source_kind, name = match.group(1), match.group(3)
                location = locations[source_kind]
                expression = match.group(0)
            else:
                method, name = match.group(1), match.group(3)
                location = ("json" if method in
                            ("get_json_params", "get_body_params")
                            else "unknown")
                expression = match.group(0)
            if name in seen:
                continue
            seen.add(name)
            out.append({
                "name": name,
                "location": location,
                "data_type": "string",
                "required": False,
                "source": expression,
                "extraction": "scanner_code_slice_regex",
                "tainted": True,
                "extraction_confidence": "heuristic",
            })
    declared = ((finding.get("evidence") or {}).get("request_parameters")
                or [])
    for parameter in declared:
        if not isinstance(parameter, dict) or not parameter.get("name"):
            continue
        name = str(parameter["name"])
        if name in seen or not re.fullmatch(
                r"[A-Za-z0-9_.\[\]-]{1,128}", name):
            continue
        out.append({
            "name": name,
            "location": str(parameter.get("location") or "unknown"),
            "data_type": str(parameter.get("data_type") or "string"),
            "required": bool(parameter.get("required", False)),
            "source": str(parameter.get("source") or "scanner_evidence"),
            "extraction": "scanner_request_parameter_evidence",
            "tainted": bool(parameter.get("tainted", True)),
            "extraction_confidence": "declared",
        })
    return out


def _nonce_context(code: str) -> tuple[str | None, str | None]:
    check = re.search(
        r"\b(?:check_ajax_referer|check_admin_referer)\s*\(\s*"
        r"(['\"])([^'\"]+)\1\s*(?:,\s*(['\"])([^'\"]+)\3)?",
        code)
    if check:
        default = ("_ajax_nonce" if "check_ajax_referer" in check.group(0)
                   else "_wpnonce")
        return check.group(2), check.group(4) or default
    verify = re.search(
        r"\bwp_verify_nonce\s*\(\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*,\s*"
        r"(['\"])([^'\"]+)\2", code)
    if verify:
        variable, action = verify.group(1), verify.group(3)
        assignment = re.search(
            r"\$" + re.escape(variable) + r"\s*=\s*\$_(?:POST|GET|REQUEST)"
            r"\s*\[\s*(['\"])([^'\"]+)\1\s*\]", code)
        return action, assignment.group(2) if assignment else None
    return None, None


_KNOWN_SANITIZERS = {
    "intval", "absint", "floatval", "doubleval", "boolval", "sanitize_text_field",
    "sanitize_textarea_field", "sanitize_key", "sanitize_title", "sanitize_email",
    "sanitize_user", "sanitize_hex_color", "sanitize_html_class",
    "sanitize_file_name", "sanitize_url", "sanitize_textarea_field",
    "esc_url", "esc_url_raw", "esc_html", "esc_textarea", "esc_attr", "esc_sql",
    "wp_kses_post", "wp_kses_data", "wp_kses", "basename", "wp_basename",
    "md5", "sha1", "hash", "wp_hash", "abs", "round", "ceil", "floor",
    "number_format", "sanitize_post_field",
}


def _sanitizers_observed(code_slice: str, evidence: Mapping[str, Any]) -> list[str]:
    """Sanitizer calls visible in the transmitted slice + registered ones.

    Heuristic: the PHP engine applies sanitizers during taint tracking but
    does not emit the applied list per finding (except register_setting
    sanitizers), so names are recovered from the code slice the way
    _request_parameters already recovers sources. This is evidence, not a
    proof of neutralization for the sink's context.
    """
    names = set()
    for name in _KNOWN_SANITIZERS:
        if re.search(r"\b" + re.escape(name) + r"\s*\(", code_slice or ""):
            names.add(name)
    registered = evidence.get("registered_option_sanitizers") or []
    for item in registered:
        if isinstance(item, str) and item:
            names.add(item)
        elif isinstance(item, Mapping) and item.get("name"):
            names.add(str(item["name"]))
    return sorted(names)


def _source_profile(labels: list[str], entry_kind: str) -> tuple[str, str]:
    """(source_kind, dominant_type) from ALL taint labels, not just [0]."""
    lowered = [label.lower() for label in labels]
    if any(label.startswith("stored:") for label in lowered):
        return "stored", "stored"
    if any("php://input" in label for label in lowered):
        return ("rest_param" if entry_kind == "rest" else "php_input"), "php_input"
    if any(label.startswith("$request->") for label in lowered):
        return ("rest_param" if entry_kind == "rest" else "request_object"), "request"
    if any(label.startswith("shortcode") for label in lowered):
        return "shortcode_attr", "shortcode"
    if any(label.startswith("$_session") for label in lowered):
        return "session", "session"
    if labels:
        return ("rest_param" if entry_kind == "rest" else "superglobal"), labels[0]
    return ("rest_param" if entry_kind == "rest" else "superglobal"), "request"


_RANK_ACTOR = {0: "anonymous", 1: "subscriber", 2: "contributor", 3: "author",
               4: "editor", 5: "shop_manager", 6: "administrator"}


def findings_to_candidates(findings: Iterable[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Map scanner findings to EchoGraph candidate records.

    Returns (candidates, unknown_reasons). Every candidate is a static signal;
    none is verified.
    """
    candidates: list[dict[str, Any]] = []
    unknown: list[str] = []
    for index, raw in enumerate(findings or []):
        if not isinstance(raw, dict):
            unknown.append(f"finding[{index}] is not an object")
            continue
        entry = raw.get("entry")
        sink = raw.get("sink")
        if not isinstance(entry, dict) or not isinstance(sink, dict):
            unknown.append(f"finding[{index}] missing entry/sink")
            continue
        if not entry.get("kind") and not entry.get("hook") and not entry.get("id"):
            unknown.append(f"finding[{index}] entry lacks kind/hook/id")
            continue
        if not sink.get("name") and not sink.get("target"):
            unknown.append(f"finding[{index}] sink lacks name/target")
            continue
        plugin = str(raw.get("plugin_slug") or "")
        if not plugin:
            unknown.append(f"finding[{index}] missing plugin_slug")
            continue

        source_path = str(entry.get("file") or sink.get("file") or "")
        kind = str(entry.get("kind") or "direct")
        evidence = raw.get("evidence") or {}
        taint_labels = [str(x) for x in (evidence.get("taint_sources") or [])]
        source_kind, taint_type = _source_profile(taint_labels, kind)
        source = {"path": source_path, "kind": source_kind,
                  "type": taint_type, "labels": taint_labels}
        sink_target = str(sink.get("name") or "unknown_sink")
        sink_obj = {
            "target": sink_target,
            "site": str(sink.get("file") or source_path),
            "kind": str((raw.get("evidence") or {}).get("sink_kind") or sink_target),
        }
        if sink.get("arg") is not None:
            sink_obj["arg"] = int(sink["arg"])
        call_graph = raw.get("call_graph") or []
        static_path = [f"{node.get('file')}:{node.get('line')}:{node.get('function')}"
                       for node in call_graph if isinstance(node, dict)]
        code_slice = str(raw.get("code_slice") or "")
        parameters = _request_parameters(raw)
        nonce_action, nonce_parameter = _nonce_context(code_slice)
        literals = {}
        if nonce_action:
            literals["nonce_action"] = nonce_action
        option_match = re.search(
            r"\b(?:update_option|add_option)\s*\(\s*(['\"])([^'\"]+)\1",
            code_slice)
        if option_match:
            literals["option_name"] = option_match.group(2)
        _priv_key = str(raw.get("privilege") or "unknown").lower()
        _actor = PRIVILEGE_MAP.get(_priv_key)
        if _actor is None or _actor == "unknown":
            _rank = raw.get("privilege_rank")
            _actor = _RANK_ACTOR.get(int(_rank), _priv_key) if isinstance(_rank, int) else _priv_key
        candidate = {
            "candidate_id": _id(plugin, str(raw.get("plugin_version") or ""),
                                json.dumps(_entry(entry), sort_keys=True),
                                json.dumps(sink_obj, sort_keys=True)),
            "origin": "echograph_adapter",
            "plugin_slug": plugin,
            "plugin_version": str(raw.get("plugin_version") or ""),
            "source_sha256": str(raw.get("sha256") or ""),
            "actor": _actor,
            "vuln_class_hint": str(raw.get("category") or "unknown"),
            "entrypoint": _entry(entry),
            "source": source,
            "sink": sink_obj,
            "static_path": static_path,
            "sanitizers_observed": _sanitizers_observed(code_slice, evidence),
            "guards_observed": _guards(raw),
            "storage_container": "",
            "storage_chain": [],
            "parameters": parameters,
            "literals": literals,
            "static_confidence": float(raw.get("confidence") or 0.5),
            "novelty": 0.0,
            "evidence_refs": [f"scanner:{raw.get('id') or index}"],
            "scanner_title": str(raw.get("title") or ""),
            "scanner_cvss": float(raw.get("cvss_score") or 0.0),
            "scanner_cvss_score": float(raw.get("cvss_score") or 0.0),
            "scanner_cvss_vector": str(raw.get("cvss_vector") or ""),
            "scanner_severity": str(raw.get("severity") or ""),
            "scanner_bounty_tier": str(raw.get("bounty_tier") or raw.get("severity") or ""),
            "scanner_category": str(raw.get("category") or ""),
            "scanner_privilege_rank": raw.get("privilege_rank") if isinstance(raw.get("privilege_rank"), int) else None,
            "scanner_active_installs": raw.get("active_installs") if isinstance(raw.get("active_installs"), int) else 0,
            "scanner_taint_sources": taint_labels,
            "scanner_taint_contexts": [str(x) for x in (evidence.get("taint_contexts") or [])],
            "scanner_required_capability": str(evidence.get("required_capability") or ""),
            "scanner_stored": bool(evidence.get("stored")),
            "scanner_routing": dict(raw.get("routing") or {}),
            "scanner_code_slice": code_slice,
            "scanner_evidence": dict(raw.get("evidence") or {}),
        }
        if nonce_parameter:
            candidate["nonce_parameter"] = nonce_parameter
        candidate["source_evidence"] = extract_source_evidence(candidate)
        candidates.append(seal(candidate))

    # Deduplicate by candidate_id deterministically.
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for candidate in candidates:
        if candidate["candidate_id"] in seen:
            continue
        seen.add(candidate["candidate_id"])
        unique.append(candidate)
    return unique, unknown


def obligations_for_candidates(candidates: Sequence[Mapping[str, Any]]) -> list[ObligationSpec]:
    """Build candidate authorization obligations for scanner findings.

    These are candidate signals. Closure promotes them only with a matching
    isolated-lab receipt and binding.
    """
    specs: list[ObligationSpec] = []
    for candidate in candidates:
        entry = candidate.get("entrypoint") or {}
        actor = str(candidate.get("actor") or "unknown")
        sink = candidate.get("sink") or {}
        subject = (
            str(candidate.get("plugin_slug") or ""),
            str(candidate.get("plugin_version") or ""),
            json.dumps({"kind": entry.get("kind"), "id": entry.get("id")}, sort_keys=True),
            json.dumps({"path": candidate.get("source", {}).get("path", "")}, sort_keys=True),
            json.dumps({"target": sink.get("target", "")}, sort_keys=True),
        )
        spec = ObligationSpec(
            obligation_id=_id("obligation", *subject),
            kind="authorization",
            subject_refs=subject,
            requirement=(f"{actor} must be authorized for {sink.get('target')} at "
                         f"{entry.get('kind')}:{entry.get('id')}"),
            signal="scanner_finding",
            evidence_refs=tuple(dict.fromkeys(
                [str(r) for r in candidate.get("evidence_refs", [])]
                + [str(item.get("evidence_id")) for item in
                   candidate.get("source_evidence", [])
                   if isinstance(item, dict) and item.get("evidence_id")])),
        )
        specs.append(spec)
    return specs


def bindings_for_lab(lab_results: Iterable[Mapping[str, Any]],
                     candidates: Sequence[Mapping[str, Any]]) -> list[dict[str, str]]:
    """Bind lab results to scanner obligations by subject fingerprint.

    Returns [{"lab_id": ..., "obligation_id": ...}] for exact matches only.
    """
    specs = obligations_for_candidates(candidates)
    spec_by_subject = {tuple(s.subject_refs): s for s in specs}
    bindings: list[dict[str, str]] = []
    for result in lab_results or []:
        if not isinstance(result, dict):
            continue
        lab_id = str(result.get("lab_id") or result.get("id") or "")
        subject = (
            str(result.get("plugin_slug") or ""),
            str(result.get("plugin_version") or ""),
            json.dumps({"kind": (result.get("entrypoint") or {}).get("kind"),
                        "id": (result.get("entrypoint") or {}).get("id")}, sort_keys=True),
            json.dumps({"path": (result.get("source") or {}).get("path", "")}, sort_keys=True),
            json.dumps({"target": (result.get("sink") or {}).get("target", "")}, sort_keys=True),
        )
        spec = spec_by_subject.get(subject)
        if spec is not None and lab_id:
            bindings.append({"lab_id": lab_id, "obligation_id": spec.obligation_id})
    return bindings


def run_scanner_binary(binary: str | Path, manifest: str | Path,
                       out_path: str | Path) -> subprocess.CompletedProcess[str]:
    """Run the Go orchestrator binary to produce findings.ndjson."""
    return subprocess.run(
        [str(binary), "-manifest", str(manifest), "-out", str(out_path)],
        capture_output=True, text=True, check=False,
    )


def load_findings(path: str | Path) -> list[dict[str, Any]]:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    findings: list[dict[str, Any]] = []
    for line in text.splitlines():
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
