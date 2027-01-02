"""Route contracts + route-specific payloads for Cog7 deep probing.

Extracts, per registered handler (wp_ajax_/wp_ajax_nopriv_/admin_post_/
register_rest_route), the parameters the handler *actually reads*:
superglobals ($_POST/$_GET/$_REQUEST/$_FILES/$_COOKIE/$_SERVER),
REST accessors ($request->get_param/_json_params/_body_params/...),
including reads in helper methods reachable from the handler
(transitive, depth<=4, parent/trait methods included because every
class in the plugin is indexed by short method name).

Primary engine is the nikic/php-parser 5 bridge in
cog3_graph/php_bridge (real AST: assignments, calls, hooks,
inheritance); a regex/brace-match fallback covers files the bridge
cannot parse and environments without PHP. Sanitizer wrappers seen on
the assignment RHS (intval, sanitize_text_field, ...) are recorded
per parameter. Psalm/Semgrep taint findings from Cog4 still join
downstream via scanner_bridge; this module is the runtime contract.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Iterable

MAX_EXPAND_DEPTH = 4

SG_RE = re.compile(
    r"\$_(POST|GET|REQUEST|FILES|COOKIE|SERVER)\s*\[\s*['\"]([^'\"]+)['\"]\s*\]"
    r"(?:\s*\[\s*['\"]([^'\"]+)['\"]\s*\])?")
REST_READ_RE = re.compile(
    r"(?:->|\b)(get_param|get_json_params|get_body_params|get_query_params|"
    r"get_url_params|get_attributes|get_header)\s*\(\s*['\"]([^'\"]+)['\"]")
REQ_INDEX_RE = re.compile(
    r"\$(?:request|req|rest_request)\s*\[\s*['\"]([^'\"]+)['\"]\s*\]")
FUNC_RE = re.compile(
    r"(?:public|private|protected|static|final|abstract|\s)*function\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?::[^{;]+)?\{")
CALL_RE = re.compile(
    r"(?:\$[A-Za-z_][A-Za-z0-9_]*\s*(?:->|::)|[A-Za-z_][A-Za-z0-9_]*\s*::|(?<![\w$>:-]))"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\(")
CLASS_RE = re.compile(r"\bclass\s+([A-Za-z_][A-Za-z0-9_]*)")
CAN_RE = re.compile(r"current_user_can\s*\(\s*['\"]([^'\"]+)['\"]")
NONCE_RE = re.compile(
    r"(check_ajax_referer|check_admin_referer|wp_verify_nonce|wp_nonce_ays)\s*\(")
AJAX_HOOK_RE = re.compile(
    r"add_(?:action|filter)\s*\(\s*['\"]wp_ajax_(nopriv_)?([A-Za-z0-9_-]+)['\"]\s*,\s*([^)]*)\)", re.S)
ADMIN_POST_RE = re.compile(
    r"add_action\s*\(\s*['\"]admin_post_(nopriv_)?([A-Za-z0-9_-]+)['\"]\s*,\s*([^)]*)\)", re.S)
REST_ROUTE_RE = re.compile(r"register_rest_route\s*\(", re.S)
ROUTE_STR_RE = re.compile(r"['\"]([A-Za-z0-9_/-]+/?[A-Za-z0-9_/-]*)['\"]")
SINK_HINTS = {
    "sql": re.compile(r"->\s*(query|get_results|get_var|get_row|prepare)\s*\("),
    "option_write": re.compile(r"\b(update_option|add_option|update_site_option)\s*\("),
    "post_write": re.compile(r"\b(wp_insert_post|wp_update_post|wp_insert_comment|wp_update_user|wp_insert_user)\s*\("),
    "file_write": re.compile(r"\b(file_put_contents|fwrite|move_uploaded_file|wp_handle_upload)\s*\("),
    "file_read": re.compile(r"\b(include|require|include_once|require_once|file_get_contents|readfile)\b"),
    "remote": re.compile(r"\b(wp_remote_get|wp_remote_post|wp_remote_request|curl_exec|file_get_contents)\s*\("),
    "unserialize": re.compile(r"\b(unserialize|maybe_unserialize|eval|create_function)\s*\("),
    "extract": re.compile(r"\b(extraction|ZipArchive|extractTo|simplexml_load|XMLReader)\b|->\s*extractTo\s*\("),
    "mail": re.compile(r"\b(wp_mail|mail)\s*\("),
}
CAST_RE = re.compile(r"\(\s*(int|float|bool|array|string)\s*\)")
SANITIZER_FNS = (
    "intval", "absint", "floatval", "boolval", "sanitize_text_field",
    "sanitize_textarea_field", "sanitize_email", "esc_url_raw", "esc_url",
    "sanitize_file_name", "sanitize_title", "wp_unslash", "array_map",
)
_SKIP_CALLS = {"if", "foreach", "while", "switch", "catch", "isset", "empty",
               "array", "list", "echo", "print", "return", "throw"}


def _brace_body(text: str, open_idx: int) -> str:
    depth = 0
    for i in range(open_idx, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx:i + 1]
    return text[open_idx:]


def _reads_in(code: str) -> list[dict[str, Any]]:
    reads: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(source, name, nested=None, sanitizer=None, cast=None):
        key = (source, name, nested or "")
        if key in seen:
            return
        seen.add(key)
        reads.append({"source": source, "name": name, "nested": nested,
                      "sanitizer": sanitizer, "cast": cast})

    for m in SG_RE.finditer(code):
        src, name, nested = m.group(1), m.group(2), m.group(3)
        # Only the enclosing statement (back to the previous ";" or line
        # start) may donate a sanitizer: a sanitizer from the *previous*
        # statement must not bleed into this read.
        stmt_start = max(code.rfind(";", 0, m.start()), code.rfind("\n", 0, m.start()))
        window = code[stmt_start + 1:m.start()]
        san = next((s for s in SANITIZER_FNS if s + "(" in window), None)
        cast_m = CAST_RE.search(window)
        add(src, name, nested, san, cast_m.group(1) if cast_m else None)
    for m in REST_READ_RE.finditer(code):
        add("REST", m.group(2))
    for m in REQ_INDEX_RE.finditer(code):
        add("REST", m.group(1))
    return reads


def _callback_short(raw: str) -> str:
    """Reduce any WP callable spelling to a resolvable short name or C::m.

    Covers 'fn', 'Class::method', ['Class','method'], [$obj,'method'],
    function(...) closures (unresolvable -> ''), and invokables.
    """
    raw = (raw or "").strip()
    if not raw or raw.startswith("function") or raw.startswith("static function"):
        return ""
    parts = re.findall(r"'([^']+)'|\"([^\"]+)\"", raw)
    strs = [a or b for a, b in parts]
    if "->" in raw:
        tail = raw.split("->")[-1].strip()
        return re.sub(r"[^A-Za-z0-9_].*$", "", tail)
    if "::" in raw:
        left, _, right = raw.partition("::")
        cls = re.sub(r"[^A-Za-z0-9_\\].*$", "", left.strip(" '\"[{"))
        meth = re.sub(r"[^A-Za-z0-9_].*$", "", right.strip(" '\"])}"))
        return f"{cls.split(chr(92))[-1]}::{meth}" if meth else cls
    if strs:
        if len(strs) >= 2 and ("[" in raw or raw.count(",") >= 1):
            return f"{strs[0].split(chr(92))[-1]}::{strs[1]}"
        return strs[0].split(chr(92))[-1]
    if "[" in raw:  # [$obj, 'method'] without quotes on class part
        m = re.search(r",\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]", raw)
        return m.group(1) if m else ""
    return re.sub(r"[^A-Za-z0-9_\\].*$", "", raw.split("(")[0].strip(" '\"])}")).split(chr(92))[-1]


def _units_from_source(rel: str, code: str) -> dict[str, dict[str, Any]]:
    """short-name -> unit {file, reads, gates, calls, sinks, text_len}"""
    units: dict[str, dict[str, Any]] = {}
    classes = [m.group(1) for m in CLASS_RE.finditer(code)]

    def register(short: str, body: str):
        reads = _reads_in(body)
        calls = sorted({c.group(1) for c in CALL_RE.finditer(body)} - _SKIP_CALLS)
        gates = {"capability": sorted(set(CAN_RE.findall(body))),
                 "nonce": bool(NONCE_RE.search(body))}
        sinks = sorted(k for k, pat in SINK_HINTS.items() if pat.search(body))
        dynamic = bool(re.search(r"call_user_func\s*\(\s*\$|\$\w+\s*\(", body))
        unit = {"file": rel, "reads": reads, "calls": calls, "gates": gates,
                "sinks": sinks, "dynamic_callback": dynamic}
        units.setdefault(short, []).append(unit)

    for m in FUNC_RE.finditer(code):
        body = _brace_body(code, m.end() - 1)
        register(m.group(1), body)
        for cls in classes:
            units.setdefault(f"{cls}::{m.group(1)}", []).append(units[m.group(1)][-1])
    return units


def _expand(handler: str, units: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    reads: dict[tuple, dict[str, Any]] = {}
    gates = {"capability": set(), "nonce": False}
    sinks: set[str] = set()
    unresolved: list[str] = []
    seen_units: set[int] = set()
    frontier = [(handler, 0)]
    files: list[str] = []
    while frontier:
        name, depth = frontier.pop(0)
        cands = units.get(name) or units.get(name.split("::")[-1]) or []
        if not cands:
            if depth == 0:
                unresolved.append(f"handler_not_resolved:{name}")
            continue
        for unit in cands:
            if id(unit) in seen_units:
                continue
            seen_units.add(id(unit))
            files.append(unit["file"])
            for r in unit["reads"]:
                reads[(r["source"], r["name"], r.get("nested") or "")] = r
            gates["capability"].update(unit["gates"]["capability"])
            gates["nonce"] = gates["nonce"] or unit["gates"]["nonce"]
            sinks.update(unit["sinks"])
            if unit.get("dynamic_callback"):
                unresolved.append(f"dynamic_callback_in:{name}")
            if depth < MAX_EXPAND_DEPTH:
                for callee in unit["calls"]:
                    if callee in units and callee != name:
                        frontier.append((callee, depth + 1))
    return {"reads": sorted(reads.values(), key=lambda r: (r["source"], r["name"])),
            "capability": sorted(gates["capability"]), "nonce_gate": bool(gates["nonce"]),
            "sinks": sorted(sinks), "unresolved": sorted(set(unresolved)),
            "files": sorted(set(files))}


def _hooks_regex(code: str) -> list[dict[str, Any]]:
    hooks: list[dict[str, Any]] = []
    for m in AJAX_HOOK_RE.finditer(code):
        hooks.append({"entry_kind": "ajax_nopriv" if m.group(1) else "ajax",
                      "action": m.group(2), "callback_raw": m.group(3).strip()})
    for m in ADMIN_POST_RE.finditer(code):
        hooks.append({"entry_kind": "admin_post",
                      "action": m.group(2), "callback_raw": m.group(3).strip()})
    # register_rest_route('ns', '/route', args): callback/permission mined loosely.
    for m in REST_ROUTE_RE.finditer(code):
        seg = code[m.start():m.start() + 900]
        strs = ROUTE_STR_RE.findall(seg)
        route = "/".join(s.strip("/") for s in strs[:2]) if len(strs) >= 2 else (strs[0] if strs else "")
        cb = re.search(r"['\"]callback['\"]\s*=>\s*([^\n,\)]+)", seg)
        perm = re.search(r"['\"]permission_callback['\"]\s*=>\s*([^\n,\)\]]+)", seg)
        hooks.append({"entry_kind": "rest", "action": route.lstrip("/"),
                      "callback_raw": (cb.group(1).strip() if cb else ""),
                      "permission_callback": (perm.group(1).strip() if perm else None)})
    return hooks


def _run_php_bridge(php_bin: str, bridge: Path, files: Iterable[Path]) -> dict[str, Any]:
    """Per-file bridge run. Returns {file: parsed_json} for successes."""
    out: dict[str, Any] = {}
    if not bridge.is_file():
        return out
    for f in files:
        try:
            proc = subprocess.run([php_bin, str(bridge), str(f)],
                                  capture_output=True, text=True, timeout=60)
            if proc.returncode != 0 or not proc.stdout.strip():
                continue
            data = json.loads(proc.stdout)
            if isinstance(data, dict) and "error" not in data:
                out[str(f)] = data
        except Exception:
            continue
    return out


def extract_contracts(plugin_dir: str | Path, *, max_files: int = 400,
                      use_php_parser: bool = True, php_bin: str | None = None,
                      bridge: str | Path | None = None) -> list[dict[str, Any]]:
    """One contract per registered route: {entry_kind, action/route, handler,
    reads[], capability_gate[], nonce_gate, sinks[], unresolved[], engine}."""
    root = Path(plugin_dir)
    if not root.is_dir():
        return []
    php_files = sorted(root.rglob("*.php"))[:max_files]
    bridge_path = Path(bridge) if bridge else (
        Path(__file__).resolve().parent.parent / "cog3_graph" / "php_bridge" / "parse_plugin.php")
    php = php_bin or shutil.which("php")
    parsed: dict[str, dict[str, Any]] = {}
    if use_php_parser and php and bridge_path.is_file() and (
            bridge_path.parent / "vendor" / "autoload.php").is_file():
        parsed = _run_php_bridge(php, bridge_path, php_files)

    units: dict[str, list[dict[str, Any]]] = {}
    hooks: list[dict[str, Any]] = []
    engines: dict[str, str] = {}
    for f in php_files:
        try:
            code = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        try:
            rel = f.relative_to(root).as_posix()
        except ValueError:
            rel = f.name
        file_units = _units_from_source(rel, code)
        for k, v in file_units.items():
            units.setdefault(k, []).extend(v)
        file_hooks = _hooks_regex(code)
        engine = "regex"
        ast_hooks: list[dict[str, Any]] = []
        if str(f) in parsed:
            engine = "php-parser"
            # AST hooks win (exact callback/permission/inheritance).
            for h in parsed[str(f)].get("hooks") or []:
                api, name = str(h.get("api") or ""), str(h.get("hook_name") or "")
                cb = (h.get("callback") or {}).get("fqname") or (h.get("callback") or {}).get("raw") or ""
                if api == "register_rest_route":
                    ast_hooks.append({"entry_kind": "rest", "action": name.lstrip("/"),
                                       "callback_raw": cb,
                                       "permission_callback": h.get("permission_callback")})
                elif name.startswith("wp_ajax_nopriv_"):
                    ast_hooks.append({"entry_kind": "ajax_nopriv",
                                       "action": name[len("wp_ajax_nopriv_"):], "callback_raw": cb})
                elif name.startswith("wp_ajax_"):
                    ast_hooks.append({"entry_kind": "ajax",
                                       "action": name[len("wp_ajax_"):], "callback_raw": cb})
                elif name.startswith("admin_post_nopriv_"):
                    ast_hooks.append({"entry_kind": "admin_post",
                                       "action": name[len("admin_post_nopriv_"):], "callback_raw": cb})
                elif name.startswith("admin_post_"):
                    ast_hooks.append({"entry_kind": "admin_post",
                                       "action": name[len("admin_post_"):], "callback_raw": cb})
            # AST assignments expose reads the regex may miss (concatenated keys
            # aside): merge RHS reads into the units of that symbol.
            for sym in parsed[str(f)].get("symbols") or []:
                short = str(sym.get("fqname") or "").split("\\")[-1]
                extra: list[dict[str, Any]] = []
                for a in sym.get("assignments") or []:
                    rhs = str(a.get("rhs") or "")
                    for r in _reads_in(rhs):
                        if not r.get("sanitizer") and a.get("sanitizer"):
                            r["sanitizer"] = a.get("sanitizer")
                        if a.get("is_sanitized") and not r.get("sanitizer"):
                            r["sanitizer"] = a.get("sanitizer")
                        extra.append(r)
                for call in parsed[str(f)].get("calls") or []:
                    caller_short = str(call.get("caller") or "").split("\\")[-1]
                    if caller_short.split("::")[-1] != short.split("::")[-1]:
                        continue
                    rc = str(call.get("raw_callee") or "")
                    if "get_param" in rc or "get_json_params" in rc:
                        for arg in call.get("arguments") or []:
                            lit = str(arg).strip(" '\x22")
                            if lit and lit != str(arg).strip(" '\x22") + "x":
                                extra.append({"source": "REST", "name": lit,
                                              "nested": None, "sanitizer": None, "cast": None})
                if extra and short in units:
                    have = {(r["source"], r["name"], r.get("nested") or "") for r in units[short][-1]["reads"]}
                    for r in extra:
                        if (r["source"], r["name"], r.get("nested") or "") not in have:
                            units[short][-1]["reads"].append(r)
            if ast_hooks:
                covered = {h["entry_kind"] for h in ast_hooks}
                file_hooks = [
                    h
                    for h in file_hooks
                    if h["entry_kind"] in ("rest",) and "rest" not in covered
                ] + ast_hooks
        engines[rel] = engine
        hooks.extend(file_hooks)

    contracts: list[dict[str, Any]] = []
    seen_routes: set[tuple[str, str]] = set()
    for h in hooks:
        key = (h["entry_kind"], h["action"])
        if not h["action"] or key in seen_routes:
            continue
        seen_routes.add(key)
        handler = _callback_short(h.get("callback_raw") or "")
        expanded = _expand(handler, units) if handler else {
            "reads": [], "capability": [], "nonce_gate": False, "sinks": [],
            "unresolved": ["no_callback"], "files": []}
        engines_used = sorted({engines.get(f, "regex") for f in expanded["files"]}) or ["regex"]
        contracts.append({
            "entry_kind": h["entry_kind"],
            "action": h["action"],
            "route": h["action"] if h["entry_kind"] == "rest" else None,
            "handler": handler,
            "reads": expanded["reads"],
            "capability_gate": expanded["capability"],
            "nonce_gate": expanded["nonce_gate"],
            "permission_callback": h.get("permission_callback"),
            "sinks": expanded["sinks"],
            "unresolved": expanded["unresolved"],
            "reachable_files": expanded["files"],
            "engine": "+".join(engines_used),
        })
    contracts.sort(key=lambda c: (c["entry_kind"], c["action"]))
    return contracts


# ---------------------------------------------------------------- payloads

def _is_nonce_param(name: str) -> bool:
    n = name.lower()
    return ("nonce" in n or n in ("_wpnonce", "security", "_ajax_nonce", "token")
            or n.endswith("_nonce"))


def _baseline_value(read: dict[str, Any], token: str) -> Any:
    name = str(read.get("name") or "")
    ln = name.lower()
    if read.get("source") == "FILES":
        return {"__file__": "probe.txt", "content": f"probe {token}", "content_type": "text/plain"}
    if read.get("nested"):
        return {read["nested"]: f"probe-{token}"}
    if read.get("cast") == "int" or read.get("sanitizer") in ("intval", "absint"):
        return "1"
    if read.get("cast") == "float" or read.get("sanitizer") == "floatval":
        return "1.5"
    if "email" in ln:
        return f"probe-{token}@example.invalid"
    if ln.startswith(("url", "URI".lower())) or ln in ("link", "callback", "webhook", "endpoint"):
        return "https://example.invalid/probe"
    if "price" in ln or "amount" in ln or "total" in ln:
        return "10.00"
    if "date" in ln:
        return "2026-01-01"
    if ln.endswith(("_id", "id")) or ln in ("user_id", "post_id", "order_id", "product_id"):
        return "1"
    if _is_nonce_param(name):
        return "__NONCE__"  # filled from harvested nonce at runtime
    if any(k in ln for k in ("sig", "hmac", "hash", "secret")) and "token" not in ln:
        return "0" * 32
    return f"probe-{token}"


def baseline_params(contract: Mapping_, token: str) -> dict[str, Any]:
    params: dict[str, Any] = {}
    for read in contract.get("reads") or []:
        params[str(read["name"])] = _baseline_value(read, token)
    if contract.get("entry_kind") in ("ajax", "ajax_nopriv"):
        params["action"] = contract["action"]
    return params
Mapping_ = dict


def _with_extra(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    out.update(extra)
    return out


def build_variants(contract: dict[str, Any], token: str, *, max_variants: int = 28,
                   include_race: bool = False) -> list[dict[str, Any]]:
    """Valid-looking baseline + per-parameter attack variants.

    Every variant is a *complete* request built from the handler's real
    reads (no guessed field names). SSRF values contain a literal
    {CALLBACK} placeholder the runner replaces with its live callback URL.
    """
    base = baseline_params(contract, token)
    variants: list[dict[str, Any]] = [{"kind": "baseline", "params": dict(base)}]
    sinks = set(contract.get("sinks") or [])
    reads = [r for r in (contract.get("reads") or []) if not _is_nonce_param(str(r.get("name") or ""))]
    canary = f'{token}"><svg onload="window.__eg_xss=1">'

    def push(kind, params, param=""):
        if len(variants) < max_variants:
            variants.append({"kind": kind, "params": params, "param": param})

    for read in reads:
        name = str(read["name"])
        ln = name.lower()
        if read.get("source") == "FILES":
            # File slots only get upload-shaped variants (below), never
            # string payloads spliced into the filename/content fields.
            push("upload_zip_traversal", _with_extra(base, {name: {"__zip__": {f"../evil-{token}.php": "<?php probe",
                                                                               "probe.txt": "ok"}}}), name)
            push("upload_xxe_xml", _with_extra(base, {name: {"__file__": f"probe-{token}.xml",
                "content": '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>',
                "content_type": "text/xml"}}), name)
            push("upload_serialized", _with_extra(base, {name: {"__file__": f"probe-{token}.txt",
                "content": 'O:8:"stdClass":0:{}', "content_type": "text/plain"}}), name)
            continue
        is_id = ln.endswith("_id") or ln == "id" or "user" in ln and "id" in ln
        if is_id:
            push("idor_other_id", _with_extra(base, {name: "2"}), name)
            push("idor_zero", _with_extra(base, {name: "0"}), name)
        if "sql" in sinks or any(k in ln for k in ("search", "query", "filter", "order", "name", "title", "keyword")):
            push("sqli_boolean_true", _with_extra(base, {name: f"{token}' AND '1'='1"}), name)
            push("sqli_boolean_false", _with_extra(base, {name: f"{token}' AND '1'='2"}), name)
            push("sqli_error", _with_extra(base, {name: f"{token}'"}), name)
            if "sql" in sinks:
                push("sqli_time", _with_extra(base, {name: f"{token}' AND SLEEP(4)-- -"}), name)
        if read.get("source") != "FILES":
            push("xss_reflected", _with_extra(base, {name: canary}), name)
        if "remote" in sinks or ln in ("url", "callback", "webhook", "endpoint", "link") or "url" in ln:
            push("ssrf_callback", _with_extra(base, {name: "{CALLBACK}"}), name)
        if any(k in ln for k in ("file", "path", "dir", "include", "template", "page")):
            push("path_traversal", _with_extra(base, {name: f"../../{token}.txt"}), name)
        if any(k in ln for k in ("price", "amount", "total", "discount", "coupon", "fee")):
            push("business_logic_negative_amount", _with_extra(base, {name: "-1"}), name)
            push("business_logic_zero_amount", _with_extra(base, {name: "0"}), name)
        if any(k in ln for k in ("quantity", "qty", "stock", "count")):
            push("business_logic_negative_qty", _with_extra(base, {name: "-5"}), name)
    # Mass-assignment / privilege escalation: extra privileged fields on
    # user/profile/option-shaped handlers.
    if sinks & {"post_write", "option_write", "sql"} or any(
            "sql" in s for s in (contract.get("handler") or "").lower().split(",") or []):
        push("mass_assignment_role", _with_extra(base, {
            "role": "administrator", "user_role": "administrator",
            "is_admin": "1", "capabilities[administrator]": "1"}))
    if any("status" in str(r.get("name") or "").lower() for r in reads):
        sname = next(str(r["name"]) for r in reads if "status" in str(r["name"]).lower())
        push("workflow_status_bypass", _with_extra(base, {sname: "approved"}))
    if include_race:
        variants.append({"kind": "race_burst", "params": dict(base), "param": "", "burst": 5})
    return variants


def plugin_dependencies(plugin_dir: str | Path) -> dict[str, Any]:
    """Header-declared + code-cued hard dependencies (WooCommerce etc.)."""
    root = Path(plugin_dir)
    headers: dict[str, Any] = {"requires_plugins": [], "requires_at_least": None}
    text_cues: set[str] = set()
    cues = {"woocommerce": [r"class_exists\s*\(\s*['\"]WooCommerce", r"\bWC\s*\("],
            "elementor": [r"Elementor\\Plugin"], "buddypress": [r"\bbp_\w+\s*\("],
            "learnpress": [r"\bLP_\w+"], "edd": [r"\bedd_\w+\s*\("]}
    count = 0
    for f in sorted(root.rglob("*.php"))[:400]:
        try:
            head = f.read_text(encoding="utf-8", errors="replace")[:8192]
        except OSError:
            continue
        count += 1
        m = re.search(r"Requires Plugins:\s*([^\n\r*]+)", head)
        if m:
            headers["requires_plugins"] = [p.strip() for p in m.group(1).split(",") if p.strip()]
        m = re.search(r"Requires at least:\s*([0-9.]+)", head)
        if m:
            headers["requires_at_least"] = m.group(1)
        full = head
        for dep, pats in cues.items():
            if any(re.search(p, full) for p in pats):
                text_cues.add(dep)
    headers["code_cues"] = sorted(text_cues)
    headers["hard_dependencies"] = sorted(set(headers["requires_plugins"]) | text_cues)
    return headers