"""Static candidate adapter: options sink family (Phase 10).

Scans in-scope plugin zips for reachable update_option-family
sinks and emits normalized candidates (candidate.schema.json)
for the scope gate and hypothesis compiler.

This is deliberately a recall adapter, not a proof. It resolves
ajax / admin_post / REST registrations to handler bodies across
files, expands one level of helper calls, tracks request taint
through assignments and foreach, and records guards observed
before the sink. Dominance is heuristic: a capability or nonce
check inside an if condition, or a check_*_referer call (which
dies on failure), counts as dominating; a bare assignment does
not. EchoGraph still has to prove reach, control, and effect.
"""
from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path
from typing import Any

from ..events import StageTimer
from ..models import normalize_plugin_slug

from policies.constants import OPTION_SINKS
from policies.constants import CANDIDATES_SANITIZERS as SANITIZERS
from .textutil import (
    _array_value, _class_ranges, _resolve_string_expr, _split_top,
    _strip_comment_repl, extract_entrypoints, extract_functions,
    line_of, match_delim, parse_callback, split_args,
    string_literal, strip_comments,
)
from .taint import (
    TERMINATOR_RE, _assignments, _source_of, _strip_outer_parens,
    classify_name_control, compute_taint,
)
from .guards import (
    GUARD_NAME_RE, _LOW_ROLES, _capability_detail, _dedupe_guards,
    _else_block, _guard_dominates, _guard_helper_guards,
    _if_blocks, _implies_false, _implies_true, _permission_guards,
    _resolve_bodies, guards_before,
)
from .proofs import (
    _CREDENTIAL_RE, _FRONTEND_HOOKS, _LOW_CAPS_157, _MENU_CALLBACK_INDEX,
    _MENU_CAP_INDEX,
    _atom_variants, _body_guard_guarantee, _cache_return_proven,
    _call_bindings, _call_span, _class_descendants,
    _dead_offset, _die_short_circuit, _enclosing_apply_filters,
    _enclosing_conds, _expr_truth, _is_error_return,
    _known_truth, _nested_function_spans, _nonce_action_detail,
    _norm_expr, _parse_call_expr, _property_class_from_functions,
    _return_exprs, _strip_casts, _unconditional_before,
)
from .filters import (
    _FILTER_REGISTRY_CACHE, _callback_return_values,
    _class_ancestors, _class_hierarchy, _filter_callback_literals,
    _filter_override_true, _filter_registrations,
    _filter_registry_for_texts, _matching_filters,
    _normalize_callback_ref, _patterns_can_match,
    _property_class_hints, _strip_apply_filter_tags, _tag_pattern,
)
from .tokens import (
    _expr_nonempty_proof, _last_assignment, _nonempty_when_false,
    _nonempty_when_true, _predicate_exprs, _provided_token,
    _secret_nonempty_proof, _secret_token,
    _token_guard_from_component, _token_guards_before,
    _token_guards_from_predicate, _token_guards_in_body,
    _unwrap_token_expr,
)
from .mint import (
    _MINT_SITE_CACHE, _NONCE_MINT_PATTERNS, _call_args_at,
    _classify_closure_hook_site, _classify_factory_sites,
    _classify_mint_function, _classify_registration,
    _classify_template_mint, _combine_mint_results,
    _is_core_nonce_action, _mint_domain_excludes,
    _mint_sites_by_file, _nonce_exposure, _param_literal_domain,
    _registration_index, _site_above_low_caps,
    CORE_NONCE_ACTIONS, CORE_NONCE_PREFIXES,
)
from .registration import (
    _CALL_SITE_CACHE, _ENCLOSING_INDEX_CACHE, _REG_ADMIN_CAPS,
    _REG_DEPTH_TOKEN_RE, _REG_NON_GATE_CONSTS, _REG_TERMINATOR_RE,
    _call_site_cache, _functions_by_file, _reg_block_terminates,
    _reg_call_sites, _reg_call_sites_uncached, _reg_constant_caps,
    _reg_depth, _reg_direct_caps, _reg_enclosing,
    _reg_expr_implied_caps, _reg_expr_never_true,
    _reg_function_entry_guards, _reg_gates_at_site,
    _reg_negated_implied_caps, _reg_split_bool,
    _reg_user_is_current, _registration_guards,
)
SOURCE_RE = re.compile(
    r"\$_(POST|GET|REQUEST|COOKIE|FILES)\s*"
    r"(?:\[\s*['\"]([^'\"]+)['\"]\s*\])?")
REST_SOURCE_RE = re.compile(
    r"->\s*(get_param|get_json_params|get_body_params|"
    r"get_params)\s*\(\s*(?:['\"]([^'\"]+)['\"])?")
INPUT_RE = re.compile(r"php://input")
SKIP_DIRS = ("/vendor/", "/node_modules/", "/tests/",
             "/test/", "/languages/")
MAX_PHP_BYTES = 2_000_000








def _symbol_table(files: dict[str, str]) -> dict:
    """Plugin-wide constants and property defaults, only
    when unambiguous, plus class-scoped constants so two
    classes defining CAP_MANAGE differently do not poison
    each other."""
    constants: dict[str, set] = {}
    properties: dict[str, set] = {}
    by_class: dict[tuple, set] = {}
    for raw in files.values():
        text = strip_comments(raw)
        classes = _class_ranges(text)

        def owner(pos):
            found = None
            for start, stop, name in classes:
                if start < pos < stop:
                    found = name
            return found

        for match in re.finditer(
                r"const\s+([A-Z][A-Z0-9_]*)\s*=\s*"
                r"(['\"])(.*?)\2\s*;", text):
            constants.setdefault(match.group(1), set()).add(
                match.group(3))
            cls = owner(match.start())
            if cls:
                by_class.setdefault(
                    (cls, match.group(1)), set()).add(
                        match.group(3))
        for match in re.finditer(
                r"define\s*\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]"
                r"\s*,\s*(['\"])(.*?)\2\s*\)", text):
            constants.setdefault(match.group(1), set()).add(
                match.group(3))
        for match in re.finditer(
                r"(?:protected|private|public|var)\s+"
                r"\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
                r"(['\"])(.*?)\2\s*;", text):
            properties.setdefault(match.group(1), set()).add(
                match.group(3))
    unique = lambda table: {k: next(iter(v)) for k, v in
                            table.items() if len(v) == 1}
    return {"constants": unique(constants),
            "properties": unique(properties),
            "constants_by_class": unique(by_class)}


def _resolve_option_name(name_expr: str, body: str, text: str,
                         offset: int,
                         symbols: dict | None,
                         filter_registry: list | None = None,
                         functions: dict | None = None,
                         file: str | None = None,
                         hierarchy: dict | None = None
                         ) -> str | None:
    filt = _parse_call_expr(name_expr)
    if filt and filt[0] == "apply_filters" and \
            len(filt[1]) >= 2:
        if not _matching_filters(filter_registry, filt[1][0],
                                 symbols):
            return _resolve_option_name(
                filt[1][1], body, text, offset, symbols,
                filter_registry, functions, file, hierarchy)
        literals = _filter_callback_literals(
            filter_registry, filt[1][0], functions or {},
            symbols, hierarchy)
        default = string_literal(_strip_casts(filt[1][1]))
        if literals is not None and default is not None and \
                len(literals | {default}) == 1:
            return default
        return None
    literal = _resolve_string_expr(name_expr, text)
    if literal is not None:
        return literal
    var = re.fullmatch(r"\$([A-Za-z_][A-Za-z0-9_]*)",
                       name_expr.strip())
    if var:
        prior = [item for item in _assignments(body)
                 if item["var"] == var.group(1)
                 and item["offset"] < offset]
        if prior:
            return string_literal(prior[-1]["expr"])
        return None
    if symbols:
        prop = re.fullmatch(r"\$this->([A-Za-z_][A-Za-z0-9_]*)",
                            name_expr.strip())
        if prop:
            return symbols["properties"].get(prop.group(1))
        const = re.fullmatch(
            r"(?:[A-Za-z_][A-Za-z0-9_\\]*::)?"
            r"([A-Z][A-Z0-9_]*)", name_expr.strip())
        if const:
            return symbols["constants"].get(const.group(1))
    return None


def analyze_body(body: str, file: str, text: str,
                 body_offset: int,
                 initial_taint: dict[str, str] | None = None,
                 functions: dict | None = None,
                 symbols: dict | None = None,
                 class_hint: str | None = None,
                 filter_registry: list | None = None,
                 hierarchy: dict | None = None,
                 context: str | None = None
                 ) -> list[dict]:
    """Option sink findings in one handler/helper body."""
    tainted = compute_taint(body, initial_taint)
    has_source = bool(SOURCE_RE.search(body)
                      or REST_SOURCE_RE.search(body)
                      or INPUT_RE.search(body) or initial_taint)
    if not has_source:
        return []
    findings = []
    pattern = re.compile(r"\b(%s)\s*\(" % "|".join(OPTION_SINKS))
    for match in pattern.finditer(body):
        paren = match.end() - 1
        end = match_delim(body, paren, "(", ")")
        if end == -1:
            continue
        args = split_args(body[paren + 1:end - 1])
        if len(args) < 2:
            continue
        name_expr, value_expr = args[0], args[1]
        name_source = _source_of(name_expr, tainted)
        value_source = _source_of(value_expr, tainted)
        option_name = _resolve_option_name(
            name_expr, body, text, match.start(), symbols,
            filter_registry, functions, file, hierarchy)
        name_control = None
        if name_source:
            sink_arg, source_path = 0, name_source
            name_control = classify_name_control(
                name_expr, body, tainted, match.start(),
                functions=functions,
                filter_registry=filter_registry, file=file,
                hierarchy=hierarchy, class_hint=class_hint)
            confidence = {"full": 0.85, "unknown": 0.6,
                          "prefixed": 0.55, "suffixed": 0.55,
                          "embedded": 0.55,
                          "allowlisted": 0.35,
                          "constrained": 0.35}.get(
                              name_control["kind"], 0.5)
        elif value_source:
            sink_arg, source_path = 1, value_source
            confidence = 0.8 if option_name else 0.65
            probe = classify_name_control(
                name_expr, body, tainted, match.start(),
                functions=functions,
                filter_registry=filter_registry, file=file,
                hierarchy=hierarchy, class_hint=class_hint)
            if probe["kind"] == "allowlisted":
                name_control = probe
        else:
            sink_arg = None
            source_path = next(iter(tainted.values()), "request")
            confidence = 0.4
            probe = classify_name_control(
                name_expr, body, tainted, match.start(),
                functions=functions,
                filter_registry=filter_registry, file=file,
                hierarchy=hierarchy, class_hint=class_hint)
            if probe["kind"] == "allowlisted":
                name_control = probe
        sanitizers = [fn for fn in SANITIZERS
                      if re.search(r"\b%s\s*\(" % fn, body)]
        findings.append({
            "sink_target": match.group(1),
            "site": "%s:%d" % (file, line_of(
                text, body_offset + match.start())),
            "sink_arg": sink_arg,
            "option_name": option_name,
            "source_path": source_path,
            "confidence": confidence,
            "name_control": name_control,
            "guards": _dedupe_guards(
                guards_before(body, match.start(), symbols,
                              functions, class_hint,
                              filter_registry, hierarchy)
                + _guard_helper_guards(
                    body, match.start(), functions, file,
                    symbols, class_hint, filter_registry,
                    hierarchy, context=context)),
            "sanitizers": sanitizers,
            "name_expr": name_expr[:120],
            "value_expr": value_expr[:120],
        })
    return findings


# ----------------------------------------------------------------
# Plugin scan
# ----------------------------------------------------------------

def slug_version_from_filename(filename: str,
                               installs: dict) -> tuple[str, str]:
    stem = Path(filename).name
    if stem.endswith(".zip"):
        stem = stem[:-4]
    normalized = {}
    for raw_slug, value in installs.items():
        try:
            slug = normalize_plugin_slug(raw_slug)
        except ValueError:
            continue
        normalized[slug] = value
    stem_lower = stem.lower()
    for slug in sorted(normalized, key=len, reverse=True):
        if stem_lower == slug:
            return slug, "unknown"
        if stem_lower.startswith(slug + "."):
            return slug, stem[len(slug) + 1:]
        if stem_lower.startswith(slug + "-"):
            tail = stem[len(slug) + 1:]
            if re.match(r"^\d", tail):
                return slug, tail
    return stem, "unknown"

















def scan_plugin(slug: str, version: str, files: dict[str, str],
                active_installs: int | None = None,
                timer: StageTimer | None = None) -> dict:
    timer = timer or StageTimer(enabled=False)
    functions: dict[str, list[dict]] = {}
    entries: list[dict] = []
    texts: dict[str, str] = {}
    with timer.time_stage("tokenize"):
        for path, raw in files.items():
            text = strip_comments(raw)
            texts[path] = text
            for fn in extract_functions(path, text):
                functions.setdefault(fn["name"], []).append(fn)
            entries.extend(extract_entrypoints(path, text))

    with timer.time_stage("index"):
        symbols = _symbol_table(files)
        hierarchy = _class_hierarchy(texts)
        property_classes = _property_class_hints(texts)
        filter_registry = _filter_registrations(
            texts, functions, hierarchy, property_classes)
        registration_index = _registration_index(
            texts, functions, hierarchy, property_classes)
    nonce_exposure_cache = {}
    candidates = []
    resolved = 0
    import time as _time
    _candidates_started = _time.perf_counter()
    for entry in entries:
        enclosing = _reg_enclosing(
            functions, entry["file"], entry.get("offset") or 0)
        registration_class = enclosing.get("class") \
            if enclosing else None
        entry = dict(entry)
        entry["callback"] = _normalize_callback_ref(
            entry["callback"], registration_class, hierarchy,
            property_classes)
        if entry.get("permission_callback_ref"):
            entry["permission_callback_ref"] = \
                _normalize_callback_ref(
                    entry["permission_callback_ref"],
                    registration_class, hierarchy,
                    property_classes)
        callback = entry["callback"]
        bodies: list[dict] = []
        if callback.get("closure_body") is not None:
            bodies.append({
                "name": "closure", "params": callback["params"],
                "body": callback["closure_body"],
                "body_offset": 0, "file": entry["file"],
                "text": strip_comments(files[entry["file"]])})
        elif callback.get("name"):
            bodies = _resolve_bodies(
                callback, functions, entry["file"],
                hierarchy=hierarchy)
        if bodies:
            resolved += 1
        perm_guards, perm_actor, perm_unresolved = \
            _permission_guards(
                entry, functions, symbols, texts,
                filter_registry, hierarchy)
        entry["permission_guards"] = perm_guards
        entry["permission_unresolved"] = perm_unresolved
        with timer.time_stage("guard_dominance"):
            reg_guards = _registration_guards(
                entry, functions, texts, symbols)
        entry["registration_guards"] = reg_guards
        if reg_guards:
            entry["registration_gate"] = reg_guards[0]
        if perm_actor:
            entry["actor"] = perm_actor
        for handler in bodies:
            findings = analyze_body(
                handler["body"], handler["file"],
                handler["text"], handler["body_offset"],
                functions=functions, symbols=symbols,
                class_hint=handler.get("class"),
                filter_registry=filter_registry,
                hierarchy=hierarchy, context=entry.get("kind"))
            findings.extend(_helper_findings(
                handler, functions, symbols,
                filter_registry, hierarchy,
                context=entry.get("kind")))
            for finding in findings:
                for guard in list(
                        entry.get("permission_guards") or []) + \
                        list(entry.get(
                            "registration_guards") or []) + \
                        list(finding["guards"]):
                    if guard["kind"] != "nonce":
                        continue
                    action = guard["detail"]
                    cache_key = (action, bool(guard.get("dynamic_action")))
                    if cache_key not in nonce_exposure_cache:
                        with timer.time_stage("guard_dominance"):
                            exposure = _nonce_exposure(
                                action, texts, functions, symbols,
                                filter_registry, hierarchy,
                                registration_index)
                        if guard.get("dynamic_action") and \
                                exposure["exposure"] == "unminted":
                            exposure["exposure"] = "unknown"
                        nonce_exposure_cache[cache_key] = exposure
                    guard.update(nonce_exposure_cache[cache_key])
                candidates.append(_candidate(
                    slug, version, active_installs, entry,
                    handler, finding))
    timer.record("candidates", _time.perf_counter() - _candidates_started)
    deduped = {c["candidate_id"]: c for c in candidates}
    return {
        "candidates": sorted(
            deduped.values(),
            key=lambda c: -c["static_confidence"]),
        "entrypoints": len(entries),
        "handlers_resolved": resolved,
    }


def _helper_findings(handler: dict,
                     functions: dict[str, list[dict]],
                     symbols: dict | None = None,
                     filter_registry: list | None = None,
                     hierarchy: dict | None = None,
                     context: str | None = None
                     ) -> list[dict]:
    """One level: handler calls helper(tainted) and helper
    sinks, or handler dispatches to a method that reads its
    own request source and sinks (background-process
    maybe_handle() -> $this->handle()). Method dispatch
    resolves through the handler class family, so an abstract
    handle() resolves to subclass overrides."""
    body = handler["body"]
    tainted = compute_taint(body)
    findings = []
    pattern = re.compile(
        r"(?:(\$this(?:->[A-Za-z_]\w*)?|"
        r"[A-Za-z_][A-Za-z0-9_\\]*)\s*(?:->|::)|"
        r"(?<![\w$>:-]))([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    for match in pattern.finditer(body):
        prefix = match.group(1) or ""
        name = match.group(2)
        if name in OPTION_SINKS or name not in functions:
            continue
        paren = match.end() - 1
        end = match_delim(body, paren, "(", ")")
        if end == -1:
            continue
        cls = prefix.split("\\")[-1]
        if prefix.startswith("$this->"):
            cls = _property_class_from_functions(
                functions, prefix.split("->")[-1],
                handler.get("class"), hierarchy) or ""
            if not cls:
                continue
        elif prefix == "$this" or cls in ("self", "static",
                                          "parent"):
            cls = handler.get("class") or ""
        elif not prefix:
            cls = ""
        options = list(functions[name])
        if cls:
            allowed = {cls} | set(
                _class_ancestors(hierarchy, cls)) | set(
                _class_descendants(hierarchy, cls))
            narrowed = [f for f in options
                        if f.get("class") in allowed]
            if narrowed:
                options = narrowed
            elif prefix:
                continue
            options = options[:4]
        else:
            options = options[:2]
        call_args = split_args(body[paren + 1:end - 1])
        for helper in options:
            if helper is handler:
                continue
            initial = {}
            for param, arg in zip(helper["params"], call_args):
                source = _source_of(arg, tainted)
                if source:
                    initial[param] = source
            helper_has_source = bool(
                SOURCE_RE.search(helper["body"])
                or REST_SOURCE_RE.search(helper["body"])
                or INPUT_RE.search(helper["body"]))
            if not initial and not helper_has_source:
                continue
            for finding in analyze_body(
                    helper["body"], helper["file"],
                    helper["text"], helper["body_offset"],
                    initial_taint=initial,
                    functions=functions, symbols=symbols,
                    class_hint=helper.get("class"),
                    filter_registry=filter_registry,
                    hierarchy=hierarchy, context=context):
                finding["via_helper"] = name
                finding["guards"] = _dedupe_guards(
                    guards_before(
                        body, match.start(), symbols,
                        functions, handler.get("class"),
                        filter_registry, hierarchy)
                    + _guard_helper_guards(
                        body, match.start(), functions,
                        handler["file"], symbols,
                        handler.get("class"),
                        filter_registry, hierarchy)
                    + finding["guards"])
                findings.append(finding)
    return findings


def _candidate(slug, version, installs, entry, handler,
               finding) -> dict:
    sink = {"target": finding["sink_target"],
            "site": finding["site"],
            "context_hint": "option_name"
            if finding["sink_arg"] == 0 else "option_value"}
    if finding["sink_arg"] is not None:
        sink["arg"] = finding["sink_arg"]
    literals = {}
    if finding["option_name"]:
        literals["option_name"] = finding["option_name"]
    literals["name_expr"] = finding["name_expr"]
    literals["value_expr"] = finding["value_expr"]
    guards = _dedupe_guards(
        list(entry.get("registration_guards") or [])
        + list(entry.get("permission_guards") or [])
        + list(finding["guards"]))
    for guard in guards:
        if guard["kind"] == "nonce":
            literals["nonce_action"] = guard["detail"]
    key = "|".join([slug, entry["id"], finding["site"],
                    str(finding["sink_arg"])])
    candidate = {
        "candidate_id": "cand-" + hashlib.sha256(
            key.encode()).hexdigest()[:16],
        "origin": "echograph_adapter",
        "plugin_slug": slug,
        "plugin_version": version,
        "actor": entry["actor"],
        "vuln_class_hint": "arbitrary_options_update",
        "entrypoint": {
            "kind": entry["kind"], "id": entry["id"],
            "callback": handler["name"],
            "callback_state": "resolved",
        },
        "source": {"kind": "rest_param"
                   if entry["kind"] == "rest" else "superglobal",
                   "path": finding["source_path"],
                   "type": "string"},
        "sink": sink,
        "static_path": ["request:" + finding["source_path"]]
                       + (["helper:" + finding["via_helper"]]
                          if finding.get("via_helper") else [])
                       + [finding["sink_target"]],
        "sanitizers_observed": finding["sanitizers"],
        "guards_observed": guards,
        "literals": literals,
        "parameters": [{"name": finding["source_path"],
                        "required": True, "type": "string"}],
        "static_confidence": finding["confidence"],
        "evidence_refs": [finding["site"],
                          "%s:%d" % (entry["file"],
                                     entry["line"])],
        "active_installs": installs,
    }
    if finding.get("name_control"):
        candidate["name_control"] = finding["name_control"]
    if entry.get("permission_callback"):
        candidate["entrypoint"]["permission_callback"] = \
            entry["permission_callback"]
    if entry.get("registration_gate"):
        candidate["entrypoint"]["registration_gate"] = \
            entry["registration_gate"]
    if entry.get("permission_unresolved"):
        candidate["entrypoint"]["permission_unresolved"] = True
        candidate["static_confidence"] = round(
            candidate["static_confidence"] * 0.8, 3)
    if finding["option_name"]:
        candidate["storage_container"] = \
            "option:" + finding["option_name"]
    return candidate


def read_plugin_zip(path: Path) -> dict[str, str]:
    files = {}
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            name = info.filename.replace("\\", "/")
            lowered = "/" + name.lower()
            if not name.lower().endswith(".php"):
                continue
            if any(skip in lowered for skip in SKIP_DIRS):
                continue
            segments = name.lower().split("/")
            if any(seg.startswith("vendor")
                   for seg in segments[:-1]):
                continue
            if info.file_size > MAX_PHP_BYTES:
                continue
            try:
                files[name] = archive.read(info).decode(
                    "utf-8", "replace")
            except (KeyError, RuntimeError, zipfile.BadZipFile):
                continue
    return files


def scan_corpus(plugins_dir: str | Path, installs: dict,
                min_installs: int = 1000,
                slugs: set[str] | None = None,
                timer: StageTimer | None = None) -> dict:
    from ..scope import scope_record
    timer = timer or StageTimer()
    normalized_installs = {}
    for raw_slug, value in installs.items():
        try:
            normalized_installs[normalize_plugin_slug(raw_slug)] = value
        except ValueError:
            continue
    installs = normalized_installs
    normalized_slugs = None
    if slugs:
        normalized_slugs = {
            normalize_plugin_slug(slug) for slug in slugs}
    candidates = []
    stats = {"plugins_scanned": 0, "php_files": 0,
             "entrypoints": 0, "handlers_resolved": 0,
             "zips_skipped_below_min": 0, "zip_errors": {}}
    for zip_path in sorted(Path(plugins_dir).glob("*.zip")):
        slug, version = slug_version_from_filename(
            zip_path.name, installs)
        count = installs.get(slug)
        if isinstance(count, dict):
            count = count.get("active_installs")
        if normalized_slugs and slug not in normalized_slugs:
            continue
        if count is None or int(count) < min_installs:
            stats["zips_skipped_below_min"] += 1
            continue
        timer.start_plugin(slug)
        try:
            with timer.time_stage("read"):
                files = read_plugin_zip(zip_path)
        except (zipfile.BadZipFile, OSError) as exc:
            stats["zip_errors"][zip_path.name] = str(exc)
            timer.finish_plugin()
            continue
        result = scan_plugin(slug, version, files, int(count), timer=timer)
        timer.finish_plugin(source_bytes=sum(len(v.encode("utf-8")) for v in files.values()))
        stats["plugins_scanned"] += 1
        stats["php_files"] += len(files)
        stats["entrypoints"] += result["entrypoints"]
        stats["handlers_resolved"] += result["handlers_resolved"]
        candidates.extend(result["candidates"])
    scoped = [(scope_record(c, installs, min_installs), c)
              for c in candidates]
    scoped.sort(key=lambda pair: -pair[0]["score"])
    summary = dict(stats)
    summary["timings"] = timer.report()
    summary["candidates"] = len(candidates)
    summary["in_scope"] = sum(
        1 for row, _ in scoped if row["verdict"] == "in_scope")
    summary["in_scope_weak"] = sum(
        1 for row, _ in scoped
        if row["verdict"] == "in_scope_weak")
    summary["out_of_scope_actor"] = sum(
        1 for row, _ in scoped
        if row["verdict"] == "out_of_scope_actor")
    summary["name_control_counts"] = {}
    for cand in candidates:
        kind = (cand.get("name_control") or {}).get(
            "kind", "value_only")
        summary["name_control_counts"][kind] = \
            summary["name_control_counts"].get(kind, 0) + 1
    summary["in_scope_by_plugin"] = {}
    for row, _cand in scoped:
        if row["verdict"] == "in_scope":
            slug_key = row["plugin_slug"]
            summary["in_scope_by_plugin"][slug_key] = \
                summary["in_scope_by_plugin"].get(slug_key, 0) + 1
    seen_sinks = set()
    top_scoped = []
    sink_entrypoints: dict[tuple, int] = {}
    for row, cand in scoped:
        key = (cand["plugin_slug"], cand["sink"]["site"],
               cand["sink"].get("arg"))
        sink_entrypoints[key] = sink_entrypoints.get(key, 0) + 1
    for row, cand in scoped:
        key = (cand["plugin_slug"], cand["sink"]["site"],
               cand["sink"].get("arg"))
        if key in seen_sinks:
            continue
        seen_sinks.add(key)
        top_scoped.append((row, cand))
    summary["unique_sinks"] = len(seen_sinks)
    summary["top"] = [{
        "plugin_slug": row["plugin_slug"],
        "active_installs": row["active_installs"],
        "verdict": row["verdict"], "strength": row["strength"],
        "actor": row["actor_requirement"], "score": row["score"],
        "entrypoint": cand["entrypoint"]["id"],
        "sink": cand["sink"]["target"],
        "site": cand["sink"]["site"],
        "option_name": (cand.get("literals") or {})
                       .get("option_name"),
        "source_path": cand["source"]["path"],
        "name_control": (cand.get("name_control") or {})
                        .get("kind"),
        "name_expr": (cand.get("literals") or {})
                     .get("name_expr"),
        "guards": ["%s:%s%s" % (
            g["kind"], g["detail"],
            "" if g.get("dominates") else " (non-dominating)")
            for g in cand.get("guards_observed") or []],
        "permission_callback": cand["entrypoint"].get(
            "permission_callback"),
        "permission_unresolved": cand["entrypoint"].get(
            "permission_unresolved", False),
        "candidate_id": cand["candidate_id"],
        "sink_entrypoints": sink_entrypoints[(
            cand["plugin_slug"], cand["sink"]["site"],
            cand["sink"].get("arg"))],
    } for row, cand in top_scoped[:25]]
    return {"candidates": candidates, "summary": summary}


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="echograph-candidates")
    parser.add_argument("--plugins-dir", required=True)
    parser.add_argument("--installs", default="installs.json")
    parser.add_argument("--min-installs", type=int, default=1000)
    parser.add_argument("--slug", action="append", default=None,
                        help="restrict to slug (repeatable)")
    parser.add_argument("--out", default="candidates.jsonl")
    args = parser.parse_args(argv)
    installs = json.loads(Path(args.installs).read_text(
        encoding="utf-8"))
    result = scan_corpus(args.plugins_dir, installs,
                         args.min_installs,
                         set(args.slug) if args.slug else None)
    with open(args.out, "w", encoding="utf-8") as handle:
        for candidate in result["candidates"]:
            handle.write(json.dumps(candidate, sort_keys=True)
                         + "\n")
    print(json.dumps(result["summary"], indent=2,
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
