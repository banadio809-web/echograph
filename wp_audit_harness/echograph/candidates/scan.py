"""Scan entry points for the echograph candidates package.

Verbatim extraction from candidates/_core.py (S5): scan_plugin,
scan_corpus, read_plugin_zip, _candidate, _helper_findings and the
CLI main. _symbol_table/_resolve_option_name/analyze_body remain in
_core during the transition; scan imports them. No behaviour change.
"""
from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path

from ..events import StageTimer
from ..models import normalize_plugin_slug

from .registry import _symbol_table
from .rules import analyze_body
from .taint import MAX_PHP_BYTES, SKIP_DIRS
from .filters import _class_ancestors
from .guards import _dedupe_guards, _guard_helper_guards, guards_before
from .proofs import _class_descendants, _property_class_from_functions
from .taint import INPUT_RE, REST_SOURCE_RE, SOURCE_RE, _source_of, compute_taint
from policies.constants import OPTION_SINKS
try:
    from .rules import GENERAL_SINK_RULES as _GENERAL_SINKS
except Exception:  # noqa: BLE001
    _GENERAL_SINKS = {}
from .filters import (
    _class_hierarchy, _filter_registrations, _normalize_callback_ref,
    _property_class_hints,
)
from .guards import _permission_guards, _resolve_bodies
from .mint import _nonce_exposure, _registration_index
from .registration import _reg_enclosing, _registration_guards
from .textutil import (
    extract_entrypoints, extract_functions, match_delim,
    split_args, strip_comments,
)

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
        if name in OPTION_SINKS or name in _GENERAL_SINKS or name not in functions:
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
    _is_option = finding["sink_target"] in OPTION_SINKS
    sink = {"target": finding["sink_target"],
            "site": finding["site"],
            "context_hint": ("option_name" if finding["sink_arg"] == 0 else "option_value") if _is_option else "sink_arg"}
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
                    finding.get("vuln_class_hint", "arbitrary_options_update"),
                    str(finding["sink_arg"])])
    candidate = {
        "candidate_id": "cand-" + hashlib.sha256(
            key.encode()).hexdigest()[:16],
        "origin": "echograph_adapter",
        "plugin_slug": slug,
        "plugin_version": version,
        "actor": entry["actor"],
        "vuln_class_hint": finding.get("vuln_class_hint", "arbitrary_options_update"),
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
    if finding.get("option_name"):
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
