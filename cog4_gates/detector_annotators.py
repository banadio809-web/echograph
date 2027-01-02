"""Cog4 detector annotators (audit P0-5 wiring).

Orphan detector modules that previously had no production caller inside
cog4_gates.pipeline are invoked here as ANNOTATORS: they enrich
candidate.metadata["detector_annotations"][name] with evidence and NEVER
kill or clear a candidate on their own (kill-gate closure stays the only
path). Every annotator is fail-open: an exception becomes a warning
string and the pipeline continues with the candidate still OPEN.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .gates import canonicalize_path

FAST_SCAN_MODES = frozenset({"fast", "quick"})


def annotators_enabled(scan_mode: str | None) -> bool:
    return str(scan_mode or "full").strip().lower() not in FAST_SCAN_MODES


def _rel(workspace: Path, candidate) -> str:
    try:
        return Path(candidate.canonical_file).relative_to(Path(workspace)).as_posix()
    except (ValueError, TypeError):
        return candidate.canonical_file


def _source(workspace: Path, candidate, cache: dict[str, str]) -> str:
    key = candidate.canonical_file
    if key in cache:
        return cache[key]
    text = ""
    path = Path(workspace) / _rel(workspace, candidate)
    if not path.is_file():
        path = Path(candidate.canonical_file)
    if path.is_file():
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            text = ""
    cache[key] = text
    return text


def _line_text(candidate, source: str) -> str:
    if candidate.snippet:
        return candidate.snippet
    lines = source.splitlines()
    if 1 <= candidate.line <= len(lines):
        return lines[candidate.line - 1]
    return str(candidate.context or "")


def _sink_fn(text: str) -> str:
    m = re.search(r"([A-Za-z_]\w*(?:\s*->\s*[A-Za-z_]\w*)?)\s*\(", text)
    return (m.group(1) if m else "").replace(" ", "")


def _bounded(records, limit=20):
    return records[:limit]


def annotate_ssrf(candidate, workspace, source, ctx):
    from .ssrf_gate import analyze_ssrf_expression, classify_ssrf_sink
    text = _line_text(candidate, source) + " " + (candidate.snippet or "")
    fn = _sink_fn(text)
    fn_short = fn.split("->")[-1]
    if classify_ssrf_sink(fn_short) is None and classify_ssrf_sink(fn) is None:
        return None
    user_input = bool(re.search(r"\$_(?:GET|POST|REQUEST|COOKIE)", candidate.context or "") or "$" in text)
    record = analyze_ssrf_expression(candidate.id, _rel(workspace, candidate), candidate.line, fn_short or fn, text, is_user_input=user_input)
    return [record]


def annotate_sql_context(candidate, workspace, source, ctx):
    from .sql_context import analyze_prepare, analyze_raw_query
    line = _line_text(candidate, source)
    if not re.search(r"\$wpdb\b|->\s*(?:query|get_results|get_var|get_row|get_col)\s*\(", line):
        return None
    if "prepare" in (candidate.context or "") or "prepare" in line:
        m = re.search(r"['\"]([^'\"]*(?:SELECT|INSERT|UPDATE|DELETE)[^'\"]*)['\"]", line, re.I)
        template = m.group(1) if m else "SELECT * FROM wp_posts WHERE ID = %d"
        n = len(re.findall(r"%[dsf]", template))
        records = analyze_prepare(candidate.id, query_template=template, args=list(range(n)) if n else [1], used_return=bool(re.search(r"=\s*\$wpdb->prepare", line)))
    else:
        structural = bool(re.search(r"\$_(?:GET|POST|REQUEST)", line) or re.search(r"\.\s*\$\w+\s*\.\s*['\"]\s*(?:FROM|WHERE|ORDER|LIMIT|JOIN)", line, re.I))
        frag_ctx = "identifier" if structural else "value"
        san = ["esc_sql"] if "esc_sql" in line else []
        records = analyze_raw_query(candidate.id, query_template=line.strip()[:300], fragments=[{"source": "request", "context": frag_ctx, "sanitizers": san}])
    return _bounded(records)


def annotate_file_model(candidate, workspace, source, ctx):
    from .file_model import classify_path, classify_upload, classify_zip_entry
    line = _line_text(candidate, source)
    combined = line + "\n" + (source[-4000:] if source else "")
    records = []
    if re.search(r"\b(?:move_uploaded_file|wp_handle_upload|media_handle_upload)\s*\(", line):
        has_check = "wp_check_filetype" in combined
        records.extend(classify_upload(candidate.id, filename="attacker.php" if "$_FILES" in combined else "file.txt", validation="wp_check_filetype" if has_check else None, enforced=bool(re.search(r"if\s*\([^)]*wp_check_filetype", combined))))
    if re.search(r"\b(?:file_get_contents|readfile|fopen|file_put_contents|unlink|wp_delete_file|include|require)(?:_once)?\s*\(", line):
        request_driven = bool(re.search(r"\$_(?:GET|POST|REQUEST|COOKIE)", combined)) or "$" in line
        if request_driven:
            records.append(classify_path(candidate.id, prefix="ABSPATH . wp-content/uploads/", attacker_segments=["..", "wp-config.php"], normalization="basename" if "basename(" in combined else "none", containment_checked="realpath" in combined))
    if re.search(r"\b(?:extractTo|unzip_file|ZipArchive)\b", line):
        records.append(classify_zip_entry(candidate.id, entry_name="../../evil.php" if ("$_FILES" in combined or "$_POST" in combined) else "safe/entry.php", extraction_checks_entries=bool(re.search(r"realpath|strpos\([^)]*\.\.", combined))))
    return _bounded(records) if records else None


def annotate_privilege_crossing(candidate, workspace, source, ctx):
    from .privilege_crossing import analyze_privilege_crossing
    line = _line_text(candidate, source)
    ctx_text = (candidate.context or "") + "\n" + line
    m = re.search(r"\b(update_option|add_option|update_post_meta|update_user_meta|set_transient|set_site_transient|wp_handle_upload|move_uploaded_file|file_put_contents|wp_schedule_event|wp_schedule_single_event)\s*\(\s*['\"]([^'\"]+)['\"]", ctx_text)
    write_fn = m.group(1) if m else None
    key = m.group(2) if m else ""
    m2 = re.search(r"\b(esc_html|esc_attr|esc_url|wp_kses_post|sanitize_text_field|the_content|the_excerpt|do_shortcode)\s*\(", ctx_text)
    read_fn = m2.group(1) if m2 else None
    if write_fn is None and read_fn is None:
        return None
    write_actor = "anonymous" if re.search(r"ajax_nopriv|admin_post_nopriv|__return_true", ctx_text) else "subscriber"
    read_actor = "administrator" if re.search(r"admin_notices|manage_options", ctx_text) else "subscriber"
    crossing = analyze_privilege_crossing(write_actor, write_fn or "update_option", key, read_actor, read_fn or "esc_html", file=_rel(workspace, candidate), line=candidate.line)
    record = crossing.to_dict()
    record["candidate_id"] = candidate.id
    return [record]


def annotate_state_flow(candidate, workspace, source, ctx):
    index = ctx.get("state_flow_index")
    if index is None:
        return None
    rel = _rel(workspace, candidate)
    by_file = ctx.get("state_flow_by_file")
    if by_file is None:
        # Legacy fallback: index on the fly (single-candidate callers).
        by_file = {}
        for flow in index.flows():
            by_file.setdefault(canonicalize_path(flow.writer.file_path), []).append(flow)
            by_file.setdefault(canonicalize_path(flow.reader.file_path), []).append(flow)
        ctx["state_flow_by_file"] = by_file
    records = []
    for flow in by_file.get(canonicalize_path(rel), []):
        w, r = flow.writer, flow.reader
        if w.line == candidate.line or r.line == candidate.line or abs(w.line - candidate.line) <= 24 or abs(r.line - candidate.line) <= 24:
            records.append(flow.to_dict())
    return _bounded(records) if records else None


def annotate_log_rules(candidate, workspace, source, ctx):
    from .log_rules import scan_source_log_rules
    if not source:
        return None
    # Cache per-file: scanning whole source per candidate in the same
    # file is quadratic (funnel-builder: 2k candidates over 1.1k files).
    cache = ctx.get("log_rules_cache")
    if cache is None:
        cache = {}
        ctx["log_rules_cache"] = cache
    key = candidate.canonical_file
    all_findings = cache.get(key)
    if all_findings is None:
        all_findings = scan_source_log_rules(source)
        cache[key] = all_findings
    findings = [f for f in all_findings if abs(f.line - candidate.line) <= 12]
    if not findings:
        return None
    return _bounded([f.to_dict() for f in findings])


def _workspace_records(name, workspace):
    if name == "nonce_exposure":
        from .nonce_exposure import analyze_workspace
        return analyze_workspace(workspace)
    if name == "mass_assignment":
        from .mass_assignment import analyze_workspace
        return analyze_workspace(workspace)
    return []


def annotate_nonce_exposure(candidate, workspace, source, ctx):
    rel = _rel(workspace, candidate)
    records = ctx.get("nonce_exposure") or []
    matched = []
    for rec in records:
        if rec.get("record_type") == "nonce_pair":
            continue
        if rec.get("file") and canonicalize_path(str(rec["file"])) == canonicalize_path(rel):
            if abs(int(rec.get("line") or 0) - candidate.line) <= 24:
                matched.append(rec)
    ids = {r.get("mint_id") for r in matched} | {r.get("verify_id") for r in matched}
    for rec in records:
        if rec.get("record_type") == "nonce_pair" and (rec.get("mint_id") in ids or rec.get("verify_id") in ids):
            matched.append(rec)
    if not matched and "nonce" in ((candidate.context or "") + (candidate.snippet or "")).lower():
        matched = [r for r in records if r.get("record_type") == "nonce_pair" and r.get("verdict") == "exposed"]
    return _bounded(matched) if matched else None


def annotate_mass_assignment(candidate, workspace, source, ctx):
    rel = _rel(workspace, candidate)
    records = ctx.get("mass_assignment") or []
    matched = [r for r in records if r.get("record_type") == "mass_assignment_candidate" and r.get("file") and canonicalize_path(str(r["file"])) == canonicalize_path(rel) and abs(int(r.get("line") or 0) - candidate.line) <= 24]
    return _bounded(matched) if matched else None


ANNOTATORS = {
    "ssrf_gate": annotate_ssrf,
    "sql_context": annotate_sql_context,
    "file_model": annotate_file_model,
    "privilege_crossing": annotate_privilege_crossing,
    "nonce_exposure": annotate_nonce_exposure,
    "mass_assignment": annotate_mass_assignment,
    "state_flow": annotate_state_flow,
    "log_rules": annotate_log_rules,
}


def _prepare_ctx(workspace, warnings):
    ctx = {}
    for name in ("nonce_exposure", "mass_assignment"):
        try:
            ctx[name] = _workspace_records(name, workspace)
        except Exception as exc:
            warnings.append(f"detector annotator '{name}' workspace precompute failed: {type(exc).__name__}: {exc}")
            ctx[name] = []
    try:
        from .state_flow import index_workspace_state_flow
        _sf_index = index_workspace_state_flow(workspace)
        ctx["state_flow_index"] = _sf_index
        # Index flows by canonical file once: annotating per candidate
        # must not rescan every flow in the workspace (quadratic).
        _by_file: dict[str, list] = {}
        for _flow in _sf_index.flows() if _sf_index is not None else []:
            _by_file.setdefault(canonicalize_path(_flow.writer.file_path), []).append(_flow)
            _by_file.setdefault(canonicalize_path(_flow.reader.file_path), []).append(_flow)
        ctx["state_flow_by_file"] = _by_file
    except Exception as exc:
        warnings.append(f"detector annotator 'state_flow' workspace precompute failed: {type(exc).__name__}: {exc}")
        ctx["state_flow_index"] = None
        ctx["state_flow_by_file"] = {}
    return ctx


def attach_detector_annotations(workspace, candidates):
    """Attach detector_annotations to candidate.metadata; never raises."""
    workspace = Path(workspace)
    warnings = []
    if not candidates:
        return 0, warnings
    ctx = _prepare_ctx(workspace, warnings)
    source_cache = {}
    attached = 0
    for candidate in candidates:
        source = _source(workspace, candidate, source_cache)
        annotations = dict(candidate.metadata.get("detector_annotations") or {})
        for name, fn in ANNOTATORS.items():
            try:
                records = fn(candidate, workspace, source, ctx)
            except Exception as exc:
                warnings.append(f"detector annotator '{name}' failed for candidate {candidate.id}: {type(exc).__name__}: {exc}")
                continue
            if records:
                try:
                    json.dumps(records)
                except (TypeError, ValueError):
                    records = json.loads(json.dumps(records, default=str))
                annotations[name] = records
                attached += 1
        if annotations:
            candidate.metadata["detector_annotations"] = annotations
    return attached, warnings


__all__ = ["ANNOTATORS", "attach_detector_annotations", "annotators_enabled", "FAST_SCAN_MODES"]