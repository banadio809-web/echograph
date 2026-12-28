"""Lightweight candidate-level detector extraction for M1 evidence merging."""

from __future__ import annotations

import re
from typing import Any


def _with_verdict(record: dict[str, Any], verdict: str, unknown_reason: str | None = None) -> dict[str, Any]:
    updated = dict(record)
    updated["verdict"] = verdict
    if unknown_reason and not updated.get("unknown_reason"):
        updated["unknown_reason"] = unknown_reason
    return updated


def _value_domain(candidate_id: str, vuln_type: str, sanitizers: list[str]) -> list[dict[str, Any]]:
    from cog4_gates.value_domain import solve_target

    vt = vuln_type.lower()
    if "xss" in vt:
        context, target = "html", "value_reach"
    elif "sql" in vt:
        context, target = "sql_value", "value_reach"
    elif any(token in vt for token in ("file", "lfi", "path", "upload")):
        context, target = "file_path", "value_reach"
    elif "option" in vt:
        context, target = "option_key", "option_key_control"
    else:
        context, target = "generic", "value_reach"
    record = solve_target(candidate_id, context=context, target=target, sanitizers=sanitizers)
    if record.get("reachable") is False:
        verdict, reason = "kill", None
    elif record.get("reachable") is True:
        verdict, reason = "candidate", record.get("unknown_reason")
    else:
        verdict, reason = "unknown", record.get("unknown_reason") or "value_domain_unknown"
    return [_with_verdict(record, verdict, reason)]


def _file_model(candidate_id: str, source: str, line_text: str) -> list[dict[str, Any]]:
    from cog4_gates.file_model import classify_path, classify_upload, classify_zip_entry

    records: list[dict[str, Any]] = []
    combined = f"{line_text}\n{source[-4000:]}"
    if re.search(r"\b(move_uploaded_file|wp_handle_upload|media_handle_upload|WP_Filesystem\s*\().*?\bput_contents\b|\bmove_uploaded_file\s*\(", line_text):
        has_check = "wp_check_filetype" in source
        uploads = classify_upload(
            candidate_id,
            filename="attacker.php" if "$_FILES" in source else "file.txt",
            validation="wp_check_filetype" if has_check else None,
            enforced=bool(re.search(r"if\s*\([^)]*wp_check_filetype", source)),
        )
        records.extend(uploads)
    if re.search(r"\b(file_get_contents|readfile|fopen|file_put_contents|unlink|wp_delete_file|include|require)\s*\(", line_text):
        request_driven = bool(re.search(r"\$_(?:GET|POST|REQUEST|COOKIE)", combined))
        if request_driven or "$" in line_text:
            records.append(
                classify_path(
                    candidate_id,
                    prefix="ABSPATH . wp-content/uploads/",
                    attacker_segments=["..", "wp-config.php"] if request_driven else ["report.txt"],
                    normalization="basename" if "basename(" in source else "none",
                    containment_checked="realpath" in source,
                )
            )
    if re.search(r"\b(extractTo|unzip_file|ZipArchive)\b", line_text):
        records.append(
            classify_zip_entry(
                candidate_id,
                entry_name="../../evil.php" if "$_FILES" in source or "$_POST" in source else "safe/entry.php",
                extraction_checks_entries=bool(re.search(r"realpath|strpos\([^)]*\.\.", source)),
            )
        )
    return records


def _sql_context(candidate_id: str, source: str, line_text: str, sanitizers: list[str]) -> list[dict[str, Any]]:
    from cog4_gates.sql_context import analyze_prepare, analyze_raw_query

    if not re.search(r"\$wpdb->|wpdb::|->query\s*\(|->get_results\s*\(|->get_var\s*\(", line_text):
        return []
    prepare = "prepare" in line_text or "prepare" in source[-500:]
    if prepare:
        match = re.search(r"['\"]([^'\"]*(?:SELECT|INSERT|UPDATE|DELETE)[^'\"]*)['\"]", line_text, re.I)
        template = match.group(1) if match else "SELECT * FROM wp_posts WHERE ID = %d"
        arg_count = len(re.findall(r"%[dsf]", template))
        records = analyze_prepare(
            candidate_id,
            query_template=template,
            args=list(range(arg_count)),
            used_return=bool(re.search(r"=\s*\$wpdb->prepare", line_text)),
        )
        return [_with_verdict(r, r.get("verdict") or "unknown") for r in records]
    records = analyze_raw_query(
        candidate_id,
        query_template=line_text.strip()[:300],
        fragments=[{"source": "request", "context": "value", "sanitizers": sanitizers}],
    )
    return [_with_verdict(r, r.get("verdict") or "unknown") for r in records]


def _state_flow(candidate_id: str, line_text: str, sink_line: int) -> list[dict[str, Any]]:
    from cog3_graph.state_flow import make_write

    match = re.search(
        r"\b(update_option|update_site_option|update_user_meta|update_post_meta|set_transient|update_metadata)\s*\(\s*['\"]([^'\"]+)['\"]",
        line_text,
    )
    if not match:
        return []
    container = {
        "update_option": "option",
        "update_site_option": "option",
        "update_user_meta": "user_meta",
        "update_post_meta": "post_meta",
        "set_transient": "transient",
        "update_metadata": "meta",
    }.get(match.group(1), "unknown")
    write = make_write(
        write_id="candwrite_" + candidate_id,
        container=container,
        key=match.group(2),
        actor="unknown",
        source="request" if "$_" in line_text else "internal",
        sanitizers=[],
        file="",
        line=sink_line,
    )
    write["candidate_id"] = candidate_id
    write["verdict"] = "unknown"
    write["unknown_reason"] = "reader_context_unresolved"
    return [write]


def extract_candidate_evidence(
    candidate_id: str,
    *,
    vuln_type: str = "unknown",
    source: str | None = None,
    sink_line: int = 0,
    line_text: str = "",
    sanitizers: list[str] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Return detector records keyed by artifact family for one candidate."""
    san = list(sanitizers or [])
    out: dict[str, list[dict[str, Any]]] = {
        "value_domain": [],
        "file_model": [],
        "sql_context": [],
        "state_flow": [],
    }
    if source is None and not line_text:
        return out
    source_text = source or ""
    out["value_domain"] = _value_domain(candidate_id, vuln_type, san)
    out["file_model"] = _file_model(candidate_id, source_text, line_text)
    out["sql_context"] = _sql_context(candidate_id, source_text, line_text, san)
    out["state_flow"] = _state_flow(candidate_id, line_text, sink_line)
    return out
