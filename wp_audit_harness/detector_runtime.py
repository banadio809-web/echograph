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


def _type_juggling(candidate_id: str, line_text: str) -> list[dict[str, Any]]:
    from cog4_gates.type_juggling import analyze_comparison

    records: list[dict[str, Any]] = []
    helper = None
    if re.search(r"\bhash_equals\s*\(", line_text):
        helper = "hash_equals"
    elif re.search(r"\bstrcmp\s*\(", line_text):
        helper = "strcmp"
    elif re.search(r"\bin_array\s*\(", line_text):
        helper = "in_array"
    loose = re.search(r"(==|!=)(?!=)", line_text)
    if helper is None and not loose:
        return []
    operator = loose.group(1) if loose else "=="
    strict = None
    if helper == "in_array":
        strict = bool(re.search(r"in_array\s*\([^)]*,\s*true\s*\)", line_text))
    records.append(
        analyze_comparison(
            candidate_id,
            operator=operator,
            helper=helper,
            strict=strict,
            input_type="array" if "$_REQUEST" in line_text or "$_POST" in line_text else "string",
        )
    )
    return records


def _closure(candidate_id: str, source: str, line_text: str) -> list[dict[str, Any]]:
    from cog5_agent.closure import evaluate_closure

    unresolved = sorted(set(re.findall(r"\$[A-Za-z_]\w*\s*\(", line_text)))
    guard_evidence = bool(re.search(r"current_user_can|check_ajax_referer|wp_verify_nonce|check_admin_referer", source))
    record = evaluate_closure(
        candidate_id,
        unresolved_calls=unresolved,
        guard_evidence=guard_evidence,
    )
    record["verdict"] = "unknown" if record.get("unknown_reasons") else "candidate"
    return [record]


def _chain_synth(candidate_id: str, source: str, line_text: str) -> list[dict[str, Any]]:
    from cog5_agent.chain_synth import synthesize_chains

    primitives: list[str] = []
    if "users_can_register" in line_text:
        primitives.append("option_write:users_can_register")
    if "default_role" in line_text:
        primitives.append("option_write:default_role")
    if re.search(r"\b(move_uploaded_file|wp_handle_upload|media_handle_upload)\s*\(", line_text):
        primitives.append("php_upload")
    if re.search(r"\b(unlink|wp_delete_file)\s*\(", line_text) and ("wp-config" in source or "critical" in line_text.lower()):
        primitives.append("file_delete:critical_config")
    if re.search(r"\bunserialize\s*\(", line_text):
        primitives.append("unserialize")
    if not primitives:
        return []
    records = synthesize_chains(sorted(set(primitives)))
    for record in records:
        record["candidate_id"] = candidate_id
        if record.get("verdict") == "chain":
            record["verdict"] = "candidate"
        else:
            record["verdict"] = "unknown"
    return records


def _scan_handlers(source: str) -> list[dict[str, Any]]:
    lines = source.splitlines()
    handlers: list[dict[str, Any]] = []
    idx = 0
    while idx < len(lines):
        match = re.search(r"\bfunction\s+([A-Za-z_]\w*)\s*\(", lines[idx])
        if not match:
            idx += 1
            continue
        name = match.group(1)
        start_line = idx + 1
        depth = 0
        body_lines: list[str] = []
        seen_open = False
        while idx < len(lines):
            line = lines[idx]
            body_lines.append(line)
            depth += line.count("{") - line.count("}")
            if "{" in line:
                seen_open = True
            idx += 1
            if seen_open and depth <= 0:
                break
        body = "\n".join(body_lines)
        guards: list[str] = []
        if "current_user_can" in body:
            guards.append("capability")
        if re.search(r"wp_verify_nonce|check_ajax_referer|check_admin_referer", body):
            guards.append("nonce")
        if re.search(r"get_current_user_id|post_author|get_post_field", body):
            guards.append("ownership")
        lowered = name.lower()
        if any(token in lowered for token in ("create", "update", "delete", "save")):
            operation = "crud"
        else:
            tokens = [t for t in re.split(r"_+", lowered) if t not in {"wp", "ajax", "nopriv", "rest", "handler", "callback"}]
            operation = tokens[-1] if tokens else lowered
        handlers.append({
            "name": name,
            "operation": operation,
            "guards": guards,
            "start_line": start_line,
            "end_line": start_line + len(body_lines) - 1,
        })
    return handlers


def _enclosing_handler(handlers: list[dict[str, Any]], sink_line: int) -> dict[str, Any] | None:
    for handler in handlers:
        if int(handler["start_line"]) <= sink_line <= int(handler["end_line"]):
            return handler
    return None


def _sibling_variant_evidence(candidate_id: str, source: str, sink_line: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    from cog5_agent.sibling_diff import compare_siblings
    from wp_audit_harness.variant_miner import mine_patch_variants

    handlers = _scan_handlers(source)
    current = _enclosing_handler(handlers, sink_line)
    if current is None:
        return [], []
    siblings = [
        r for r in compare_siblings(handlers)
        if r.get("handler") == current.get("name")
    ]
    for record in siblings:
        record["candidate_id"] = candidate_id
    variants = [
        r for r in mine_patch_variants(handlers)
        if r.get("function") == current.get("name")
    ]
    for record in variants:
        record["candidate_id"] = candidate_id
        record["verdict"] = "candidate" if record.get("status") == "candidate" else "unknown"
    return siblings, variants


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
        "type_juggling": [],
        "closure": [],
        "chain_synth": [],
        "sibling_diff": [],
        "variant_miner": [],
    }
    if source is None and not line_text:
        return out
    source_text = source or ""
    out["value_domain"] = _value_domain(candidate_id, vuln_type, san)
    out["file_model"] = _file_model(candidate_id, source_text, line_text)
    out["sql_context"] = _sql_context(candidate_id, source_text, line_text, san)
    out["state_flow"] = _state_flow(candidate_id, line_text, sink_line)
    out["type_juggling"] = _type_juggling(candidate_id, line_text)
    out["closure"] = _closure(candidate_id, source_text, line_text)
    out["chain_synth"] = _chain_synth(candidate_id, source_text, line_text)
    siblings, variants = _sibling_variant_evidence(candidate_id, source_text, sink_line)
    out["sibling_diff"] = siblings
    out["variant_miner"] = variants
    return out
