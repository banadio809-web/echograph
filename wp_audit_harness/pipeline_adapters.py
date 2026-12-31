"""Cross-Cog schema handoff adapters for the wp_audit_harness pipeline (S5).

Verbatim extraction from pipeline.py: vulnerability class maps,
policy-dir preparation, the Cog4->Cog5 open-path bridge, Cog 6
manifest/eligibility/survivor adapters, stage-gating helpers and
echograph install extraction. pipeline.py re-exports these names so
public imports are unchanged. No behaviour change.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import shutil
import sqlite3
from pathlib import Path
from typing import Any

from cog5_agent.db import connect_db, init_db as init_cog5_db
from cog5_agent.real_adapter import normalize_vuln_class

STAGES = ("cog1", "cog2", "cog3", "cog4", "cog5", "cog6")
STAGE_ORDER = STAGES


from .pipeline_config import _log, _utc_now_iso


_VULN_TO_CWE = {
    "SQLI": "CWE-89",
    "SQL_INJECTION": "CWE-89",
    "XSS": "CWE-79",
    "REFLECTED_XSS": "CWE-79",
    "STORED_XSS": "CWE-79",
    "LFI": "CWE-22",
    "LOCAL_FILE_INCLUSION": "CWE-22",
    "PATH_TRAVERSAL": "CWE-22",
    "RFI": "CWE-98",
    "OBJECT_INJECTION": "CWE-502",
    "OBJ_INJ": "CWE-502",
    "DESERIALIZATION": "CWE-502",
    "UNSERIALIZE": "CWE-502",
    "SSRF": "CWE-918",
    "ARBITRARY_FILE_UPLOAD": "CWE-434",
    "FILE_UPLOAD": "CWE-434",
    "ARBITRARY_FILE_READ": "CWE-22",
    "FILE_READ": "CWE-22",
    "ARBITRARY_FILE_DELETE": "CWE-22",
    "ARBITRARY_FILE_DELETION": "CWE-22",
    "FILE_DELETE": "CWE-22",
    "ARBITRARY_OPTIONS_UPDATE": "CWE-862",
    "OPTIONS_UPDATE": "CWE-862",
    "MISSING_AUTH": "CWE-862",
    "AUTHZ": "CWE-862",
    "AUTH_SESSION": "CWE-287",
    "IDOR": "CWE-639",
    "PRIV_ESC": "CWE-269",
    "PRIVILEGE_ESCALATION": "CWE-269",
    "CSRF": "CWE-352",
    "RCE": "CWE-94",
    "EXEC": "CWE-78",
    "COMMAND_INJECTION": "CWE-78",
    "CMDI": "CWE-78",
    "INFO_DISCLOSURE": "CWE-200",
}

_VULN_TO_MISSING_CONTROL = {
    "SQLI": "missing_wpdb_prepare",
    "SQL_INJECTION": "missing_wpdb_prepare",
    "XSS": "missing_output_escaping",
    "REFLECTED_XSS": "missing_output_escaping",
    "STORED_XSS": "missing_output_escaping",
    "LFI": "missing_path_validation",
    "LOCAL_FILE_INCLUSION": "missing_path_validation",
    "PATH_TRAVERSAL": "missing_path_validation",
    "OBJECT_INJECTION": "missing_allowed_classes_false",
    "OBJ_INJ": "missing_allowed_classes_false",
    "DESERIALIZATION": "missing_allowed_classes_false",
    "UNSERIALIZE": "missing_allowed_classes_false",
    "MISSING_AUTH": "missing_capability_check",
    "AUTHZ": "missing_capability_check",
    "AUTH_SESSION": "missing_authentication_check",
    "ARBITRARY_OPTIONS_UPDATE": "missing_capability_check",
    "OPTIONS_UPDATE": "missing_capability_check",
    "CSRF": "missing_nonce_check",
    "PRIV_ESC": "missing_capability_check",
    "PRIVILEGE_ESCALATION": "missing_capability_check",
}

_COG4_CLASS_TO_COG5_CLASS = {
    "sql_injection": "SQLI",
    "sqli": "SQLI",
    "xss": "XSS",
    "reflected_xss": "XSS",
    "stored_xss": "XSS",
    "dom_xss": "XSS",
    "lfi": "LFI",
    "local_file_inclusion": "LFI",
    "path_traversal": "LFI",
    "object_injection": "OBJECT_INJECTION",
    "php_object_injection": "OBJECT_INJECTION",
    "deserialization": "OBJECT_INJECTION",
    "unserialize": "OBJECT_INJECTION",
    "arbitrary_options_update": "ARBITRARY_OPTIONS_UPDATE",
    "options_update": "ARBITRARY_OPTIONS_UPDATE",
    "ssrf": "SSRF",
    "arbitrary_file_upload": "FILE_UPLOAD",
    "arbitrary_file_read": "FILE_READ",
    "arbitrary_file_delete": "FILE_DELETE",
    "arbitrary_file_deletion": "FILE_DELETE",
    "rce": "RCE",
    "exec": "RCE",
    "command_injection": "CMDI",
    "csrf": "CSRF",
    "missing_auth": "MISSING_AUTH",
    "broken_access_control": "MISSING_AUTH",
    "auth_bypass_admin": "AUTH_SESSION",
    "auth_session_switch": "AUTH_SESSION",
    "privilege_escalation": "PRIV_ESC",
    "priv_esc": "PRIV_ESC",
    "info_disclosure": "INFO_DISCLOSURE",
}

def _prepare_policy_dir(
    base_policy_dir: Path,
    program_policy: Path | None,
    own_bounty: bool,
    plugin_slug: str,
    target_dir: Path,
) -> Path:
    """Resolve an effective Cog 2 policy directory without mutating repository defaults."""
    if program_policy is not None and program_policy.is_dir():
        source_dir = program_policy
    else:
        source_dir = base_policy_dir

    if not own_bounty and (program_policy is None or program_policy.is_dir()):
        return source_dir

    if target_dir.exists():
        shutil.rmtree(target_dir)
    shutil.copytree(source_dir, target_dir)

    if program_policy is not None and program_policy.is_file():
        shutil.copy2(program_policy, target_dir / program_policy.name)

    if own_bounty and plugin_slug:
        own_bounty_path = target_dir / "own-bounty.json"
        if own_bounty_path.is_file():
            data = json.loads(own_bounty_path.read_text(encoding="utf-8"))
        else:
            data = {
                "registry_id": "own-bounty",
                "version": "1.0.0",
                "description": "Plugins operating their own public bug bounty program.",
                "programs": {},
            }
        programs = data.setdefault("programs", {})
        programs[plugin_slug.strip().lower()] = {
            "vendor": plugin_slug,
            "program_type": "own_public_bounty",
            "wordfence_out_of_scope": True,
            "reason": "Marked as own public bounty program via --own-bounty.",
        }
        own_bounty_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    return target_dir

def bridge_cog4_open_paths_to_cog5_db(
    *,
    cog4_db_path: Path,
    cog5_db_path: Path,
    plugin_slug: str,
    plugin_version: str,
    source_hash: str,
    cog3_db_path: Path | None = None,
) -> int:
    """Copy OPEN candidate paths from Cog 4 SQLite schema into Cog 5 SQLite schema.

    Preserves each cog's native SQLite schema and independent SHA-256 receipt hash chain.
    """
    cog5_conn = connect_db(str(cog5_db_path))
    try:
        init_cog5_db(cog5_conn)
        cog4_conn = sqlite3.connect(str(cog4_db_path))
        try:
            rows = cog4_conn.execute(
                """
                SELECT id, class_id, canonical_file, line, source_node,
                       intermediates, sink_node, hook, metadata_json
                FROM candidate_paths
                WHERE status = 'OPEN'
                ORDER BY class_id, canonical_file, line
                """
            ).fetchall()
        finally:
            cog4_conn.close()

        # Cog 3 entry points (hook type/name, permission_callback,
        # callback symbol range) so Cog 5 reachability traces the real
        # entry gate instead of an auth hint.
        cog3_entries: list[dict[str, Any]] = []
        if cog3_db_path is not None and cog3_db_path.is_file():
            try:
                c3 = sqlite3.connect(str(cog3_db_path))
                try:
                    for er in c3.execute(
                        """
                        SELECT e.hook_type, e.hook_name, e.auth_context,
                               e.permission_callback, s.fqname, s.start_line,
                               s.end_line, f.path
                        FROM entry_points e
                        LEFT JOIN symbols s ON s.id = e.callback_symbol_id
                        LEFT JOIN files f ON f.id = s.file_id
                        """
                    ).fetchall():
                        cog3_entries.append({
                            "hook_type": er[0], "hook_name": er[1],
                            "auth_context": er[2], "permission_callback": er[3],
                            "callback": er[4], "start_line": er[5],
                            "end_line": er[6], "file": er[7],
                        })
                finally:
                    c3.close()
            except sqlite3.Error as exc:
                _log.warning("Failed reading Cog 3 entry_points from %s: %s", cog3_db_path, exc)
                cog3_entries = []

        inserted = 0
        for row in rows:
            orig_id, class_id, canonical_file, line, source_node, intermediates, sink_node, hook, metadata_json = row
            digest = hashlib.sha256(str(orig_id).encode("utf-8")).hexdigest()[:12]
            path_id = f"p_{digest}"
            line_num = max(1, int(line or 1))
            raw_class = str(class_id or "").lower()
            session_sink = bool(re.search(
                r"\b(?:wp_set_auth_cookie|wp_set_current_user|switch_to_user|wp_login)\b",
                str(sink_node or ""), re.IGNORECASE,
            ))
            vuln_class = (
                "auth_session" if session_sink else normalize_vuln_class(
                    _COG4_CLASS_TO_COG5_CLASS.get(raw_class, raw_class or "unknown"))
            )
            hook_text = str(hook or "")
            auth_context = "unauthenticated" if "nopriv" in hook_text.lower() else "subscriber"
            entry_point = str(source_node or hook_text or "entry")
            sink_symbol = str(sink_node or raw_class or "sink")
            inter_nodes = str(intermediates or "[]")
            # Preserve the hook so Cog 5 reachability can trace the real
            # entry gate (ajax nopriv/priv, REST, shortcode) instead of
            # trusting the upstream auth hint.
            annotations: dict[str, Any] = {"cog4_candidate_id": str(orig_id)}
            try:
                candidate_metadata = json.loads(metadata_json or "{}")
            except (json.JSONDecodeError, TypeError):
                candidate_metadata = {}
            graph_facts = candidate_metadata.get("graph_facts", [])
            if isinstance(graph_facts, list) and graph_facts:
                annotations["semantic_facts"] = graph_facts[:40]
            php_worker_evidence = candidate_metadata.get("php_worker_evidence", {})
            if (
                isinstance(php_worker_evidence, dict)
                and php_worker_evidence.get("authority") == "candidate_only"
                and isinstance(php_worker_evidence.get("backward_slice"), dict)
            ):
                annotations["php_worker_evidence"] = {
                    "authority": "candidate_only",
                    "worker_version": str(php_worker_evidence.get("worker_version", "unknown")),
                    "backward_slice": php_worker_evidence["backward_slice"],
                }
            # Item 5/6: carry Echograph stage stamps (hypothesis_id,
            # frontier, dynamic verdict, lab receipt) into Cog5 so the
            # real adapter can promote/demote without re-running anything.
            for _key in ("hypothesis_id", "echograph_candidate_id",
                         "echograph_scope", "echograph_frontier",
                         "echograph_dynamic_verdict", "echograph_lab_receipt",
                         "echograph_duplicate_entrypoints"):
                if _key in candidate_metadata:
                    annotations[_key] = candidate_metadata[_key]
            if hook_text:
                annotations["hook"] = hook_text
                low_hook = hook_text.lower()
                if "register_rest_route" in low_hook or "rest" in low_hook:
                    annotations["entry_kind"] = "rest"
                elif "shortcode" in low_hook:
                    annotations["entry_kind"] = "shortcode"
            # Match a Cog 3 entry whose callback contains the sink line
            # (same file) or is named by the Cog 4 source node.
            entry_file, entry_line = str(canonical_file), line_num
            for ent in cog3_entries:
                callback = str(ent.get("callback") or "")
                same_file = str(ent.get("file") or "") == str(canonical_file)
                contains = (
                    same_file and ent.get("start_line") is not None
                    and int(ent["start_line"]) <= line_num <= int(ent["end_line"] or line_num)
                )
                named = bool(callback) and callback.split("::")[-1] in entry_point
                if contains or named:
                    annotations["hook"] = str(ent.get("hook_name") or hook_text)
                    annotations["entry_kind"] = str(ent.get("hook_type") or "")
                    if ent.get("permission_callback"):
                        annotations["permission_callback"] = str(ent["permission_callback"])
                    if callback:
                        annotations["entry_callback"] = callback
                    if same_file and ent.get("start_line"):
                        entry_file = str(ent["file"])
                        entry_line = int(ent["start_line"])
                    if ent.get("hook_type") == "ajax_nopriv":
                        auth_context = "unauthenticated"
                    elif ent.get("hook_type") == "admin_post" and "nopriv" in str(ent.get("hook_name", "")).lower():
                        auth_context = "unauthenticated"
                    break
            annotations_json = json.dumps(annotations)
            insert_cursor = cog5_conn.execute(
                """
                INSERT OR IGNORE INTO candidate_paths (
                    path_id, plugin_slug, plugin_version,
                    entry_point, entry_file, entry_line,
                    intermediate_nodes,
                    sink_symbol, sink_file, sink_line,
                    vuln_class, auth_context, rank_score,
                    status, source_hash, annotations_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
                """,
                (
                    path_id,
                    plugin_slug,
                    plugin_version,
                    entry_point,
                    entry_file,
                    entry_line,
                    inter_nodes,
                    sink_symbol,
                    str(canonical_file),
                    line_num,
                    vuln_class,
                    auth_context,
                    0.8 if auth_context == "unauthenticated" else 0.5,
                    source_hash,
                    annotations_json,
                ),
            )
            inserted += int(insert_cursor.rowcount == 1)

        # Seed symbols from Cog 3 code_graph.db into Cog 5 symbols table if present.
        if cog3_db_path is not None and cog3_db_path.is_file():
            try:
                c3_conn = sqlite3.connect(str(cog3_db_path))
                try:
                    sym_rows = c3_conn.execute(
                        """
                        SELECT s.id, s.fqname, s.type, s.role_tag, COALESCE(f.path, ''),
                               s.start_line, s.end_line, s.confidence
                        FROM symbols s
                        LEFT JOIN files f ON f.id = s.file_id
                        """
                    ).fetchall()
                    
                    df_rows = c3_conn.execute(
                        """
                        SELECT symbol_id, target_var, source_expr, line, is_sanitized, sanitizer_fqname
                        FROM data_flow_edges
                        """
                    ).fetchall()
                finally:
                    c3_conn.close()
                
                now_iso = _utc_now_iso()
                for sym_id, fqname, sym_type, role_tag, file_path, start_line, end_line, confidence in sym_rows:
                    tag = str(role_tag or "none")
                    if tag not in {"guard", "sanitizer", "sink", "helper", "none"}:
                        tag = "none"
                    cog5_conn.execute(
                        """
                        INSERT OR IGNORE INTO symbols (
                            symbol_id, fqname, type, role, file, line, end_line, snippet, confidence, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, ?)
                        """,
                        (
                            str(sym_id),
                            str(fqname),
                            str(sym_type or "method"),
                            tag,
                            str(file_path),
                            max(1, int(start_line or 1)),
                            max(1, int(end_line or 1)),
                            float(confidence or 0.0),
                            now_iso,
                        ),
                    )
                
                seeded_symbol_ids = {str(sym[0]) for sym in sym_rows}
                for df in df_rows:
                    if str(df[0]) not in seeded_symbol_ids:
                        continue
                    cog5_conn.execute(
                        """
                        INSERT OR IGNORE INTO data_flow_edges (
                            symbol_id, target_var, source_expr, line, is_sanitized, sanitizer_fqname
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (str(df[0]), df[1], df[2], df[3], df[4], df[5])
                    )
            except sqlite3.Error as exc:
                _log.warning("Failed seeding Cog 3 symbols from %s: %s", cog3_db_path, exc)

        cog5_conn.commit()
        return inserted
    finally:
        cog5_conn.close()

def adapt_manifest_for_cog6(manifest: dict[str, Any]) -> dict[str, Any]:
    """Adapt Cog 1 workspace_manifest.json keys to Cog 6 WorkspaceManifest format."""
    slug = str(manifest.get("slug", "unknown-plugin"))
    version = str(manifest.get("version", "0.0.0"))
    included = manifest.get("included_php_files", [])
    file_index: list[str] = []
    for entry in included:
        if isinstance(entry, str):
            file_index.append(entry)
        elif isinstance(entry, dict):
            path_val = entry.get("path") or entry.get("rel_path") or entry.get("file")
            if path_val:
                file_index.append(str(path_val))

    adapted = dict(manifest)
    adapted.setdefault("workspace_id", f"{slug}-{version}")
    adapted.setdefault("archive_sha256", str(manifest.get("zip_sha256", "")))
    adapted.setdefault("wp_target_version", version)
    adapted.setdefault("vcs_ref", "HEAD")
    adapted.setdefault("file_index", file_index)
    return adapted

def adapt_eligibility_for_cog6(
    decision_payload: dict[str, Any],
    *,
    as_of: str | None = None,
) -> dict[str, Any]:
    """Adapt Cog 2 eligibility_decision.json keys to Cog 6 EligibilityDecision format."""
    decision = str(decision_payload.get("decision", "PARK"))
    if decision == "AUDIT":
        eligible_programs = ["wordfence", "patchstack"]
        in_scope_flag = True
    elif decision == "ROUTE_WORDFENCE":
        eligible_programs = ["wordfence"]
        in_scope_flag = True
    elif decision == "ROUTE_PATCHSTACK":
        eligible_programs = ["patchstack"]
        in_scope_flag = True
    elif decision == "REVIEW":
        eligible_programs = []
        in_scope_flag = False
    else:
        eligible_programs = []
        in_scope_flag = False

    reasons = decision_payload.get("reasons", [])
    exclusion_reason = ""
    if not in_scope_flag:
        if isinstance(reasons, list) and reasons:
            exclusion_reason = "; ".join(str(r) for r in reasons)
        else:
            exclusion_reason = f"Routed as {decision}"

    adapted = dict(decision_payload)
    adapted.setdefault("eligible_programs", eligible_programs)
    adapted.setdefault("in_scope_flag", in_scope_flag)
    adapted.setdefault("version_bounds", "")
    adapted.setdefault("exclusion_reason", exclusion_reason)
    adapted.setdefault("policy_snapshot_at", as_of or _utc_now_iso())
    return adapted

def adapt_survivors_for_cog6(
    survivor_records: list[dict[str, Any]],
    manifest: dict[str, Any],
) -> list[dict[str, Any]]:
    """Adapt Cog 5 survivor records to Cog 6 SurvivorFinding JSONL format."""
    software_name = str(manifest.get("plugin_name") or manifest.get("slug") or "")
    adapted_list: list[dict[str, Any]] = []
    seen_sink_keys: set[tuple[Any, ...]] = set()

    for rec in survivor_records:
        citations = rec.get("verified_citations") or []
        first_cite = citations[0] if citations and isinstance(citations[0], dict) else {}
        file_path = str(rec.get("file_path") or first_cite.get("file") or manifest.get("main_plugin_file") or "")
        line_start = int(rec.get("line_start") or first_cite.get("line") or 1)
        line_end = int(rec.get("line_end") or line_start)
        if line_end < line_start:
            line_end = line_start

        vuln_class = str(rec.get("vuln_class") or "UNKNOWN").upper()
        cwe = str(rec.get("cwe_candidate") or _VULN_TO_CWE.get(vuln_class, "unknown"))
        missing_control = str(
            rec.get("missing_control") or _VULN_TO_MISSING_CONTROL.get(vuln_class, "missing_security_control")
        )
        code_slice = str(
            rec.get("code_slice")
            or "\n".join(str(c.get("verbatim", "")) for c in citations if isinstance(c, dict) and c.get("verbatim"))
        )
        path_id = str(rec.get("path_id") or rec.get("finding_id") or "finding-unknown")
        rationale = str(rec.get("reachability_rationale") or rec.get("rationale") or "")
        sink_type = str(rec.get("sink_type") or rec.get("sink_symbol") or "unknown")
        dedupe_key = (file_path, line_start, sink_type, vuln_class)
        if dedupe_key in seen_sink_keys:
            continue
        seen_sink_keys.add(dedupe_key)

        adapted_list.append(
            {
                "finding_id": str(rec.get("finding_id") or path_id),
                "plugin_slug": str(rec.get("plugin_slug") or manifest.get("slug") or "unknown"),
                "software_name": str(rec.get("software_name") or software_name),
                "version": str(rec.get("version") or rec.get("plugin_version") or manifest.get("version") or "0.0.0"),
                "file_path": file_path,
                "line_start": line_start,
                "line_end": line_end,
                "sink_type": sink_type,
                "missing_control": missing_control,
                # Unknown stays unknown — never fabricate 'Unauthenticated' (report §3).
                "auth_context": str(rec.get("auth_context") or "unknown"),
                "cwe_candidate": cwe,
                "code_slice": code_slice,
                "vulnerability_type": str(rec.get("vulnerability_type") or vuln_class),
                "reachability_rationale": rationale,
                "impact_summary": str(
                    rec.get("impact_summary")
                    or f"Static audit flagged {vuln_class} candidate at {file_path}:{line_start} requiring maintainer review."
                ),
                "keywords": list(rec.get("keywords") or [vuln_class.lower(), str(rec.get("sink_symbol", ""))]),
                # Rich provenance carried through, not recomputed (report §3.1).
                "triage_mode": str(rec.get("triage_mode") or "unknown"),
                "engine_set": list(rec.get("engine_set") or []),
                "config_fingerprint": str(rec.get("config_fingerprint") or ""),
                "reachability_evaluated": bool(rec.get("reachability_evaluated", False)),
                "entrypoint": str(rec.get("entrypoint") or rec.get("entry_point") or ""),
                "actor": str(rec.get("actor") or rec.get("auth_context") or "unknown"),
                "guards_observed": list(rec.get("guards_observed") or rec.get("verified_citations") or []),
                "solver_provenance": dict(rec.get("solver_provenance") or {}),
                "verdict": str(rec.get("verdict") or "unknown"),
                "score": rec.get("score", rec.get("confidence")),
                "path_id": path_id,
                "documented_usage_and_configuration": str(rec.get("documented_usage_and_configuration") or ""),
        "remediation": str(rec.get("remediation") or ""),
        # Item 6: dynamic/lab fields feed Cog6 packets (no more TODO PoCs for confirmed rows).
                "hypothesis_id": str(rec.get("hypothesis_id") or ""),
                "dynamic_verdict": str(rec.get("dynamic_verdict") or "unknown"),
                "lab_receipt": dict(rec.get("lab_receipt") or {}) if isinstance(rec.get("lab_receipt") or {}, dict) else {},
                "poc_text": str(rec.get("poc_text") or ""),
                "poc_environment": str(rec.get("poc_environment") or ""),
            }
        )

    return adapted_list

def _should_run(stage: str, stop_after: str) -> bool:
    return STAGES.index(stage) <= STAGES.index(stop_after)

def _skip_before(stage: str, entry_stage: str) -> bool:
    """True when `stage` ran in a prior invocation and must not re-run (S2)."""
    return STAGES.index(stage) < STAGES.index(entry_stage)

def _echograph_installs(manifest):
    for key in ("active_installs", "active_installs_live"):
        val = manifest.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return int(val)
        if isinstance(val, str) and val.strip().isdigit():
            return int(val.strip())
    return None
