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
import re
import shutil
import sqlite3
from pathlib import Path
from typing import Any

from cog5_agent.db import connect_db, init_db as init_cog5_db
from cog5_agent.real_adapter import normalize_vuln_class

STAGES = ("cog1", "cog2", "cog3", "cog4", "cog5", "cog6")
STAGE_ORDER = STAGES


from .pipeline_config import _log, _utc_now_iso  # noqa: E402 (pipeline_config loads logging config first)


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

def _canonical_fingerprint(canonical_file: str, line: int, sink_symbol: str, cog5_vuln_class: str) -> str:
    """One cross-engine dedupe key (audit P1-8).

    (canonical_file, line, normalized_sink, cog5_vuln_class). Builtin uses
    sha256(class|file|line|snippet), CPG uses (file,line,class,snippet),
    the Go scanner bridge uses its own _id — without this key the same
    bug was triaged twice (or, before the scanner feed existed, never
    merged at all).
    """
    sink = re.sub(r"\s+", " ", str(sink_symbol or "").strip().lower())
    sink = sink.split("(")[0].strip()
    cleaned = str(canonical_file or "").replace("\\", "/").lstrip("./")
    parts = [p for p in cleaned.split("/") if p not in ("", ".")]
    canon_file = "/".join(parts)
    return hashlib.sha256(
        f"{canon_file}|{int(line or 0)}|{sink}|{str(cog5_vuln_class or '').lower()}".encode("utf-8")
    ).hexdigest()[:24]


# PHP scanner category (RuleEngine emit titles) -> Cog 4 class_id.
_SCANNER_CATEGORY_TO_COG4 = {
    "sql injection": "sql_injection",
    "sqli": "sql_injection",
    "stored xss": "stored_xss",
    "reflected xss": "reflected_xss",
    "dom xss": "dom_xss",
    "xss": "xss",
    "cross-site scripting": "xss",
    "broken access control": "broken_access_control",
    "missing authorization": "broken_access_control",
    "auth bypass": "auth_bypass",
    "authentication bypass": "auth_bypass",
    "arbitrary file upload": "arbitrary_file_upload",
    "file upload": "arbitrary_file_upload",
    "arbitrary file write": "arbitrary_file_write",
    "file write": "arbitrary_file_write",
    "arbitrary file read": "arbitrary_file_read",
    "path traversal": "path_traversal",
    "local file inclusion": "local_file_inclusion",
    "lfi": "local_file_inclusion",
    "arbitrary file deletion": "arbitrary_file_deletion",
    "file deletion": "arbitrary_file_deletion",
    "php object injection": "object_injection",
    "object injection": "object_injection",
    "unserialize": "unserialize",
    "deserialization": "deserialization",
    "remote code execution": "rce",
    "code execution": "rce",
    "code injection": "code_injection",
    "command injection": "command_injection",
    "ssrf": "ssrf",
    "server-side request forgery": "ssrf",
    "open redirect": "open_redirect",
    "csrf": "csrf",
    "privilege escalation": "privilege_escalation",
    "info disclosure": "info_disclosure",
    "information disclosure": "info_disclosure",
    "session fixation": "session_fixation",
    "arbitrary options update": "arbitrary_options_update",
    "options update": "arbitrary_options_update",
}


def _scanner_category_to_cog4(category: str) -> str:
    low = str(category or "").strip().lower()
    if low in _SCANNER_CATEGORY_TO_COG4:
        return _SCANNER_CATEGORY_TO_COG4[low]
    # Already a Cog 4 class spelling (sql_injection, stored_xss, ...).
    norm = low.replace(" ", "_").replace("-", "_")
    if norm in _COG4_CLASS_TO_COG5_CLASS or norm in {
        "sql_injection", "sqli", "xss", "stored_xss", "reflected_xss", "dom_xss",
        "arbitrary_file_write", "arbitrary_file_read", "arbitrary_file_upload",
        "arbitrary_file_deletion", "broken_access_control", "auth_bypass",
        "object_injection", "unserialize", "deserialization", "ssrf",
        "open_redirect", "csrf", "privilege_escalation", "priv_esc",
        "info_disclosure", "session_fixation", "arbitrary_options_update",
        "command_injection", "code_injection", "local_file_inclusion",
        "path_traversal", "missing_auth", "idor",
    }:
        return norm
    return "unknown"


def bridge_scanner_candidates_to_cog5_db(
    *,
    cog5_db_path: Path,
    cog5_conn: Any = None,
    candidates_path: Path | None = None,
    candidates: list[dict[str, Any]] | None = None,
    plugin_slug: str,
    plugin_version: str,
    source_hash: str,
) -> dict[str, int]:
    """Ingest Go/PHP scanner candidates into the Cog 5 DB (audit P0-1/P1-8).

    Previously scanner candidates stopped at cog7/scanner_candidates.jsonl
    artifacts and never reached Cog5 triage or Cog6 export. Now each is
    inserted as an OPEN candidate_path with origin=scanner, deduped by
    canonical fingerprint against Cog4-bridged rows (evidence merged on
    collision instead of double-triage). Candidates stay signals — Cog5
    reachability/eligibility still decides survivors.

    Accepts either an open connection (pipeline path) or a db path.
    Returns {inserted, merged, skipped}.
    """
    own_conn = cog5_conn is None
    conn = connect_db(str(cog5_db_path)) if own_conn else cog5_conn
    counts = {"inserted": 0, "merged": 0, "skipped": 0}
    try:
        init_cog5_db(conn)
        if candidates is None:
            candidates = []
            if candidates_path is not None and Path(candidates_path).is_file():
                for line in Path(candidates_path).read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        counts["skipped"] += 1
                        continue
                    if isinstance(rec, dict):
                        candidates.append(rec)
        # Existing fingerprints for merge-on-collision.
        existing: dict[str, tuple[str, dict[str, Any]]] = {}
        for r in conn.execute(
            "SELECT path_id, annotations_json FROM candidate_paths WHERE status = 'OPEN'"
        ).fetchall():
            try:
                ann = json.loads(r[1] or "{}")
            except (json.JSONDecodeError, TypeError):
                ann = {}
            fp = ann.get("_canonical_fingerprint")
            if fp:
                existing[str(fp)] = (str(r[0]), ann)

        for cand in candidates:
            if not isinstance(cand, dict):
                counts["skipped"] += 1
                continue
            category = str(cand.get("scanner_category") or cand.get("vuln_class_hint") or "")
            cog4_class = _scanner_category_to_cog4(category)
            cog5_class = normalize_vuln_class(
                _COG4_CLASS_TO_COG5_CLASS.get(cog4_class, cog4_class)
            )
            if cog5_class == "unknown":
                counts["skipped"] += 1
                continue
            sink = cand.get("sink") or {}
            sink_symbol = str(sink.get("target") or sink.get("name") or "sink")
            sink_file = str(sink.get("site") or sink.get("file") or cand.get("source", {}).get("path") or "")
            # Scanner findings carry no line; fall back to entry line, else 1.
            sink_line = int(sink.get("line") or 0)
            if sink_line <= 0:
                entry = cand.get("entrypoint") or {}
                sink_line = int(entry.get("line") or 0) or 1
            entry = cand.get("entrypoint") or {}
            entry_id = str(entry.get("id") or entry.get("hook") or "")
            actor = str(cand.get("actor") or "unknown").lower()
            auth_context = {
                "anonymous": "unauthenticated", "unauth": "unauthenticated",
                "unauthenticated": "unauthenticated", "nopriv": "unauthenticated",
                "subscriber": "subscriber", "customer": "subscriber",
                "contributor": "contributor", "author": "author",
                "editor": "editor", "shop_manager": "shop_manager",
                "admin": "administrator", "administrator": "administrator",
            }.get(actor, "subscriber" if actor not in {"unknown", ""} else "unknown")
            if entry.get("nopriv"):
                auth_context = "unauthenticated"
            fp = _canonical_fingerprint(sink_file, sink_line, sink_symbol, cog5_class)
            refs = [str(x) for x in (cand.get("evidence_refs") or [])]
            if fp in existing:
                path_id, ann = existing[fp]
                merged_refs = list(dict.fromkeys(list(ann.get("evidence_refs") or []) + refs))
                ann["evidence_refs"] = merged_refs
                ann.setdefault("origins", []).append("go_scanner") if "go_scanner" not in (ann.get("origins") or []) else None
                ann["scanner_candidate_id"] = cand.get("candidate_id")
                conn.execute(
                    "UPDATE candidate_paths SET annotations_json = ? WHERE path_id = ?",
                    (json.dumps(ann), path_id),
                )
                counts["merged"] += 1
                continue
            path_id = "p_" + hashlib.sha256(
                f"scanner:{cand.get('candidate_id')}:{fp}".encode("utf-8")
            ).hexdigest()[:12]
            annotations: dict[str, Any] = {
                "origin": "go_scanner",
                "origins": ["go_scanner"],
                "scanner_candidate_id": cand.get("candidate_id"),
                "scanner_category": cand.get("scanner_category") or category,
                "cog4_class": cog4_class,
                "evidence_refs": refs,
                "_canonical_fingerprint": fp,
                "hook": entry_id,
                "entry_kind": str(entry.get("kind") or ""),
                "raw_kind": str(entry.get("raw_kind") or ""),
                "nopriv": bool(entry.get("nopriv")),
                "scanner_cvss": cand.get("scanner_cvss"),
                "scanner_severity": cand.get("scanner_severity"),
                "scanner_bounty_tier": cand.get("scanner_bounty_tier"),
                "scanner_privilege_rank": cand.get("scanner_privilege_rank"),
                "scanner_active_installs": cand.get("scanner_active_installs"),
                "scanner_taint_sources": cand.get("scanner_taint_sources") or [],
                "scanner_title": cand.get("scanner_title") or "",
                "sanitizers_observed": cand.get("sanitizers_observed") or [],
                "guards_observed": cand.get("guards_observed") or [],
                "source_kind": (cand.get("source") or {}).get("kind", ""),
            }
            pc = entry.get("permission_callback_name") or ""
            if pc:
                annotations["permission_callback"] = pc
            rank = 0.5
            if auth_context == "unauthenticated":
                rank = 0.85
            elif isinstance(cand.get("scanner_cvss"), (int, float)) and cand["scanner_cvss"] >= 7.0:
                rank = 0.7
            cur = conn.execute(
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
                    str(cand.get("plugin_slug") or plugin_slug),
                    str(cand.get("plugin_version") or plugin_version),
                    entry_id or sink_symbol,
                    sink_file,
                    sink_line,
                    json.dumps(cand.get("static_path") or []),
                    sink_symbol,
                    sink_file,
                    sink_line,
                    cog5_class,
                    auth_context,
                    rank,
                    source_hash,
                    json.dumps(annotations),
                ),
            )
            if cur.rowcount == 1:
                counts["inserted"] += 1
                existing[fp] = (path_id, annotations)
            else:
                counts["skipped"] += 1
        conn.commit()
        return counts
    finally:
        if own_conn:
            conn.close()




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
            # Cog4 may have resolved wrapper-traced attack_roles into
            # metadata; prefer the strongest authenticated evidence.
            try:
                _pre_md = json.loads(metadata_json or "{}")
            except (json.JSONDecodeError, TypeError):
                _pre_md = {}
            _ar = _pre_md.get("attack_roles") if isinstance(_pre_md, dict) else None
            if isinstance(_ar, list) and _ar:
                _arl = [str(x).lower() for x in _ar if str(x).strip()]
                if "unauthenticated" in _arl:
                    auth_context = "unauthenticated"
                elif "subscriber" in _arl or "customer" in _arl:
                    auth_context = "subscriber"
                elif "contributor" in _arl:
                    auth_context = "contributor"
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
                # Wrapper tracing: the registered callback may be a thin
                # wrapper that calls the real handler containing the sink
                # (e.g. wp_ajax_delete_gateway -> delete_gateway() ->
                # Paymob_Delete_Gateway::delete_gateway()). Cog4 attach
                # already resolved roles via reverse callers; here we match
                # when the entry callback's fqname appears in the
                # candidate's graph facts / source context, or when the
                # candidate metadata carries the wrapper-resolved roles.
                wrapper_hit = False
                if not contains and not named and callback:
                    short_cb = callback.split("::")[-1]
                    meta_ctx = ""
                    try:
                        _md = json.loads(metadata_json or "{}")
                        if isinstance(_md, dict):
                            meta_ctx = str(_md.get("context", "") or "")
                    except (json.JSONDecodeError, TypeError):
                        meta_ctx = ""
                    if short_cb and ("function " + short_cb) in meta_ctx:
                        wrapper_hit = True
                if contains or named or wrapper_hit:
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
    """Pure key-rename: Cog 2 decision dict -> Cog 6 EligibilityDecision.

    The program/exclusion mapping below is the *only* judgement left
    here (decision -> programs).  Cog 2's ownership routes are first
    class: ROUTE_HACKERONE (Automattic components) and ROUTE_OWN_PROGRAM
    (plugins with their own public bounty) are in scope for their own
    programs, not out-of-scope and not Wordfence/Patchstack.  Mapping
    them to an empty program list here would silently drop a valid
    ownership route, so they carry an explicit program and
    ``in_scope_flag=True``.

    The canonical eligibility verdict at packaging time is
    cog6 gate.evaluate_scope (see cog6_export/__main__.py gate-first
    packaging); this dict is the legacy fallback + Cog5 adapter input
    only.
    """
    decision = str(decision_payload.get("decision", "PARK")).strip().upper()
    _PROG_MAP = {
        "AUDIT": (["wordfence", "patchstack"], True),
        "ROUTE_WORDFENCE": (["wordfence"], True),
        "ROUTE_PATCHSTACK": (["patchstack"], True),
        # Cog 2 ownership routes are first-class programs.  Names match
        # cog6_export/scope_engine/router.py ("automattic_hackerone") and
        # policies/own-bounty.json program_type ("own_public_bounty").
        "ROUTE_HACKERONE": (["automattic_hackerone"], True),
        "ROUTE_OWN_PROGRAM": (["own_public_bounty"], True),
    }
    eligible_programs, in_scope_flag = _PROG_MAP.get(decision, ([], False))

    reasons = decision_payload.get("reasons", [])
    exclusion_reason = ""
    if not in_scope_flag:
        if isinstance(reasons, list) and reasons:
            exclusion_reason = "; ".join(str(r) for r in reasons)
        else:
            exclusion_reason = f"Routed as {decision}"

    adapted = dict(decision_payload)
    adapted["eligible_programs"] = list(eligible_programs)
    adapted["in_scope_flag"] = bool(in_scope_flag)
    adapted["version_bounds"] = str(decision_payload.get("version_bounds") or "")
    adapted["exclusion_reason"] = exclusion_reason
    adapted["policy_snapshot_at"] = (
        decision_payload.get("policy_snapshot_at") or as_of or _utc_now_iso()
    )
    return adapted


def echospider_gate(candidates_total: int, dupe_candidate_ids: set[str]) -> dict[str, Any]:
    total = int(candidates_total or 0)
    dupes = len(dupe_candidate_ids or set())
    live = max(0, total - dupes)
    if total <= 0:
        return {"action": "skip", "reason": "SKIPPED_NO_CANDIDATES", "candidates_total": total, "candidates_live": live, "dupe_count": dupes}
    if live <= 0:
        return {"action": "skip", "reason": "SKIPPED_ALL_CANDIDATES_DUPE", "candidates_total": total, "candidates_live": live, "dupe_count": dupes}
    return {"action": "run", "reason": "candidates present", "candidates_total": total, "candidates_live": live, "dupe_count": dupes}


def _dedupe_dupe_candidate_ids(checker, queries):
    dupe_ids = set()
    counts = {"CLEAR": 0, "DUPLICATE": 0, "UNKNOWN": 0}
    for cand_id, query in queries:
        try:
            verdict = checker.check(query)
            status = str(getattr(verdict, "status", "UNKNOWN") or "UNKNOWN").upper()
        except Exception:
            status = "UNKNOWN"
        if status not in counts:
            status = "UNKNOWN"
        counts[status] += 1
        if status == "DUPLICATE":
            dupe_ids.add(str(cand_id))
    return dupe_ids, counts

def adapt_survivors_for_cog6(
    survivor_records: list[dict[str, Any]],
    manifest: dict[str, Any],
) -> list[dict[str, Any]]:
    """Adapt Cog 5 survivor records to Cog 6 SurvivorFinding JSONL format."""
    software_name = str(manifest.get("plugin_name") or manifest.get("slug") or "")
    adapted_list: list[dict[str, Any]] = []
    best_by_key: dict[tuple[Any, ...], tuple[tuple[int, int, int], int]] = {}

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
        strength = (
            sum(1 for c in citations if isinstance(c, dict) and c.get("verbatim")),
            len(code_slice),
            len(rationale),
        )
        _prev = best_by_key.get(dedupe_key)
        if _prev is not None and strength <= _prev[0]:
            continue
        _slot = _prev[1] if _prev is not None else len(adapted_list)
        best_by_key[dedupe_key] = (strength, _slot)
        if _prev is None:
            adapted_list.append({})
        adapted_list[_slot] = {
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
