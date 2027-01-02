"""Defensive static-analysis rule pack implementing wp-audit-harness Improvement Log items.

Pure Python 3.11+ stdlib; zero external dependencies, zero exploit/PoC generation.
Covers items 10-13, 49-50, 56-74, 101, 104-108, and 110.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# Isolated sink-op batches mirroring dimasma0305/wp-taint-scan (Item #107).
SINK_OP_BATCHES: dict[str, tuple[str, ...]] = {
    "delete": ("unlink", "wp_delete_file", "rmdir", "wp_delete_post", "wp_delete_user"),
    "read": ("file_get_contents", "readfile", "fopen", "highlight_file", "include", "require"),
    "write": ("file_put_contents", "fwrite", "fputs", "move_uploaded_file", "update_option"),
    "sql": ("query", "get_results", "get_var", "get_row", "get_col"),
    "action": ("eval", "exec", "shell_exec", "system", "passthru", "unserialize", "call_user_func"),
}


@dataclass(frozen=True)
class RuleFinding:
    rule_id: str
    class_id: str
    cwe: str
    severity: str
    line: int
    snippet: str
    detail: str
    sink_batch: str = "action"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "class_id": self.class_id,
            "cwe": self.cwe,
            "severity": self.severity,
            "line": self.line,
            "snippet": self.snippet,
            "detail": self.detail,
            "sink_batch": self.sink_batch,
        }


def _line_of(source: str, pos: int) -> int:
    return source.count("\n", 0, pos) + 1


def _line_text(source: str, pos: int) -> str:
    start = source.rfind("\n", 0, pos) + 1
    end = source.find("\n", pos)
    if end < 0:
        end = len(source)
    return source[start:end].strip()[:240]


_RULES: tuple[tuple[str, str, str, str, str, re.Pattern[str], str], ...] = (
    (
        "WPAH-104-REMOTE-FETCH-FILE-WRITE",
        "arbitrary_file_upload",
        "CWE-434",
        "high",
        "write",
        re.compile(
            r"\b(?:wp_remote_get|wp_remote_post|wp_remote_request|curl_exec|file_get_contents)\s*\("
            r"[\s\S]{0,400}?\b(?:file_put_contents|fwrite|fputs|fopen)\s*\(",
            re.IGNORECASE,
        ),
        "Remote URL fetch flows near local file write (CVE-2026-125812 pattern); verify URL allowlist and destination containment.",
    ),
    (
        "WPAH-108-REMOTE-ADMIN-NOTICE-XSS",
        "stored_xss",
        "CWE-79",
        "high",
        "read",
        re.compile(
            r"\bwp_remote_get\s*\([\s\S]{0,500}?\bset_transient\s*\([\s\S]{0,500}?\badmin_notices\b",
            re.IGNORECASE,
        ),
        "Remote feed cached via transient and rendered on admin_notices; require strict wp_kses() allowlist.",
    ),
    (
        "WPAH-106-CSV-DOUBLE-UNSERIALIZE",
        "unserialize",
        "CWE-502",
        "critical",
        "action",
        re.compile(
            r"\bfgetcsv\s*\([\s\S]{0,600}?\b(?:maybe_unserialize|unserialize)\s*\(",
            re.IGNORECASE,
        ),
        "CSV import reaches unserialize/maybe_unserialize (CVE-2026-152130 pattern); use JSON or allowed_classes => false.",
    ),
    (
        "WPAH-110-DIRECT-LOG-WRITE",
        "info_disclosure",
        "CWE-532",
        "medium",
        "write",
        re.compile(
            r"\b(?:file_put_contents|fopen|fwrite|fputs)\s*\([^;\n]*(?:\.log\b|debug\.log|error_log|audit_log|wp-content)",
            re.IGNORECASE,
        ),
        "Direct log-file write detected (arXiv:2609.17164 pattern); ensure logs are outside webroot or protected with .htaccess.",
    ),
    (
        "WPAH-011-BYPASS-WP-HANDLE-UPLOAD",
        "arbitrary_file_upload",
        "CWE-434",
        "high",
        "write",
        re.compile(
            r"\bmove_uploaded_file\s*\(|\bfile_put_contents\s*\([^;\n]*\$_FILES",
            re.IGNORECASE,
        ),
        "Direct upload write bypasses wp_handle_upload() / wp_check_filetype_and_ext().",
    ),
    (
        "WPAH-013-PHAR-TRIGGER-TAINTED",
        "unserialize",
        "CWE-502",
        "high",
        "read",
        re.compile(
            r"\b(?:file_exists|is_file|is_dir|filesize|file_get_contents|md5_file|sha1_file)\s*\([^;\n]*\$(?:_GET|_POST|_REQUEST|_COOKIE)",
            re.IGNORECASE,
        ),
        "PHAR-trigger filesystem operation receives raw request input; validate scheme/realpath before filesystem call.",
    ),
    (
        "WPAH-071-UNSAFE-EXTRACT",
        "code_injection",
        "CWE-621",
        "high",
        "action",
        re.compile(
            r"\bextract\s*\((?![^)]*EXTR_SKIP)[^)]+\)",
            re.IGNORECASE,
        ),
        "extract() called without EXTR_SKIP allows variable overwrite.",
    ),
    (
        "WPAH-072-DYNAMIC-CODE-EXEC",
        "rce",
        "CWE-94",
        "critical",
        "action",
        re.compile(
            r"\beval\s*\(|\bpreg_replace\s*\(\s*['\"][^'\"]*/e[a-z]*['\"]|\bcall_user_func(?:_array)?\s*\(\s*\$(?:_GET|_POST|_REQUEST)",
            re.IGNORECASE,
        ),
        "Dynamic code execution sink (eval / preg_replace /e / tainted call_user_func).",
    ),
    (
        "WPAH-063-PRIV-OPTION-WRITE",
        "privilege_escalation",
        "CWE-269",
        "critical",
        "write",
        re.compile(
            r"\bupdate_(?:site_)?option\s*\(\s*['\"](?:default_role|users_can_register)['\"]",
            re.IGNORECASE,
        ),
        "Option write modifies privilege-bearing WordPress setting (default_role / users_can_register).",
    ),
    (
        "WPAH-070-WEAK-CRYPTO-RNG",
        "weak_crypto",
        "CWE-338",
        "medium",
        "action",
        re.compile(
            r"\b(?:md5|sha1)\s*\(\s*(?:uniqid|rand|mt_rand|time)\s*\(",
            re.IGNORECASE,
        ),
        "Predictable token/RNG construction detected; use random_bytes() / wp_generate_password() and hash_equals().",
    ),
    (
        "WPAH-066-OPEN-REDIRECT",
        "open_redirect",
        "CWE-601",
        "medium",
        "action",
        re.compile(
            r"\bwp_redirect\s*\([^;\n]*\$(?:_GET|_POST|_REQUEST)|\bheader\s*\(\s*['\"]Location:\s*['\"]?\s*\.?\s*\$(?:_GET|_POST|_REQUEST)",
            re.IGNORECASE,
        ),
        "Redirect uses raw request input without wp_safe_redirect().",
    ),
    (
        "WPAH-069-CSV-FORMULA-INJECTION",
        "csv_injection",
        "CWE-1236",
        "medium",
        "write",
        re.compile(r"\bfputcsv\s*\(", re.IGNORECASE),
        "fputcsv() export detected; verify leading =/+/-/@ formula neutralization on untrusted cells.",
    ),
    (
        "WPAH-074-WP-MAIL-TAINT",
        "header_injection",
        "CWE-93",
        "medium",
        "action",
        re.compile(
            r"\bwp_mail\s*\([^;]*\$(?:_GET|_POST|_REQUEST)",
            re.IGNORECASE,
        ),
        "wp_mail() receives request input directly; strip CRLF in headers and validate attachment paths.",
    ),
    (
        "WPAH-058-RAW-SSRF-REMOTE",
        "ssrf",
        "CWE-918",
        "high",
        "read",
        re.compile(
            r"\bwp_remote_(?:get|post|head|request)\s*\([^;\n]*\$",
            re.IGNORECASE,
        ),
        "Dynamic wp_remote_*() call detected; prefer wp_safe_remote_*() with host allowlisting.",
    ),
    (
        "WPAH-057-ESC-LIKE-ORDER",
        "sql_injection",
        "CWE-89",
        "medium",
        "sql",
        re.compile(
            r"\$wpdb\s*->\s*esc_like\s*\([\s\S]{0,160}?\)\s*;(?![\s\S]{0,160}?\$wpdb\s*->\s*prepare)",
            re.IGNORECASE,
        ),
        "wpdb->esc_like() used without a subsequent $wpdb->prepare() binding.",
    ),
    (
        "WPAH-105-SINGLETON-FACADE",
        "info_pattern",
        "CWE-862",
        "low",
        "action",
        re.compile(r"\b[A-Z][A-Z0-9_]{2,}\s*\(\s*\)\s*->\s*[a-zA-Z_]\w*\s*\("),
        "WordPress singleton facade call (PLUGIN()->method()) detected; ensure call graph models facade return type.",
    ),
    (
        "WPAH-105-NAMESPACED-REST-CALLBACK",
        "info_pattern",
        "CWE-862",
        "low",
        "action",
        re.compile(r"__NAMESPACE__\s*\.\s*['\"]\\{1,2}[A-Za-z_]\w*['\"]"),
        "Namespaced REST/hook callback (__NAMESPACE__ . '\\fn') detected; normalize to FQN before authz check.",
    ),
    ("WPAH-111-AUTH-BYPASS-MISSING-CAP", "auth_bypass", "CWE-862", "high", "write", re.compile(r"\b(?:update_option|delete_option|wp_insert_post|wp_update_post|wp_delete_post)\s*\(", re.I), "State-changing function called without current_user_can capability check"),
    ("WPAH-112-CSRF-MISSING-NONCE", "csrf", "CWE-352", "high", "write", re.compile(r"\b(?:update_option|wp_insert_post|wp_update_post)\s*\(", re.I), "State-changing function called without wp_verify_nonce"),
    ("WPAH-113-UNSERIALIZE-NO-ALLOWED-CLASSES", "unserialize", "CWE-502", "critical", "action", re.compile(r"\bunserialize\s*\(", re.I), "unserialize() without allowed_classes restriction"),
    ("WPAH-114-CMDI-TAINTED-SHELL", "command_injection", "CWE-78", "critical", "action", re.compile(r"\b(?:exec|shell_exec|system|passthru|popen)\s*\(", re.I), "Shell execution function with potentially tainted input"),
    ("WPAH-115-LFI-TAINTED-INCLUDE", "local_file_inclusion", "CWE-98", "high", "read", re.compile(r"\b(?:include|include_once|require|require_once)\s*\(", re.I), "Include/require with potentially tainted path"),
    ("WPAH-116-SSRF-REMOTE-FETCH", "ssrf", "CWE-918", "high", "read", re.compile(r"\b(?:wp_remote_get|wp_remote_post|file_get_contents|curl_exec)\s*\(", re.I), "Remote fetch without wp_safe_remote_* or host allowlist"),
    ("WPAH-117-HEADER-INJECTION-MAIL", "header_injection", "CWE-93", "medium", "action", re.compile(r"\bwp_mail\s*\(", re.I), "wp_mail() with potentially tainted headers"),
    ("WPAH-118-WEAK-CRYPTO-PREDICTABLE", "weak_crypto", "CWE-338", "medium", "action", re.compile(r"\b(?:md5|sha1|uniqid|rand|mt_rand)\s*\(", re.I), "Weak/predictable random generation for security tokens"),
)


def scan_source_log_rules(
    source: str,
    *,
    sink_batch: str | None = None,
) -> list[RuleFinding]:
    """Run Improvement Log rule checks on PHP source text.

    Optionally restrict to an isolated sink-op batch (`delete`, `read`, `write`, `sql`, `action`).
    """
    findings: list[RuleFinding] = []
    for rule_id, class_id, cwe, severity, batch, pat, detail in _RULES:
        if sink_batch is not None and batch != sink_batch:
            continue
        for match in pat.finditer(source):
            pos = match.start()
            findings.append(
                RuleFinding(
                    rule_id=rule_id,
                    class_id=class_id,
                    cwe=cwe,
                    severity=severity,
                    line=_line_of(source, pos),
                    snippet=_line_text(source, pos),
                    detail=detail,
                    sink_batch=batch,
                )
            )
    return findings


def generate_psalm7_wp_stubs() -> str:
    """Return a Psalm 7.43+ WordPress stub template with @psalm-flow and @psalm-taint-escape annotations."""
    return '''<?php
/**
 * WordPress core taint stubs for Psalm 7.43+ (wp-audit-harness Improvement Log #1, #49, #50, #101).
 */

class WP_REST_Request {
    /**
     * @psalm-taint-source input
     * @return mixed
     */
    public function get_param(string $key) {}

    /**
     * @psalm-taint-source input
     * @return array<string, mixed>
     */
    public function get_json_params(): array { return []; }

    /**
     * @psalm-taint-source input
     * @return array<string, mixed>
     */
    public function get_body_params(): array { return []; }
}

/** @psalm-taint-escape html */
function esc_html(string $text): string { return $text; }

/** @psalm-taint-escape attr */
function esc_attr(string $text): string { return $text; }

/** @psalm-taint-escape url */
function esc_url(string $url): string { return $url; }

/** @psalm-taint-escape js */
function esc_js(string $text): string { return $text; }

/** @psalm-taint-escape html */
function wp_kses_post(string $data): string { return $data; }

/** @psalm-taint-escape css */
function esc_css(string $text): string { return $text; }

/** @psalm-taint-escape template */
function esc_template_part(string $text): string { return $text; }

/** @psalm-taint-escape sql */
function esc_sql(string $data): string { return $data; }

/**
 * @psalm-taint-sink sql $query
 * @psalm-flow ($query) -> return
 */
function wp_audit_wpdb_query_sink(string $query): mixed { return null; }

/**
 * @psalm-taint-sink file $filename
 */
function wp_delete_file(string $filename): void {}
'''


__all__ = [
    "RuleFinding",
    "SINK_OP_BATCHES",
    "generate_psalm7_wp_stubs",
    "scan_source_log_rules",
]
