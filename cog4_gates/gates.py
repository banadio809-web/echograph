"""Eight receipt-backed deterministic kill gates (G1–G8).

Strictly defensive static-analysis false-positive elimination.
Each gate inspects a normalized CandidatePath (and optional source context)
and either returns GateDecision.kill(...) with a stable reason_code and
fp_sig_hash, or GateDecision.keep_open() so surviving candidates proceed to Cog 5.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Callable

from .ledger import compute_fp_sig_hash
from .semantic_evidence import (
    AGENT_KILL_REQUIREMENTS,
    BLOCKLIST_AS_KILLING,
    DANGEROUS_KEY_SUFFIXES,
    DANGEROUS_XML_FLAGS,
    ENHANCED_SANITIZERS_BY_CLASS,
    EXTRACT_PATTERN,
    HIGH_RISK_KEY_PATTERNS,
    PARSE_STR_NO_ARRAY,
    PARSE_STR_TWO_ARG,
    SAFE_OPTION_NAMES,
    SAFE_XML_FLAGS,
    SHORTCODE_PATTERNS,
    SHORTCODE_SINK_CLASS,
    SLASH_STATE_EVIDENCE,
    SLASH_STATE_TRACKING,
    SINK_CLASS_PROFILES,
    STORAGE_COMPLETE_READERS,
    STORAGE_COMPLETE_WRITERS,
    STORAGE_JOIN_KEYS,
    STORAGE_PROVENANCE_GRAPH,
    STORAGE_READERS,
    STORAGE_WRITERS,
    TYPE_EVIDENCE,
    WP_REDIRECT_EVIDENCE,
    WITNESS_CONFIDENCE_ADJUSTMENT,
    adjust_confidence,
    adjust_confidence_with_witnesses,
    detect_second_order_flow,
    detect_wordpress_sink_patterns,
    fingerprint_evidence_summary,
    generate_sarif_finding,
    get_enhanced_evidence_type,
    get_slash_state_evidence,
    get_sink_class_precision,
    get_type_evidence,
    integrate_phpstan_evidence,
    semantic_fingerprint,
    update_sink_class_stats,
    validate_agent_kill_recommendation,
)

# Dec-Jan window constants - defined locally to avoid circular import with builtin_scanner
# These are the 7 Wordfence Standard accepted classes during the Dec 15 - Jan 15 high-threat window
WORDFENCE_DECJAN_ACCEPTED_CLASSES = frozenset({
    "rce",
    "arbitrary_file_upload",
    "arbitrary_file_read",
    "arbitrary_file_deletion",
    "arbitrary_options_update",
    "auth_bypass",
    "priv_esc",
})

# CWE mapping for Dec-Jan accepted classes
WORDFENCE_DECJAN_CWE_MAP = {
    "rce": "CWE-78",
    "arbitrary_file_upload": "CWE-434",
    "arbitrary_file_read": "CWE-22",
    "arbitrary_file_deletion": "CWE-22",
    "arbitrary_options_update": "CWE-862",
    "auth_bypass": "CWE-287",
    "priv_esc": "CWE-269",
}
from .models import CandidatePath, GateDecision

# ---------------------------------------------------------------------------
# Wordfence Dec 15 - Jan 15 high-threat window: only these seven classes
# are accepted by Wordfence Standard (unauth/Subscriber/Customer,
# 1,000+ active installs). Everything else is auto-rejected.
# ---------------------------------------------------------------------------
WORDFENCE_DECJAN_MODE = True


def set_wordfence_decjan_mode(enabled: bool) -> None:
    """Enable or disable the Dec 15 - Jan 15 high-threat window scope filter.

    When enabled, G0 auto-kills any candidate whose class_id is not one of
    the six Wordfence Standard accepted classes (fail-closed).
    """
    global WORDFENCE_DECJAN_MODE
    WORDFENCE_DECJAN_MODE = bool(enabled)


# ---------------------------------------------------------------------------
# Shared patterns (strictly defensive static guard detection)
# ---------------------------------------------------------------------------

EXCLUDED_VENDOR_SEGMENTS = (
    "freemius",
    "vendor",
    "vendors",
    "vendor_prefixed",
    "vendor-prefixed",
    "action-scheduler",
    "jetpack_vendor",
    "node_modules",
)

# WordPress Capabilities Hierarchy:
# manage_options (Admin) > manage_woocommerce (Shop Manager) > 
# edit_others_posts (Editor) > edit_published_posts (Author) > 
# edit_posts (Contributor) > read (Subscriber)
HIGH_CAP_RE = re.compile(
    r"current_user_can\s*\(\s*['\"]("
    r"manage_options|manage_woocommerce|manage_network|manage_network_options|"
    r"install_plugins|activate_plugins|edit_plugins|delete_plugins|"
    r"edit_themes|edit_users|delete_users|promote_users|create_users|"
    r"edit_others_posts|delete_others_posts|unfiltered_html|administrator"
    r")['\"]",
    re.IGNORECASE,
)

LOW_CAP_RE = re.compile(
    r"current_user_can\s*\(\s*['\"]("
    r"read|edit_posts|edit_published_posts|upload_files|publish_posts"
    r")['\"]",
    re.IGNORECASE,
)

# Sanitizers are evidence only in the vulnerability context they actually protect.
SANITIZERS_BY_CLASS = {
    "sql_injection": (r"\b(?:absint|intval|floatval)\s*\(", "absint_clears_sql"),
    "sqli": (r"\b(?:absint|intval|floatval)\s*\(", "absint_clears_sql"),
    "xss": (r"\b(?:esc_html|esc_attr|esc_js|esc_url|absint|intval|wp_kses_post|wp_kses|htmlspecialchars|htmlentities)\s*\(", "xss_evidence"),
    "reflected_xss": (r"\b(?:esc_html|esc_attr|esc_js|esc_url|absint|intval|wp_kses_post|wp_kses|htmlspecialchars|htmlentities)\s*\(", "xss_evidence"),
    "stored_xss": (r"\b(?:esc_html|esc_attr|esc_js|esc_url|absint|intval|wp_kses_post|wp_kses|htmlspecialchars|htmlentities)\s*\(", "xss_evidence"),
    "local_file_inclusion": (r"\b(?:basename|sanitize_file_name|sanitize_key)\s*\(", "basename_partial_evidence"),
    "lfi": (r"\b(?:basename|sanitize_file_name|sanitize_key)\s*\(", "basename_partial_evidence"),
    "path_traversal": (r"\b(?:basename|sanitize_file_name|sanitize_key)\s*\(", "basename_partial_evidence"),
    "arbitrary_file_deletion": (r"\bbasename\s*\(", "basename_partial_evidence"),
    "file_deletion": (r"\bbasename\s*\(", "basename_partial_evidence"),
    "arbitrary_options_update": (r"\b(?:sanitize_key|sanitize_text_field|absint|intval)\s*\(", "option_key_evidence"),
    "options_update": (r"\b(?:sanitize_key|sanitize_text_field|absint|intval)\s*\(", "option_key_evidence"),
    "ssrf": (r"\b(?:wp_safe_remote_get|wp_safe_remote_post|wp_safe_remote_head|wp_safe_remote_request|wp_http_validate_url)\s*\(", "ssrf_safe_remote"),
    "open_redirect": (r"\b(?:wp_safe_redirect|wp_validate_redirect)\s*\(", "open_redirect_safe"),
    "rce": (r"\b(?:escapeshellarg|escapeshellcmd)\s*\(", "shell_escape_evidence"),
    "command_injection": (r"\b(?:escapeshellarg|escapeshellcmd)\s*\(", "shell_escape_evidence"),
    "unserialize": (r"\ballowed_classes\s*=>\s*(?:false|\[\])\b", "allowed_classes_false"),
    "weak_crypto": (r"\b(?:random_bytes|hash_equals|wp_generate_password|wp_rand)\s*\(", "crypto_evidence"),
    "header_injection": (r"\b(?:sanitize_text_field|str_replace)\s*\(", "crlf_strip_evidence"),
    "file_upload": (r"\b(?:wp_handle_upload|wp_check_filetype|wp_check_filetype_and_ext)\s*\(", "upload_validation_evidence"),
    "broken_access_control": (r"\b(?:current_user_can|is_user_logged_in|check_ajax_referer|wp_verify_nonce)\s*\(", "auth_guard_evidence"),
    "privilege_escalation": (r"\b(?:current_user_can|is_user_logged_in)\s*\(", "auth_guard_evidence"),
    "csv_injection": (r"\bfputcsv\s*\(", "csv_safe_evidence"),
}

# ---------------------------------------------------------------------------
# Sanitizer evidence typed per vulnerability type
# ---------------------------------------------------------------------------
SANITIZER_EVIDENCE: dict[str, dict[str, str]] = {
    "absint": {"sql": "clears", "numeric_id": "clears"},
    "intval": {"sql": "clears", "numeric_id": "clears"},
    "floatval": {"sql": "clears", "numeric_id": "clears"},
    "sanitize_text_field": {
        "sql": "does_not_clear", "shortcode": "does_not_clear",
        "path": "does_not_clear", "redirect": "does_not_clear",
        "file_deletion": "does_not_clear", "arbitrary_file_deletion": "does_not_clear",
    },
    "sanitize_key": {"key_selection": "does_not_clear", "option_key": "option_key_evidence"},
    "esc_html": {
        "xss": "clears", "output_escaping": "clears", "shortcode": "does_not_clear",
        "path": "does_not_clear", "redirect": "does_not_clear",
    },
    "esc_attr": {"xss": "clears", "shortcode": "does_not_clear", "path": "does_not_clear", "redirect": "does_not_clear"},
    "esc_js": {"xss": "clears"},
    "esc_url": {"xss": "clears", "open_redirect_host": "does_not_clear"},
    "wp_kses_post": {"xss": "clears"},
    "wp_kses": {"xss": "clears"},
    "htmlspecialchars": {"xss": "clears"},
    "htmlentities": {"xss": "clears"},
    "basename": {"path": "basename_partial_evidence"},
    "wp_safe_redirect": {"open_redirect_host": "clears"},
    "wp_verify_nonce": {"csrf": "clears", "authorization": "does_not_clear"},
    "current_user_can": {"authorization": "clears", "output_escaping": "does_not_clear"},
    "allowlist_lookup": {
        "key_selection": "clears", "path_selection": "clears",
        "callable_selection": "clears",
    },
}

# Helper to get vulnerability-typed sanitizer evidence
def get_sanitizer_evidence(sanitizer_name: str, vulnerability_type: str) -> str:
    """Get the evidence type for a given sanitizer and vulnerability class."""
    evidence = SANITIZER_EVIDENCE.get(sanitizer_name.lower().strip(), {})
    return evidence.get(vulnerability_type.lower().strip(), "unknown")


OBJECT_AUTHZ_PROOF_RE = re.compile(
    r"("
    r"hash_equals\s*\("
    r"|hash_hmac\s*\("
    r"|openssl_verify\s*\("
    r"|sodium_crypto_"
    r"|jwt_decode|JWT::decode"
    r"|oauth_verify|verify_signature"
    r"|->post_author\s*===?\s*(?:get_current_user_id\s*\(\s*\)|\$user_id)"
    r"|get_current_user_id\s*\(\s*\)\s*===?\s*\$[a-zA-Z0-9_]+->post_author"
    r"|current_user_can\s*\(\s*['\"](?:edit_post|delete_post|edit_user)['\"]\s*,\s*\$[a-zA-Z0-9_]+"
    r")",
    re.IGNORECASE,
)

OWNERSHIP_OR_CRYPTO_GUARD_RE = OBJECT_AUTHZ_PROOF_RE

ALLOWLIST_GUARD_RE = re.compile(
    r"in_array\s*\(\s*[^,]+,\s*(?:\$[a-zA-Z0-9_]*allow[a-zA-Z0-9_]*|\[[^\]]+\])\s*,\s*true\s*\)",
    re.IGNORECASE,
)

REQUEST_INPUT_RE = re.compile(
    r"(\$_GET|\$_POST|\$_REQUEST|\$_COOKIE|\$_SERVER|\$_FILES|"
    r"php://input|get_param\s*\(|get_json_params\s*\(|get_body_params\s*\(|"
    r"get_query_params\s*\(|WP_REST_Request)",
    re.IGNORECASE,
)

# Internal option name patterns (counters, locks, migrations, versions)
INTERNAL_OPTION_RE = re.compile(
    r"^(?:_transient_|_site_transient_)|"
    r"(?:_lock|_locked|_counter|_count|_version|_db_version|_migrated|_migration|"
    r"_schema_version|_flush_rewrite|_activated|_installed|_dismissed|_notice|"
    r"_cron_last|_last_run|_timestamp|_step|_batch_id)$",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def canonicalize_path(path: str) -> str:
    """Normalize OS path separators and collapse redundant segments."""
    cleaned = path.replace("\\", "/").lstrip("./")
    parts = [p for p in PurePosixPath(cleaned).parts if p not in ("", ".")]
    return "/".join(parts)


def _kill(
    candidate: CandidatePath,
    gate_id: str,
    reason_code: str,
    detail: str,
    evidence: dict[str, object] | None = None,
) -> GateDecision:
    sig_source = candidate.snippet or f"{candidate.source_node}->{candidate.sink_node}"
    fp_sig = compute_fp_sig_hash(candidate.class_id, gate_id, reason_code, sig_source)
    ev = {
        "file": canonicalize_path(candidate.canonical_file),
        "line": candidate.line,
        "gate": gate_id,
        "reason_code": reason_code,
        "detail": detail,
        **(evidence or {}),
    }
    return GateDecision.kill(
        gate_id=gate_id,
        reason_code=reason_code,
        detail=detail,
        fp_sig_hash=fp_sig,
        evidence=ev,
    )


def _combined_text(candidate: CandidatePath) -> str:
    return "\n".join(filter(None, [candidate.context, candidate.snippet]))



# ---------------------------------------------------------------------------
# Context assignment resolution (shadow-3 precision tuning, 2026-12-20)
# The 125 open candidates on 20 known-clean/gated plugins were dominated
# by sinks whose argument is provably static from the 12-line context:
# $table = $wpdb->prefix . 'x'; $asset_file = CONST . 'x.php';
# $offer_key = 'literal'; foreach (['a','b'] as $setting) update_option(
# 'pre_' . $setting, ...). Resolve those shapes generically; a variable
# assigned from request input anywhere in context is never resolved.
# ---------------------------------------------------------------------------

def _context_assignments(text: str, var: str) -> list[str]:
    """RHS expressions assigned to $var in context (excluding .= and ==)."""
    pat = re.compile(
        r"\$" + re.escape(var) + r"\s*=(?![=>])\s*([^;]+);", re.IGNORECASE
    )
    return [m.group(1).strip() for m in pat.finditer(text)]


def _rhs_is_static(rhs: str) -> bool:
    """RHS made only of literals, constants, $wpdb->table props, i18n."""
    # Simple concatenation: 'a' . 'b' . $wpdb->prefix
    if "." in rhs:
        parts = [p.strip() for p in rhs.split(".")]
        if all(_rhs_is_static(p) for p in parts):
            return True

    # Ternary with literal branches: cond ? 'a' : '' (cond may use vars)
    tern = re.search(r"\?\s*(?:'[^'$]*'|\"[^\"$]*\"|true|false|null|\d+)\s*:\s*(?:'[^'$]*'|\"[^\"$]*\"|true|false|null|\d+)\s*$", rhs)
    if tern and not REQUEST_INPUT_RE.search(rhs[tern.start():]):
        return True
    if REQUEST_INPUT_RE.search(rhs):
        return False
    
    # Literals and numbers
    if re.match(r"^(?:'[^'$]*'|\"[^\"$]*\"|true|false|null|\d+)$", rhs, re.IGNORECASE):
        return True

    stripped = re.sub(r"'[^']*'|\"[^\"]*\"", "''", rhs)
    stripped = re.sub(r"\$wpdb\s*->\s*[a-zA-Z_]\w*", "TBL", stripped)
    stripped = re.sub(
        r"\b(?:__|_e|_x|_n|esc_html__|esc_attr__|get_current_blog_id|"
        r"absint|intval|floatval)\s*\([^)]*\)",
        "''",
        stripped,
        flags=re.IGNORECASE,
    )
    # Remaining variables / calls mean the value is not provably static.
    return "$" not in stripped and not re.search(r"[a-zA-Z_]\w*\s*\(", stripped)


def _var_resolves_static(text: str, var: str) -> bool:
    rhs_list = _context_assignments(text, var)
    return bool(rhs_list) and all(_rhs_is_static(rhs) for rhs in rhs_list)



def _first_call_arg(snippet: str, func_pattern: str) -> str | None:
    """First argument of func(...) with balanced parens/quotes, or None."""
    m = re.search(func_pattern + r"\s*\(", snippet, re.IGNORECASE)
    if not m:
        return None
    i = m.end()
    depth = 1
    quote = ""
    start = i
    while i < len(snippet):
        ch = snippet[i]
        if quote:
            if ch == quote and snippet[i - 1] != "\\":
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return snippet[start:i].strip()
        elif ch == "," and depth == 1:
            return snippet[start:i].strip()
        i += 1
    return snippet[start:].strip() or None


def _call_arguments(snippet: str, func_pattern: str) -> list[str]:
    """Return balanced arguments for the first matching call expression."""
    match = re.search(func_pattern + r"\s*\(", snippet, re.IGNORECASE)
    if not match:
        return []
    args: list[str] = []
    depth = 1
    quote = ""
    start = index = match.end()
    while index < len(snippet):
        char = snippet[index]
        if quote:
            if char == quote and snippet[index - 1] != "\\":
                quote = ""
        elif char in "'\"`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                tail = snippet[start:index].strip()
                if tail:
                    args.append(tail)
                return args
        elif char == "," and depth == 1:
            args.append(snippet[start:index].strip())
            start = index + 1
        index += 1
    return args


def _matching_delimiter(text: str, open_index: int, opening: str, closing: str) -> int | None:
    depth = 0
    quote = ""
    escaped = False
    for index in range(open_index, len(text)):
        char = text[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in "'\"`":
            quote = char
        elif char == opening:
            depth += 1
        elif char == closing:
            depth -= 1
            if depth == 0:
                return index
    return None


def _candidate_source_text(candidate: CandidatePath) -> tuple[str, int]:
    snippet = (candidate.snippet or candidate.sink_node).strip()
    text = candidate.context or ""
    if snippet and snippet not in text:
        text = f"{text}\n{snippet}" if text else snippet
    if not snippet:
        return text, -1
    context_start_line = candidate.metadata.get("context_start_line")
    if isinstance(context_start_line, int) and candidate.context:
        lines = text.splitlines(keepends=True)
        line_index = candidate.line - context_start_line
        if 0 <= line_index < len(lines):
            line_offset = sum(len(line) for line in lines[:line_index])
            position = text.find(snippet, line_offset)
            next_line_offset = line_offset + len(lines[line_index])
            if position >= line_offset and position < next_line_offset:
                return text, position
    return text, text.find(snippet)


def _if_branch(text: str, if_match: re.Match[str]) -> tuple[str, int, int] | None:
    open_index = text.find("(", if_match.start(), if_match.end())
    if open_index < 0:
        return None
    close_index = _matching_delimiter(text, open_index, "(", ")")
    if close_index is None:
        return None
    body_start = close_index + 1
    while body_start < len(text) and text[body_start].isspace():
        body_start += 1
    if body_start < len(text) and text[body_start] == "{":
        body_end = _matching_delimiter(text, body_start, "{", "}")
        if body_end is None:
            return None
        return text[open_index + 1:close_index], body_start + 1, body_end
    semicolon = text.find(";", body_start)
    if semicolon < 0:
        return None
    return text[open_index + 1:close_index], body_start, semicolon + 1


def _is_single_halting_statement(body: str) -> bool:
    return bool(
        re.fullmatch(
            r"\s*(?:return\b[^;]*;|exit\b\s*(?:\([^;]*\))?\s*;|"
            r"die\s*\([^;]*\)\s*;|wp_die\s*\([^;]*\)\s*;|throw\b[^;]*;)\s*",
            body,
            re.IGNORECASE | re.DOTALL,
        )
    )


def _condition_dominates_sink(
    candidate: CandidatePath,
    condition_matcher: Callable[[str], tuple[bool, bool]],
) -> bool:
    text, sink_pos = _candidate_source_text(candidate)
    if sink_pos < 0:
        return False
    for if_match in re.finditer(r"\bif\s*\(", text, re.IGNORECASE):
        parsed = _if_branch(text, if_match)
        if parsed is None:
            continue
        condition, body_start, body_end = parsed
        matched, negated = condition_matcher(condition)
        if not matched:
            continue
        if not negated and body_start <= sink_pos < body_end:
            return True
        if negated and sink_pos > body_end and _is_single_halting_statement(text[body_start:body_end]):
            after_guard = text[body_end + 1:sink_pos]
            if not re.match(r"\s*else\b", after_guard, re.IGNORECASE):
                return True
    return False


def _capability_condition(condition: str) -> tuple[bool, bool]:
    capability = HIGH_CAP_RE.search(condition)
    if capability is None:
        return False, False
    normalized = re.sub(r"\s+", "", condition)
    while normalized.startswith("(") and normalized.endswith(")"):
        closing = _matching_delimiter(normalized, 0, "(", ")")
        if closing != len(normalized) - 1:
            break
        normalized = normalized[1:-1]
    cap_call = re.sub(r"\s+", "", capability.group(0)) + ")"
    negated = normalized.startswith("!")
    expression = normalized[1:] if negated else normalized
    return expression.lower() == cap_call.lower(), negated


def _literal_allowlist_values(expression: str, text: str) -> list[str] | None:
    expression = expression.strip()
    if re.fullmatch(r"\$[A-Za-z_]\w*", expression):
        assignments = _context_assignments(text, expression[1:])
        if not assignments:
            return None
        resolved: list[str] = []
        for rhs in assignments:
            values = _literal_allowlist_values(rhs, "")
            if values is None:
                return None
            resolved.extend(values)
        return resolved
    if expression.startswith("[") and expression.endswith("]"):
        content = expression[1:-1].strip()
        if not content:
            return None
        parts = _split_call_arguments(content)
    elif re.match(r"^array\s*\(", expression, re.IGNORECASE):
        parts = _call_arguments(expression, r"array")
        if not parts:
            return None
    else:
        return None
    values: list[str] = []
    for part in parts:
        value = part.strip()
        if "=>" in value:
            return None
        literal = re.fullmatch(r"(['\"])(.*?)\1|\d+", value, re.DOTALL)
        if literal is None:
            return None
        values.append(literal.group(2) if literal.group(2) is not None else value)
    return values or None


def _split_call_arguments(content: str) -> list[str]:
    args: list[str] = []
    start = depth = 0
    quote = ""
    escaped = False
    for index, char in enumerate(content):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in "'\"`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}" and depth:
            depth -= 1
        elif char == "," and depth == 0:
            args.append(content[start:index].strip())
            start = index + 1
    tail = content[start:].strip()
    if tail:
        args.append(tail)
    return args


def _request_source_tokens(expression: str) -> set[str]:
    tokens: set[str] = set()
    superglobal = r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)"
    for match in re.finditer(superglobal + r"\s*\[\s*([^\]]+)\s*\]", expression, re.IGNORECASE):
        key = re.sub(r"\s+", "", match.group(1)).lower()
        tokens.add(f"{match.group(0).split('[', 1)[0].lower()}[{key}]")
    for match in re.finditer(superglobal + r"(?!\s*\[)", expression, re.IGNORECASE):
        tokens.add(f"{match.group(0).lower()}[*]")
    for match in re.finditer(
        r"(?:->\s*)?(get_param|get_json_params|get_body_params|get_query_params)\s*\(\s*(['\"])(.*?)\2\s*\)",
        expression,
        re.IGNORECASE,
    ):
        tokens.add(f"{match.group(1).lower()}:{match.group(3).lower()}")
    for match in re.finditer(r"\bphp://input\b", expression, re.IGNORECASE):
        tokens.add("php://input")
    if not tokens and re.search(r"\bWP_REST_Request\b", expression):
        tokens.add("wp_rest_request:*")
    return tokens


def _source_tokens_overlap(left: set[str], right: set[str]) -> bool:
    for first in left:
        for second in right:
            if first == second:
                return True
            if first.endswith("[*]") and second.startswith(first[:-3] + "["):
                return True
            if second.endswith("[*]") and first.startswith(second[:-3] + "["):
                return True
            if first == "wp_rest_request:*" and second.startswith("get_"):
                return True
            if second == "wp_rest_request:*" and first.startswith("get_"):
                return True
    return False


def _expression_source_tokens(expression: str, text: str, depth: int = 0) -> set[str]:
    tokens = _request_source_tokens(expression)
    if depth >= 2:
        return tokens
    for variable in re.findall(r"\$([A-Za-z_]\w*)", expression):
        for rhs in _context_assignments(text, variable):
            tokens.update(_expression_source_tokens(rhs, text, depth + 1))
    return tokens


def _allowlist_condition(candidate: CandidatePath, condition: str) -> tuple[bool, bool]:
    call = re.search(r"!\s*in_array\s*\(|\bin_array\s*\(", condition, re.IGNORECASE)
    if call is None:
        return False, False
    negated = call.group(0).lstrip().startswith("!")
    args = _call_arguments(condition[call.start():], r"(?:!\s*in_array|in_array)")
    if len(args) < 3 or args[2].strip().lower() != "true":
        return False, False
    text, _ = _candidate_source_text(candidate)
    values = _literal_allowlist_values(args[1], text)
    if not values or any(_is_dangerous_key_name(value) for value in values):
        return False, False
    sink_tokens = _expression_source_tokens(candidate.snippet or candidate.sink_node, text)
    tested_tokens = _expression_source_tokens(args[0], text)
    if not sink_tokens or not tested_tokens or not _source_tokens_overlap(sink_tokens, tested_tokens):
        return False, False
    return True, negated


def _capability_guard_dominates(candidate: CandidatePath) -> bool:
    # Quick-wins S8.5: prefer a guard_prover proof when one is attached
    # (evidence_wiring attaches guard_proofs); fall back to the text check.
    proof = candidate.metadata.get("guard_proof")
    if isinstance(proof, dict) and proof:
        if proof.get("verdict") == "dominating_guard" and proof.get("decision") == "kill":
            return True
        if proof.get("verdict") == "no_dominating_guard":
            return False
    return _condition_dominates_sink(candidate, _capability_condition)


def _guard_prover_kill(candidate: CandidatePath) -> bool:
    """True iff an attached guard_prover record proves a dominating guard."""
    proof = candidate.metadata.get("guard_proof")
    return bool(
        isinstance(proof, dict)
        and proof.get("verdict") == "dominating_guard"
        and proof.get("decision") == "kill"
        and proof.get("dominating_guards")
    )


def _attacker_role_guard_proven(candidate: CandidatePath, capability: str) -> bool:
    proof = candidate.metadata.get("attacker_role_evidence")
    roles = {str(role).strip().lower() for role in candidate.attack_roles if str(role).strip()}
    if not isinstance(proof, dict) or not roles or not isinstance(proof.get("attacker_roles"), list):
        return False
    proven_roles = {
        str(role).strip().lower()
        for role in proof.get("attacker_roles", [])
        if str(role).strip()
    }
    return bool(
        proof.get("provenance") in {"cog2_eligibility", "cog3_graph"}
        and str(proof.get("capability", "")).lower() == capability.lower()
        and proof.get("roles_verified") is True
        and proof.get("cannot_satisfy") is True
        and proof.get("citations_verified") is True
        and proven_roles == roles
    )


def _allowlist_guard_dominates(candidate: CandidatePath) -> bool:
    return _condition_dominates_sink(candidate, lambda condition: _allowlist_condition(candidate, condition))


def _wpdb_prepare_call_proven_safe(expression: str, candidate: CandidatePath) -> bool:
    expression = expression.strip()
    match = re.match(r"\$wpdb\s*->\s*prepare\s*\(", expression, re.IGNORECASE)
    if match is None:
        return False
    open_index = expression.find("(", match.start(), match.end())
    close_index = _matching_delimiter(expression, open_index, "(", ")")
    if close_index is None or expression[close_index + 1:].strip():
        return False
    args = _call_arguments(expression, r"\$wpdb\s*->\s*prepare")
    if len(args) < 2:
        return False
    format_string = args[0].strip()
    if not re.fullmatch(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"", format_string, re.DOTALL):
        return False
    sql_format = format_string[1:-1]
    # Double-quoted PHP strings interpolate variables directly into the SQL
    # template before $wpdb->prepare() sees placeholders.
    if format_string.startswith('"'):
        sql_without_wpdb_props = re.sub(
            r"\{\$wpdb\s*->\s*[a-zA-Z_]\w*\}|\$wpdb\s*->\s*[a-zA-Z_]\w*",
            "TBL",
            sql_format,
        )
        if re.search(r"(?<!\\)\$[A-Za-z_{]", sql_without_wpdb_props):
            return False
    placeholders: list[str] = []
    index = 0
    while index < len(sql_format):
        if sql_format[index] != "%":
            index += 1
            continue
        if index + 1 < len(sql_format) and sql_format[index + 1] == "%":
            index += 2
            continue
        if index + 1 >= len(sql_format) or sql_format[index + 1] not in "sdfi":
            return False
        placeholders.append(sql_format[index + 1])
        index += 2
    if not placeholders or len(args) != len(placeholders) + 1:
        return False
    if any(re.search(r"\$wpdb\s*->\s*prepare\s*\(", value, re.IGNORECASE) for value in args[1:]):
        return False
    if "i" in placeholders:
        version = str(
            candidate.metadata.get("wordpress_version")
            or candidate.metadata.get("wp_version")
            or ""
        )
        version_match = re.search(r"(\d+)\.(\d+)", version)
        if version_match is None or tuple(map(int, version_match.groups())) < (6, 2):
            return False
    if re.search(r"\bLIKE\b", sql_format, re.IGNORECASE):
        if any(not re.search(r"\besc_like\s*\(", value, re.IGNORECASE) for value in args[1:]):
            return False
    return True


def _wpdb_query_is_parameterized(candidate: CandidatePath, text: str, snippet: str) -> bool:
    query_args = _call_arguments(
        snippet,
        r"\$wpdb\s*->\s*(?:query|get_results|get_var|get_row|get_col)",
    )
    if not query_args:
        return False
    query_expression = query_args[0].strip()
    if _wpdb_prepare_call_proven_safe(query_expression, candidate):
        return True
    variable = re.fullmatch(r"\$([A-Za-z_]\w*)", query_expression)
    if variable is None:
        return False
    assignments = _context_assignments(text, variable.group(1))
    return bool(assignments) and all(
        _wpdb_prepare_call_proven_safe(rhs, candidate) for rhs in assignments
    )


def _literal_sql_map_values(expression: str) -> list[str] | None:
    expression = expression.strip()
    if expression.startswith("[") and expression.endswith("]"):
        content = expression[1:-1]
    elif re.match(r"^array\s*\(", expression, re.IGNORECASE):
        open_index = expression.find("(")
        close_index = _matching_delimiter(expression, open_index, "(", ")")
        if close_index != len(expression.rstrip()) - 1:
            return None
        content = expression[open_index + 1:close_index]
    else:
        return None
    entries = _split_call_arguments(content)
    if not entries:
        return None
    literal = r"(?:'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\")"
    values: list[str] = []
    for entry in entries:
        pair = re.fullmatch(rf"\s*{literal}\s*=>\s*({literal})\s*", entry, re.DOTALL)
        if pair is None or "$" in pair.group(1):
            return None
        values.append(pair.group(1))
    return values


def _wpdb_query_is_static_map_lookup(candidate: CandidatePath, text: str, snippet: str) -> bool:
    args = _call_arguments(
        snippet,
        r"\$wpdb\s*->\s*(?:query|get_results|get_var|get_row|get_col)",
    )
    if not args:
        return False
    lookup = re.match(r"\$([A-Za-z_]\w*)\s*\[", args[0].strip())
    if lookup is None:
        return False
    name = lookup.group(1)
    lookup_expression = args[0].strip()
    open_index = lookup_expression.find("[", lookup.start(), lookup.end())
    close_index = _matching_delimiter(lookup_expression, open_index, "[", "]")
    if close_index != len(lookup_expression) - 1 or not lookup_expression[open_index + 1:close_index].strip():
        return False
    assignments = _context_assignments(text, name)
    if len(assignments) != 1 or _literal_sql_map_values(assignments[0]) is None:
        return False
    if re.search(rf"\${re.escape(name)}\s*\[[^\]]+\]\s*(?:\.=|\+=|=(?!=))", text):
        return False
    if re.search(
        rf"\b(?:array_push|array_unshift|array_pop|array_shift|sort|rsort|shuffle)\s*\(\s*\${re.escape(name)}\b",
        text,
        re.IGNORECASE,
    ):
        return False
    return True


def _is_dangerous_key_name(value: str) -> bool:
    normalized = value.strip().strip("'\" `").lower()
    normalized = re.sub(r"[^a-z0-9_]+", "_", normalized).strip("_")
    return any(normalized == key or normalized.endswith("_" + key) for key in HIGH_RISK_KEY_PATTERNS) or any(
        normalized.endswith(suffix) for suffix in DANGEROUS_KEY_SUFFIXES
    )


def _is_dangerous_key_expr(expr: str, text: str) -> bool:
    if _is_dangerous_key_name(expr):
        return True
    if re.search(r"['\"][^'\"]*(?:capabilities|user_level|administrator|editor|role)[^'\"]*['\"]", expr, re.IGNORECASE):
        return True
    for variable in re.findall(r"\$([A-Za-z_]\w*)", expr):
        for rhs in _context_assignments(text, variable):
            if _is_dangerous_key_name(rhs) or re.search(
                r"['\"][^'\"]*(?:capabilities|user_level|administrator|editor|role)[^'\"]*['\"]",
                rhs,
                re.IGNORECASE,
            ):
                return True
    return False


def _var_is_literal_foreach(text: str, var: str) -> bool:
    """$var iterates a literal array (inline or via a static assignment)."""
    m = re.search(
        r"foreach\s*\(\s*(.+?)\s+as\s+(?:\$[a-zA-Z_]\w*\s*=>\s*)?\$"
        + re.escape(var) + r"\b",
        text,
        re.IGNORECASE | re.DOTALL,
    )
    if not m:
        return False
    source = m.group(1).strip()
    if re.match(r"^(?:array\s*\(|\[)", source, re.IGNORECASE):
        return not REQUEST_INPUT_RE.search(source) and "$" not in re.sub(
            r"'[^']*'|\"[^\"]*\"", "", source
        )
    var_m = re.match(r"^\$([a-zA-Z_]\w*)$", source)
    if var_m:
        rhs_list = _context_assignments(text, var_m.group(1))
        return bool(rhs_list) and all(
            re.match(r"^(?:array\s*\(|\[)", rhs) and _rhs_is_static(rhs)
            for rhs in rhs_list
        )
    return False


# ---------------------------------------------------------------------------
# G0: Wordfence Dec-Jan Scope Gate (runs BEFORE G1; fail-closed)
# ---------------------------------------------------------------------------


def gate_g0_wordfence_scope(
    candidate: CandidatePath, *, enabled: bool | None = None
) -> GateDecision:
    """Fail-closed scope gate for the Dec 15 - Jan 15 high-threat window.

    The explicit per-call argument keeps concurrent runs with different modes
    from sharing mutable global state. The module setting remains a legacy
    fallback for direct gate callers.
    """
    if enabled is None:
        enabled = WORDFENCE_DECJAN_MODE
    if not enabled:
        return GateDecision.keep_open()

    if candidate.class_id in WORDFENCE_DECJAN_ACCEPTED_CLASSES:
        return GateDecision.keep_open()

    cwe = WORDFENCE_DECJAN_CWE_MAP.get(candidate.class_id, "N/A")
    return _kill(
        candidate,
        "G0",
        "WORDFENCE_DECJAN_OUT_OF_SCOPE_CLASS",
        (
            f"Class '{candidate.class_id}' is not in the Dec 15 - Jan 15 "
            f"Wordfence Standard high-threat accepted-class list "
            f"({sorted(WORDFENCE_DECJAN_ACCEPTED_CLASSES)}). "
            f"CWE candidate: {cwe}. All other reports auto-rejected."
        ),
        {
            "class_id": candidate.class_id,
            "cwe_candidate": cwe,
            "window": "wordfence-decjan-2026-12-15-to-2027-01-15",
            "accepted_classes": sorted(WORDFENCE_DECJAN_ACCEPTED_CLASSES),
        },
    )


# ---------------------------------------------------------------------------
# G1: Canonical Path & Excluded-Vendor Gate
# ---------------------------------------------------------------------------


def gate_g1_excluded_path(candidate: CandidatePath) -> GateDecision:
    canon = canonicalize_path(candidate.canonical_file)
    parts = PurePosixPath(canon).parts
    lower_parts = [p.lower() for p in parts]

    for seg in EXCLUDED_VENDOR_SEGMENTS:
        if seg in lower_parts:
            return _kill(
                candidate,
                "G1",
                "EXCLUDED_VENDOR_PATH",
                f"Path resides in excluded vendor directory '{seg}/'.",
                {"matched_segment": seg},
            )

    for part in parts:
        if "test" in part.lower() and (
            part.endswith("Test.php")
            or part.endswith("Tests.php")
            or part.lower() in ("test", "tests", "phpunit")
            or re.search(r"Test", part)
        ):
            return _kill(
                candidate,
                "G1",
                "EXCLUDED_TEST_PATH",
                f"Path matches excluded test pattern '*Test*' ({part}).",
                {"matched_segment": part},
            )

    return GateDecision.keep_open()


# ---------------------------------------------------------------------------
# G2: arbitrary_options_update Gate
# ---------------------------------------------------------------------------


def gate_g2_arbitrary_options_enhanced(candidate: CandidatePath) -> GateDecision:
    if candidate.class_id not in ("arbitrary_options_update", "options_update"):
        return GateDecision.keep_open()

    text = _combined_text(candidate)
    snippet = candidate.snippet or candidate.sink_node

    # Private method definition (not a call site)
    if re.search(
        r"\b(?:private|protected|public)?\s*function\s+update_(?:site_)?option\s*\(",
        snippet,
        re.IGNORECASE,
    ):
        return _kill(
            candidate,
            "G2",
            "METHOD_DEFINITION_NOT_CALLSITE",
            "Matched a method definition rather than a callable option-update sink.",
        )

    # Quick-wins S8.5: guard_prover dominating-guard proof kills in G2.
    if _guard_prover_kill(candidate):
        return _kill(
            candidate,
            "G2",
            "GUARD_PROVER_DOMINATING_GUARD",
            "guard_prover proved a dominating guard before the option-update sink.",
            {"guard_proof": candidate.metadata.get("guard_proof")},
        )

    # Dominating high capability check (nonce alone is intentionally ignored)
    cap_match = HIGH_CAP_RE.search(text)
    if (
        cap_match
        and _capability_guard_dominates(candidate)
        and _attacker_role_guard_proven(candidate, cap_match.group(1))
    ):
        return _kill(
            candidate,
            "G2",
            "HIGH_CAP_GATED_OPTION_UPDATE",
            f"Option update is gated by high capability '{cap_match.group(1)}'.",
            {"capability": cap_match.group(1)},
        )

    # Inspect arg0 of update_option(...) / update_site_option(...)
    arg0 = _first_call_arg(snippet, r"update_(?:site_)?option")
    if arg0 is not None:

        # Privilege-bearing option names remain candidates even when they are
        # literals or have a site-specific prefix (for example wp_2_capabilities).
        if _is_dangerous_key_expr(arg0, text):
            return GateDecision.keep_open()

        # Pure string literal option name
        lit_m = re.match(r"^['\"]([^'\"]+)['\"]$", arg0)
        if lit_m:
            opt_name = lit_m.group(1)
            if opt_name in SAFE_OPTION_NAMES:
                return GateDecision.keep_open()
            reason = (
                "INTERNAL_COUNTER_LOCK_MIGRATION"
                if INTERNAL_OPTION_RE.search(opt_name)
                else "LITERAL_OPTION_NAME"
            )
            return _kill(
                candidate,
                "G2",
                reason,
                f"Option name argument is a static literal ('{opt_name}').",
                {"option_name": opt_name},
            )

        # Class constant or global constant option name
        if re.match(r"^(?:self::|static::|[A-Z][A-Za-z0-9_]*::)?[A-Z_][A-Z0-9_]*$", arg0):
            return _kill(
                candidate,
                "G2",
                "CONSTANT_OPTION_NAME",
                f"Option name argument is a constant ({arg0}).",
                {"option_expr": arg0},
            )

        # A static-property reference does not prove the property's value or
        # provenance; leave it open unless a separate guard/allowlist proves it.

        # $this->key('literal') / ->option_name('literal') style key builder
        if re.match(
            r"^\$[a-zA-Z_]\w*(?:->[a-zA-Z_]\w*)*->[a-zA-Z_]\w*"
            r"\(\s*(?:'[^'$]*'|\"[^\"$]*\")\s*\)$",
            arg0,
        ):
            return _kill(
                candidate, "G2", "METHOD_LITERAL_OPTION_NAME",
                f"Option name is built by a method call with a literal ({arg0}).",
                {"option_expr": arg0},
            )

        # 'fixed_prefix' . $var / $var . '_suffix' where $var iterates a
        # literal list in context (settings_to_save / debloat toggles).
        concat_vars = re.findall(r"\$([a-zA-Z_]\w*)", arg0)
        if concat_vars and re.search(r"['\"]", arg0) and all(
            _var_is_literal_foreach(text, v) or _var_resolves_static(text, v)
            for v in concat_vars
        ):
            return _kill(
                candidate, "G2", "OPTION_NAME_LITERAL_FOREACH",
                "Option name concatenates a literal with a variable that "
                "iterates a literal list in context.",
                {"option_expr": arg0},
            )

        # Plain $var resolving to a literal assignment in context
        # ($offer_key = 'weforms_..._notice'; update_option($offer_key,...))
        plain_var = re.match(r"^\$([a-zA-Z_]\w*)$", arg0)
        if plain_var and _var_is_literal_foreach(text, plain_var.group(1)):
            return _kill(
                candidate, "G2", "OPTION_NAME_LITERAL_FOREACH",
                "Option name variable iterates a literal list in context.",
                {"option_expr": arg0},
            )
        if plain_var and _var_resolves_static(text, plain_var.group(1)):
            return _kill(
                candidate, "G2", "OPTION_NAME_LITERAL_ASSIGNMENT",
                "Option name variable is assigned a static literal in context.",
                {"option_expr": arg0},
            )

        # fixed_prefix . absint($x) or fixed_prefix . intval($x)
        if re.match(
            r"^['\"][a-zA-Z0-9_:-]+['\"]\s*\.\s*(?:absint|intval|\(\s*int\s*\))\s*\(",
            arg0,
            re.IGNORECASE,
        ):
            return _kill(
                candidate,
                "G2",
                "FIXED_PREFIX_INT_OPTION",
                "Option name concatenates a fixed literal prefix with an integer cast.",
                {"option_expr": arg0},
            )

    # A generic allowlist or blocklist is not a killing proof: the selected
    # option names and the authorization boundary still require review.
    return GateDecision.keep_open()


def gate_g2_arbitrary_options(candidate: CandidatePath) -> GateDecision:
    """Backward-compatible name for the enhanced option-key gate."""
    return gate_g2_arbitrary_options_enhanced(candidate)


def gate_g2a_user_meta_key_control(candidate: CandidatePath) -> GateDecision:
    """Keep user-meta writes open when the meta key can affect authorization."""
    if candidate.class_id.lower() not in {
        "update_user_meta", "user_meta_update", "arbitrary_user_meta_update", "privilege_escalation", "priv_esc"
    }:
        return GateDecision.keep_open()

    snippet = candidate.snippet or candidate.sink_node
    text = _combined_text(candidate)
    args = _call_arguments(snippet, r"update_user_meta")
    if len(args) < 3:
        return GateDecision.keep_open()
    key_expr = args[1]
    if _is_dangerous_key_expr(key_expr, text):
        return GateDecision.keep_open()

    literal = re.fullmatch(r"['\"]([^'\"]+)['\"]", key_expr.strip())
    if literal:
        key = literal.group(1).lower()
        if key in SAFE_OPTION_NAMES or not _is_dangerous_key_name(key):
            return _kill(
                candidate,
                "G2a",
                "STATIC_NON_PRIVILEGED_USER_META_KEY",
                f"User-meta key '{key}' is a fixed non-privilege-bearing key.",
                {"meta_key": key},
            )

    variable = re.fullmatch(r"\$([A-Za-z_]\w*)", key_expr.strip())
    if variable:
        name = variable.group(1)
        if _var_is_literal_foreach(text, name) or _var_resolves_static(text, name):
            assigned = _context_assignments(text, name)
            if assigned and all(not _is_dangerous_key_expr(rhs, text) for rhs in assigned):
                return _kill(
                    candidate,
                    "G2a",
                    "STATIC_NON_PRIVILEGED_USER_META_KEY",
                    "User-meta key is constrained to static, non-privilege-bearing values.",
                    {"meta_key_variable": name},
                )
    return GateDecision.keep_open()


def gate_g2_storage_provenance(candidate: CandidatePath) -> bool:
    """Report second-order storage flow evidence without suppressing candidates."""
    return detect_second_order_flow(candidate)


# ---------------------------------------------------------------------------
# G3: Real Taint reachability Gate
# ---------------------------------------------------------------------------


def gate_g3_reachability(candidate: CandidatePath) -> GateDecision:
    text = _combined_text(candidate)
    src = candidate.source_node or ""

    # Hook existence on init/template_redirect/admin_init alone is NOT taint reachability.
    hook_only = re.match(
        r"^(?:hook:|add_action\s*\(|init$|template_redirect$|admin_init$)",
        src.strip(),
        re.IGNORECASE,
    )
    source_context = "\n".join(
        [src, " ".join(candidate.intermediates), candidate.snippet, candidate.context]
    )
    has_request_taint = bool(REQUEST_INPUT_RE.search(src)) or bool(
        REQUEST_INPUT_RE.search(" ".join(candidate.intermediates))
    )
    has_request_taint = has_request_taint or bool(REQUEST_INPUT_RE.search(source_context))
    if hook_only and not has_request_taint:
        return GateDecision.keep_open()

    if not has_request_taint and candidate.source_node.strip().lower() in ("constant", "literal"):
        return _kill(
            candidate,
            "G3",
            "NO_REQUEST_INPUT_TAINT",
            "Candidate lacks concrete data flow from a request input source to the sink.",
            {"source_node": src},
        )

    # Quick-wins S8.5: guard_prover dominating-guard proof kills in G3
    # (except the classes below the legacy text check already exempted).
    if _guard_prover_kill(candidate) and candidate.class_id not in (
        "arbitrary_options_update", "options_update", "unserialize",
        "object_injection", "php_object_injection", "exec",
        "command_injection", "rce", "broken_access_control", "csrf",
        "cross_site_request_forgery",
    ):
        return _kill(
            candidate,
            "G3",
            "GUARD_PROVER_DOMINATING_GUARD",
            "guard_prover proved a dominating guard before the sink.",
            {"guard_proof": candidate.metadata.get("guard_proof")},
        )

    # Dominating high-cap check (nonces intentionally excluded!)
    cap_match = HIGH_CAP_RE.search(text)
    if (
        cap_match
        and _capability_guard_dominates(candidate)
        and _attacker_role_guard_proven(candidate, cap_match.group(1))
        and candidate.class_id not in (
            "arbitrary_options_update",
            "options_update",
            "unserialize",
            "object_injection",
            "php_object_injection",
            "exec",
            "command_injection",
            "rce",
            "broken_access_control",
            "csrf",
            "cross_site_request_forgery",
        )
    ):
        return _kill(
            candidate,
            "G3",
            "DOMINATING_HIGH_CAP_GUARD",
            f"Path is dominated by high-capability check '{cap_match.group(1)}'.",
            {"capability": cap_match.group(1)},
        )

    # Ownership and cryptographic checks need a verified same-object graph relation.
    guard_proof = candidate.metadata.get("verified_object_guard")
    guard_match = OWNERSHIP_OR_CRYPTO_GUARD_RE.search(text)
    if (
        guard_match
        and isinstance(guard_proof, dict)
        and guard_proof.get("dominates_sink") is True
        and guard_proof.get("failure_halts") is True
        and guard_proof.get("same_object") is True
        and guard_proof.get("attacker_role_checked") is True
        and guard_proof.get("citations_verified") is True
        and guard_proof.get("cited_locations_exist") is True
    ):
        return _kill(
            candidate,
            "G3",
            "OWNERSHIP_OR_CRYPTO_GUARD",
            "A verified same-object ownership or cryptographic guard dominates the sink and halts on failure.",
            {"guard": guard_match.group(1).strip(), "proof": guard_proof},
        )

    # Literal-provenance allowlists can clear only the value they constrain;
    # file paths additionally require verified containment and symlink policy.
    class_id = candidate.class_id.lower()
    path_class = class_id in {"local_file_inclusion", "lfi", "path_traversal"}
    path_allowlist = candidate.metadata.get("path_allowlist_proof")
    path_proof_valid = bool(
        isinstance(path_allowlist, dict)
        and path_allowlist.get("provenance") == "cog3_graph"
        and path_allowlist.get("same_value_proven") is True
        and path_allowlist.get("literal_allowlist_verified") is True
        and path_allowlist.get("containment_proven") is True
        and path_allowlist.get("boundary_separator_checked") is True
        and path_allowlist.get("symlink_policy_verified") is True
        and path_allowlist.get("dominates_sink") is True
        and path_allowlist.get("failure_halts") is True
        and path_allowlist.get("citations_verified") is True
        and path_allowlist.get("cited_locations_exist") is True
        and path_allowlist.get("sink_argument")
        and str(path_allowlist["sink_argument"]) in (candidate.snippet or candidate.sink_node)
    )
    if (
        _allowlist_guard_dominates(candidate)
        and class_id != "xss"
        and (not path_class or path_proof_valid)
    ):
        return _kill(
            candidate,
            "G3",
            "ALLOWLIST_BRANCH_GUARD",
            "Sink is dominated by a strict literal allowlist on the same value.",
            {"path_allowlist_proof": path_allowlist} if path_class else None,
        )

    return GateDecision.keep_open()


# ---------------------------------------------------------------------------
# G4: local_file_inclusion / Autoloader Gate
# ---------------------------------------------------------------------------


def gate_g4_lfi_autoloader(candidate: CandidatePath) -> GateDecision:
    if candidate.class_id not in ("local_file_inclusion", "lfi", "path_traversal"):
        return GateDecision.keep_open()

    text = _combined_text(candidate)
    snippet = candidate.snippet or candidate.sink_node
    canon_lower = canonicalize_path(candidate.canonical_file).lower()

    # Raw variable-name match like `$include` without an include/require keyword call
    if re.search(r"\$include\b", snippet, re.IGNORECASE) and not re.search(
        r"\b(?:include|include_once|require|require_once)\b(?!_)",
        re.sub(r"\$[a-zA-Z0-9_]+", "", snippet),
        re.IGNORECASE,
    ):
        return _kill(
            candidate,
            "G4",
            "VARIABLE_NAME_MATCH",
            "Matched identifier '$include' rather than a PHP file-inclusion statement.",
        )

    # Composer-generated loader infrastructure is excluded only by its file identity.
    if canon_lower.endswith(("/vendor/composer/classloader.php", "/vendor/composer/installedversions.php")):
        return _kill(
            candidate,
            "G4",
            "COMPOSER_CLASSLOADER",
            "Path is part of Composer ClassLoader or InstalledVersions infrastructure.",
        )

    # Literal include __DIR__ . '/file.php' (no variable interpolation)
    if re.search(
        r"\b(?:include|include_once|require|require_once)\s*\(?\s*"
        r"(?:__DIR__|dirname\s*\(\s*__FILE__\s*\)|plugin_dir_path\s*\([^)]+\))"
        r"(?:\s*\.\s*['\"][^'\"$]+['\"])+\s*\)?\s*;",
        snippet,
        re.IGNORECASE,
    ):
        return _kill(
            candidate,
            "G4",
            "LITERAL_INCLUDE_DIR",
            "Include target is a static path concatenated to __DIR__/plugin_dir_path.",
        )

    # A path check is useful only when graph evidence binds normalization and
    # the boundary check to the argument that reaches this include sink.
    path_proof = candidate.metadata.get("path_containment_proof")
    if (
        isinstance(path_proof, dict)
        and path_proof.get("provenance") == "cog3_graph"
        and path_proof.get("sink_argument")
        and str(path_proof["sink_argument"]) in snippet
        and path_proof.get("canonicalized") is True
        and path_proof.get("containment_proven") is True
        and path_proof.get("boundary_separator_checked") is True
        and path_proof.get("symlink_policy_verified") is True
        and path_proof.get("dominates_sink") is True
        and path_proof.get("failure_halts") is True
        and path_proof.get("citations_verified") is True
        and path_proof.get("cited_locations_exist") is True
    ) and re.search(r"\brealpath\s*\(", text, re.IGNORECASE):
        return _kill(
            candidate,
            "G4",
            "REALPATH_CONTAINMENT",
            "Graph evidence ties canonicalization and a separator-safe containment check to the include argument.",
            {"path_containment_proof": path_proof},
        )

    # include $this->plugin->dir('literal.php') / ->path('literal.php')
    if re.search(
        r"\b(?:include|include_once|require|require_once)\s*\(?\s*"
        r"\$[a-zA-Z_]\w*(?:->[a-zA-Z_]\w*)*->[a-zA-Z_]\w*"
        r"\(\s*(?:'[^'$]*'|\"[^\"$]*\")\s*\)",
        snippet,
        re.IGNORECASE,
    ):
        return _kill(
            candidate, "G4", "LITERAL_INCLUDE_METHOD_PATH",
            "Include target is a path-builder method call with a literal argument.",
        )

    # require $asset_file where $asset_file = CONST . 'literal.php' in context
    inc_var = re.search(
        r"\b(?:include|include_once|require|require_once)\s*\(?\s*\$([a-zA-Z_]\w*)\b",
        snippet,
        re.IGNORECASE,
    )
    if inc_var and _var_resolves_static(text, inc_var.group(1)):
        return _kill(
            candidate, "G4", "LITERAL_INCLUDE_ASSIGNMENT",
            "Include variable is assigned a static literal path in context.",
        )

    return GateDecision.keep_open()


# ---------------------------------------------------------------------------
# G5: privilege_escalation / WP-AJAX-001 Sink Gate
# ---------------------------------------------------------------------------

PRIVESC_SINKS_RE = re.compile(
    r"\b("
    r"set_role|add_role|wp_insert_user|wp_update_user|"
    r"wp_set_auth_cookie|wp_set_current_user|"
    r"update_user_meta\s*\([^,]+,\s*['\"][^'\"]*capabilities['\"]"
    r")\s*\(",
    re.IGNORECASE,
)


def _literal_role_capabilities_are_read_only(snippet: str) -> bool:
    args = _call_arguments(snippet, r"\badd_role")
    if len(args) < 3:
        return False
    expression = args[2].strip()
    if expression.startswith("[") and expression.endswith("]"):
        content = expression[1:-1]
    elif re.match(r"^array\s*\(", expression, re.IGNORECASE):
        open_index = expression.find("(")
        close_index = _matching_delimiter(expression, open_index, "(", ")")
        if close_index != len(expression.rstrip()) - 1:
            return False
        content = expression[open_index + 1:close_index]
    else:
        return False
    entries = _split_call_arguments(content)
    if not entries:
        return True
    parsed: list[tuple[str, str]] = []
    for entry in entries:
        match = re.fullmatch(r"\s*(['\"])(.*?)\1\s*=>\s*(true|false)\s*", entry, re.IGNORECASE)
        if match is None:
            return False
        parsed.append((match.group(2).lower(), match.group(3).lower()))
    return all(name == "read" or value == "false" for name, value in parsed)


def gate_g5_privesc_sink(candidate: CandidatePath) -> GateDecision:
    if candidate.class_id not in (
        "privilege_escalation",
        "privesc",
        "WP-AJAX-001",
        "wp_ajax_001",
    ):
        return GateDecision.keep_open()

    combined = "\n".join(
        filter(
            None,
            [
                candidate.sink_node,
                " ".join(candidate.intermediates),
                candidate.snippet,
                candidate.context,
            ],
        )
    )
    if not PRIVESC_SINKS_RE.search(combined):
        return _kill(
            candidate,
            "G5",
            "NO_PRIVESC_SINK",
            "Candidate lacks a reachable user/role/session mutation sink.",
            {"sink_node": candidate.sink_node},
        )

    snippet = candidate.snippet or candidate.sink_node
    text = _combined_text(candidate)

    # wp_set_current_user(0) is a logout/reset, not a session grant.
    if re.search(r"\bwp_set_current_user\s*\(\s*0\s*\)", snippet):
        return _kill(
            candidate, "G5", "SET_CURRENT_USER_ZERO",
            "wp_set_current_user(0) clears the current user (logout shape).",
        )

    # add_role($slug, $label, array('read' => true)): read-only role
    # creation grants no capability beyond a Subscriber-equivalent.
    if re.search(r"\badd_role\s*\(", snippet) and _literal_role_capabilities_are_read_only(snippet):
        return _kill(
            candidate, "G5", "ADD_ROLE_READ_ONLY_CAPS",
            "add_role() capability map is the literal read-only set.",
        )

    # Registration own-account login: enclosing register/signup handler,
    # plain variable user id, no role assignment, id not request-derived.
    fn_m = re.search(r"enclosing_function:\s*([A-Za-z0-9_]+)", text)
    fn_name = fn_m.group(1) if fn_m else ""
    object_guard = candidate.metadata.get("verified_object_guard")
    if (
        re.search(r"register|signup|sign_up", fn_name, re.IGNORECASE)
        and re.search(
            r"\b(?:wp_set_current_user|wp_set_auth_cookie|wp_update_user)\s*\(\s*\$[a-zA-Z_]\w*\s*\)",
            snippet,
        )
        and not re.search(r"['\"]role['\"]\s*=>", text)
        and not re.search(r"->\s*(?:set_role|add_role|add_cap)\s*\(", text)
        and isinstance(object_guard, dict)
        and object_guard.get("provenance") == "cog3_graph"
        and object_guard.get("same_object") is True
        and object_guard.get("account_binding_verified") is True
        and object_guard.get("dominates_sink") is True
        and object_guard.get("failure_halts") is True
        and object_guard.get("attacker_role_checked") is True
        and object_guard.get("citations_verified") is True
        and object_guard.get("cited_locations_exist") is True
    ):
        arg_var = re.search(r"\(\s*\$([a-zA-Z_]\w*)\s*\)", snippet)
        request_derived = bool(arg_var) and any(
            REQUEST_INPUT_RE.search(rhs)
            for rhs in _context_assignments(text, arg_var.group(1))
        )
        if not request_derived:
            return _kill(
                candidate, "G5", "REGISTRATION_OWN_ACCOUNT_LOGIN",
                "Registration handler logs in / updates the just-created "
                "account; no role sink and id is not request-derived.",
                {"enclosing_function": fn_name, "object_guard": object_guard},
            )

    return GateDecision.keep_open()


# ---------------------------------------------------------------------------
# G6: sql_injection Gate
# ---------------------------------------------------------------------------


def gate_g6_sql_injection(candidate: CandidatePath) -> GateDecision:
    if candidate.class_id not in ("sql_injection", "sqli"):
        return GateDecision.keep_open()

    text = _combined_text(candidate)
    snippet = candidate.snippet or candidate.sink_node

    # Non-SQL loose comparison (no query/prepare/SELECT/INSERT/UPDATE/DELETE)
    if re.search(r"==|!=", snippet) and not re.search(
        r"(\$wpdb->|SELECT\s|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM|mysqli_query|mysql_query)",
        text,
        re.IGNORECASE,
    ):
        return _kill(
            candidate,
            "G6",
            "NON_SQL_COMPARISON",
            "Expression is a loose comparison without a reachable SQL execution sink.",
        )

    # A prepare call clears SQL value injection only when its literal format,
    # placeholder count, arguments, and actual query argument are linked.
    if _wpdb_query_is_parameterized(candidate, text, snippet):
        return _kill(
            candidate,
            "G6",
            "PREPARED_STATEMENT_SAFE",
            "The SQL sink receives a literal $wpdb->prepare() format with matching supported placeholders.",
            {"proof": "sink_argument_parameterized", "sink": snippet},
        )

    # A finite literal SQL map is safe only when the actual query argument
    # indexes that same immutable, fully-literal map.
    if _wpdb_query_is_static_map_lookup(candidate, text, snippet):
        return _kill(
            candidate,
            "G6",
            "STATIC_SQL_ARRAY_LOOKUP",
            "Query is selected from a finite literal map whose values and sink relation are verified.",
        )

    # Static SQL: quoted query whose only interpolations are $wpdb table
    # properties (SELECT count(*) FROM {$wpdb->posts}, DELETE FROM
    # $wpdb->options WHERE option_name LIKE 'literal', UPDATE
    # {$wpdb->prefix}table SET weight = 0).
    sql_m = re.search(
        r"\$wpdb\s*->\s*(?:query|get_results|get_var|get_row|get_col)\s*\(\s*"
        r"(\"[^\"]*\"|'[^']*')(?=\s*(?:\)|,))",
        snippet,
        re.IGNORECASE,
    )
    if sql_m:
        sql = re.sub(r"\{\$wpdb\s*->\s*[a-zA-Z_]\w*\}|\$wpdb\s*->\s*[a-zA-Z_]\w*", "TBL", sql_m.group(1))
        if "$" not in sql:
            return _kill(
                candidate, "G6", "STATIC_SQL_WPDB_TABLE_ONLY",
                "SQL string is static apart from $wpdb table properties.",
            )
        # Interpolated vars that all resolve static in context
        # ($table_name = $wpdb->prefix . 'qss'; $blog_id = get_current_blog_id();)
        interp = re.findall(r"\$([a-zA-Z_]\w*)", sql)
        if interp and all(_var_resolves_static(text, v) for v in interp):
            return _kill(
                candidate, "G6", "SQL_VARS_RESOLVE_STATIC",
                "Every interpolated SQL variable resolves to a static "
                "assignment in context.",
                {"vars": interp},
            )

    # "TRUNCATE TABLE " . esc_sql($table) with $table = $wpdb->prefix.'x'
    esc_m = re.search(r"\besc_sql\s*\(\s*\$([a-zA-Z_]\w*)\s*\)", snippet)
    if esc_m and _var_resolves_static(text, esc_m.group(1)):
        return _kill(
            candidate, "G6", "ESC_SQL_STATIC_TABLE",
            "esc_sql() argument resolves to a static table name in context.",
        )

    # Edge case note: sanitize_text_field() is NOT sufficient for SQLi -> DO NOT kill here.
    return GateDecision.keep_open()


# ---------------------------------------------------------------------------
# G7: xss Escaping & Cast Gate
# ---------------------------------------------------------------------------

XSS_ESCAPERS_RE = re.compile(
    r"\b(?:esc_html__|esc_attr__|esc_html_e|esc_attr_e|esc_html|esc_attr|"
    r"esc_url|esc_js|esc_textarea|"
    r"wp_kses_post|wp_kses_data|wp_kses|htmlspecialchars|htmlentities|absint|intval)\s*\(",
    re.IGNORECASE,
)

# Shadow-3 FP shapes (2026-12-19, 20-target run): sink statement itself
# carries no attacker data even though nearby context mentions a source.
XSS_LITERAL_ACCUM_RE = re.compile(
    r"^\s*\$[a-zA-Z_]\w*\s*\.=\s*(?:'[^'$]*'|\"[^\"$]*\")\s*;\s*$"
)
XSS_LITERAL_ARRAY_ENTRY_RE = re.compile(
    r"^\s*(?:'[^']+'|\"[^\"]+\")\s*=>\s*(?:\d+|'[^'$]*'|\"[^\"$]*\"|true|false|null)\s*,?\s*$",
    re.IGNORECASE,
)
XSS_JSON_ECHO_RE = re.compile(
    r"\b(?:echo|print)\s+(?:wp_json_encode|json_encode)\s*\(", re.IGNORECASE
)
XSS_LITERAL_TERNARY_RE = re.compile(
    r"\b(?:echo|print)\b[^;]*\?\s*(?:'[^'$]*'|\"[^\"$]*\")\s*:\s*(?:'[^'$]*'|\"[^\"$]*\")",
    re.IGNORECASE,
)


def _xss_source_matches(candidate: CandidatePath, expression: str, text: str) -> bool:
    source_tokens = _expression_source_tokens(candidate.source_node or "", text)
    argument_tokens = _expression_source_tokens(expression, text)
    if source_tokens & argument_tokens:
        return True
    if str(candidate.source_node or "").lower().startswith("stored:"):
        return bool(
            re.search(
                r"\b(?:get_(?:option|site_option|post_meta|user_meta|term_meta|transient)|unserialize)\s*\(",
                expression + "\n" + text,
                re.IGNORECASE,
            )
        )
    return False


def _xss_context_allows(candidate: CandidatePath, helper: str) -> bool:
    context = f"{candidate.snippet or candidate.sink_node}\n{candidate.context}".lower()
    if re.search(r"<\s*script\b|\bon[a-z]+\s*=", context):
        return False
    if re.search(r"\b(?:href|src|action|formaction|xlink:href)\s*=\s*['\"]", context):
        return helper == "esc_url"
    if re.search(r"\b(?:title|alt|value|class|id|data-[\w-]+|aria-[\w-]+)\s*=\s*['\"]", context):
        return helper == "esc_attr"
    return helper in {
        "esc_html", "esc_attr", "esc_url", "wp_kses_post", "wp_kses_data",
        "htmlspecialchars", "htmlentities", "absint", "intval",
    }


def _xss_direct_escape_proof(candidate: CandidatePath, snippet: str, text: str) -> tuple[str, str] | None:
    statement = re.fullmatch(r"\s*(?:echo|print)\s+(.+?)\s*;?\s*", snippet, re.IGNORECASE | re.DOTALL)
    if statement is None:
        return None
    expression = statement.group(1).strip()
    call = re.match(r"([A-Za-z_]\w*)\s*\(", expression)
    if call is None:
        return None
    helper = call.group(1).lower()
    allowed_helpers = {
        "esc_html", "esc_attr", "esc_url", "esc_js", "esc_textarea",
        "wp_kses_post", "wp_kses_data", "wp_kses", "htmlspecialchars",
        "htmlentities", "absint", "intval",
    }
    if helper not in allowed_helpers:
        return None
    open_index = expression.find("(", call.start(), call.end())
    close_index = _matching_delimiter(expression, open_index, "(", ")")
    if close_index is None or expression[close_index + 1:].strip():
        return None
    args = _call_arguments(expression, re.escape(helper))
    if not args or not _xss_source_matches(candidate, args[0], text):
        return None
    if helper == "wp_kses":
        if len(args) < 2 or _literal_allowlist_values(args[1], text) is None:
            return None
    if not _xss_context_allows(candidate, helper):
        return None
    return helper, args[0]


def _has_dominating_json_content_type(candidate: CandidatePath) -> bool:
    text, sink_pos = _candidate_source_text(candidate)
    if sink_pos < 0:
        return False
    headers = list(
        re.finditer(r"\bheader\s*\(\s*['\"]Content-Type\s*:\s*([^'\"]+)", text, re.IGNORECASE)
    )
    prior = [header for header in headers if header.start() < sink_pos]
    if not prior or "application/json" not in prior[-1].group(1).lower():
        return False
    return not re.search(r"\bheader_remove\s*\(", text[prior[-1].end():sink_pos], re.IGNORECASE)


def gate_g7_xss_escaping(candidate: CandidatePath) -> GateDecision:
    if candidate.class_id not in ("xss", "reflected_xss", "stored_xss", "dom_xss"):
        return GateDecision.keep_open()

    snippet = candidate.snippet or candidate.sink_node

    # Literal-only sink statements: no attacker data reaches output here.
    if XSS_LITERAL_ACCUM_RE.search(snippet.strip()):
        return _kill(candidate, "G7", "XSS_LITERAL_ACCUMULATION",
                     "HTML accumulation appends a string literal only.")
    if XSS_LITERAL_ARRAY_ENTRY_RE.search(snippet.strip()):
        return _kill(candidate, "G7", "XSS_LITERAL_ARRAY_ENTRY",
                     "Sink is a literal array entry, not an output statement.")
    if XSS_LITERAL_TERNARY_RE.search(snippet):
        return _kill(candidate, "G7", "XSS_LITERAL_TERNARY",
                     "Echoed ternary branches are string literals only.")

    # Numeric cast directly wrapping output: echo (int) $x;
    # also echo $cond ? (int) $x->y() : 0;
    if re.search(r"(?:echo|print)\s*\(\s*int\s*\)", snippet, re.IGNORECASE) or re.search(
        r"(?:echo|print)\b[^;]*\?\s*\(\s*int\s*\)[^;]*:\s*\d+\s*;", snippet, re.IGNORECASE
    ):
        return _kill(
            candidate,
            "G7",
            "XSS_INT_CAST",
            "Output sink is explicitly cast to (int).",
        )

    text = _combined_text(candidate)

    # Skoruppa et al. (2017), Section 5.2.2: explicit application/json Content-Type
    # disables browser HTML/JS parsing, preventing XSS in JSON responses.
    if XSS_JSON_ECHO_RE.search(snippet) and _has_dominating_json_content_type(candidate):
        return _kill(
            candidate,
            "G7",
            "XSS_JSON_CONTENT_TYPE",
            "Response explicitly sets Content-Type: application/json (non-HTML context).",
        )

    # Every echo/print in the (joined) statement outputs a literal only
    # (add_action closure echoing a notice div; closure vars are not data).
    echo_args = re.findall(r"\b(?:echo|print)\s+('[^']*'|\"[^\"]*\")\s*;", snippet)
    if echo_args and len(echo_args) == len(re.findall(r"\b(?:echo|print)\b", snippet)):
        return _kill(candidate, "G7", "XSS_LITERAL_ECHO",
                     "Echoed value is a string literal only.")

    # echo 'var x = ' . wp_json_encode($data) . ';' and ternary json:
    # every variable is inside the json_encode call or a ternary condition.
    if re.search(r"\b(?:echo|print)\b", snippet) and re.search(
        r"\b(?:wp_json_encode|json_encode)\s*\(", snippet
    ) and _has_dominating_json_content_type(candidate):
        before_json = snippet[: re.search(r"\b(?:wp_json_encode|json_encode)\s*\(", snippet).start()]
        before_vars = re.findall(r"\$([a-zA-Z_]\w*)", re.sub(r"'[^']*'|\"[^\"]*\"", "", before_json))
        # Ternary condition variables do not reach output as data.
        if all(re.search(r"\$" + re.escape(v) + r"\b[^;]*\?", before_json) for v in before_vars):
            return _kill(candidate, "G7", "XSS_JSON_ENCODED_ECHO",
                         "Output is JSON-encoded (API/JS context, not HTML).")


    # sprintf with numeric-only placeholders (%d/%f, incl. %1$d) over an
    # i18n/literal format: arguments are coerced to numbers by sprintf.
    fmt_m = re.search(
        r"\b(?:sprintf|printf|vprintf)\s*\(\s*(?:__\(|_x\(|_n\(|esc_html__\()?\s*"
        r"('[^']*'|\"[^\"]*\")",
        snippet,
    )
    if fmt_m:
        placeholders = re.findall(r"%(?:\d+\$)?[a-zA-Z%]", fmt_m.group(1))
        if placeholders and all(ph.endswith(("d", "f", "%")) for ph in placeholders):
            return _kill(candidate, "G7", "XSS_SPRINTF_NUMERIC_FORMAT",
                         "sprintf format placeholders are numeric-only (%d/%f).")

    # Accumulation/echo whose every variable resolves to a literal in context.
    _snippet_no_isset = re.sub(
        r"isset\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b[^)]*\)",
        "isset()",
        snippet,
    )
    if re.search(r"(?:\.=|\becho\b|\bprint\b|\breturn\b|\bprintf\s*\()", snippet) and not re.search(
        r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b", _snippet_no_isset
    ):
        work = re.sub(r"\[\s*['\"](?:id|ID)['\"]\s*\]", "->id", snippet)
        work = re.sub(r"'[^']*'|\"[^\"]*\"", "''", work)
        # Drop helper calls whose return is sanitized/formatted/i18n.
        work = re.sub(
            r"\b(?:__|_e|_x|_n|number_format|count)\s*\((?:[^()]|\([^()]*\))*\)",
            "''",
            work,
        )
        vars_left = re.findall(r"\$([a-zA-Z_]\w*)((?:->[a-zA-Z_]\w*|\[[^\]]*\])*)", work)
        # The accumulation target itself ($output .=) is not data.
        vars_left = [(v, acc) for v, acc in vars_left
                     if not re.match(r"\s*\$" + re.escape(v) + r"\s*\.\=", snippet)]
        def _segment_safe(var: str, access: str) -> bool:
            if access:
                return False
            if var in ("this",):
                return False
            # Literal ternary in the statement itself: ($x ? 'a' : '')
            if re.search(r"\$" + re.escape(var) + r"\b[^;]*\?\s*''\s*:\s*''", work):
                return True
            if re.search(r"isset\s*\(\s*\$" + re.escape(var) + r"\b", work):
                return True
            return _var_resolves_static(text, var)
        if "$" in snippet and all(_segment_safe(v, a) for v, a in vars_left):
            return _kill(candidate, "G7", "XSS_SEGMENTS_RESOLVE_STATIC",
                         "Every dynamic output segment resolves to a literal/"
                         "i18n/sanitized value in context.")

    # stripslashes() removes escaping rather than adding it; never treat it as safe.
    if re.search(r"\bstripslashes\s*\(", snippet, re.IGNORECASE) and not XSS_ESCAPERS_RE.search(snippet):
        return GateDecision.keep_open()

    escape_proof = _xss_direct_escape_proof(candidate, snippet, text)
    if escape_proof:
        helper, argument = escape_proof
        return _kill(
            candidate,
            "G7",
            "XSS_ESCAPED_SINK",
            f"The exact tainted sink argument is wrapped in '{helper}()' for the verified output context.",
            {"helper": helper, "tainted_argument": argument, "output_context": "html_text"},
        )

    return GateDecision.keep_open()


# ---------------------------------------------------------------------------
# G8: unserialize & exec Gate
# ---------------------------------------------------------------------------


def _verified_storage_provenance(candidate: CandidatePath, sink_argument: str) -> bool:
    proof = candidate.metadata.get("storage_provenance")
    return bool(
        isinstance(proof, dict)
        and proof.get("provenance") == "cog3_graph"
        and proof.get("verified") is True
        and proof.get("read_write_relation_verified") is True
        and proof.get("key_binding_verified") is True
        and proof.get("all_reachable_writers_verified") is True
        and proof.get("attacker_writable") is False
        and proof.get("object_binding_verified") is True
        and proof.get("citations_verified") is True
        and proof.get("cited_locations_exist") is True
        and str(proof.get("sink_argument", "")).strip()
        and re.sub(r"\s+", "", str(proof["sink_argument"])) == re.sub(r"\s+", "", sink_argument)
    )


def _unserialize_options_disable_classes(expression: str) -> bool:
    expression = expression.strip()
    if expression.startswith("[") and expression.endswith("]"):
        content = expression[1:-1]
    elif re.match(r"^array\s*\(", expression, re.IGNORECASE):
        open_index = expression.find("(")
        close_index = _matching_delimiter(expression, open_index, "(", ")")
        if close_index != len(expression.rstrip()) - 1:
            return False
        content = expression[open_index + 1:close_index]
    else:
        return False
    found = 0
    for entry in _split_call_arguments(content):
        option = re.fullmatch(r"\s*(['\"])(.*?)\1\s*=>\s*(.*?)\s*", entry, re.DOTALL)
        if option is None:
            return False
        key = option.group(2).lower()
        value = option.group(3).strip()
        if key == "allowed_classes":
            found += 1
            if value.lower() != "false":
                return False
        elif not re.fullmatch(r"(?:false|true|\d+|'[^'$]*'|\"[^\"$]*\")", value, re.IGNORECASE):
            return False
    return found == 1


def gate_g8_unserialize_exec(candidate: CandidatePath) -> GateDecision:
    if candidate.class_id not in (
        "unserialize",
        "object_injection",
        "php_object_injection",
        "exec",
        "command_injection",
        "rce",
        "broken_access_control",
        "deserialization",
    ):
        return GateDecision.keep_open()

    text = _combined_text(candidate)
    snippet = candidate.snippet or candidate.sink_node

    # Inspect the options argument of the actual unserialize() call.
    unserialize_args = _call_arguments(snippet, r"\bunserialize")
    unserialize_argument = unserialize_args[0] if unserialize_args else ""
    if len(unserialize_args) >= 2 and _unserialize_options_disable_classes(unserialize_args[1]):
        return _kill(
            candidate,
            "G8",
            "UNSERIALIZE_ALLOWED_CLASSES_FALSE",
            "unserialize() explicitly disables object instantiation via allowed_classes => false.",
        )

    # Stored values can be attacker-written elsewhere; require the graph to
    # prove the complete writer/reader relation before using storage as safety evidence.
    cap_match = HIGH_CAP_RE.search(text)
    if (
        re.search(r"\bunserialize\s*\(", snippet, re.IGNORECASE)
        and re.search(r"\b(?:get_option|get_post_meta|get_user_meta|\$wpdb->get_var)\s*\(", text, re.IGNORECASE)
        and cap_match is not None
        and _capability_guard_dominates(candidate)
        and _attacker_role_guard_proven(candidate, cap_match.group(1))
        and _verified_storage_provenance(candidate, unserialize_argument)
        and not REQUEST_INPUT_RE.search(candidate.source_node)
    ):
        return _kill(
            candidate,
            "G8",
            "UNSERIALIZE_ADMIN_DB_READ",
            "unserialize() reads an admin-gated DB value with no untrusted request input.",
        )

    if (
        re.search(r"\bunserialize\s*\(", snippet, re.IGNORECASE)
        and _verified_storage_provenance(candidate, unserialize_argument)
        and not REQUEST_INPUT_RE.search(candidate.source_node)
    ):
        return _kill(
            candidate,
            "G8",
            "UNSERIALIZE_VERIFIED_STORAGE_PROVENANCE",
            "The graph verified the object-bound storage read and all reachable writers as non-attacker-controlled.",
            {"storage_provenance": candidate.metadata.get("storage_provenance")},
        )

    # A literal command argument cannot carry command-injection taint; this
    # is not evidence for unrelated authorization or arbitrary-code classes.
    if candidate.class_id in {"exec", "command_injection"} and re.search(
        r"\b(?:exec|shell_exec|system|passthru)\s*\(\s*['\"][^'\"$]+['\"]\s*[,)]",
        snippet,
        re.IGNORECASE,
    ):
        return _kill(
            candidate,
            "G8",
            "LITERAL_EXEC_COMMAND",
            "The command-execution sink receives a static literal, not the candidate's attacker-controlled value.",
            {"sink_argument": _first_call_arg(snippet, r"(?:exec|shell_exec|system|passthru)")},
        )

    return GateDecision.keep_open()


# ---------------------------------------------------------------------------
# G9: Sanitizer-Aware Sink Triage Gate
# ---------------------------------------------------------------------------


def gate_g9_sanitizer_aware(candidate: CandidatePath) -> GateDecision:
    """Apply sanitizer evidence only when a typed, value-specific proof is attached."""
    class_id = candidate.class_id.lower()
    if class_id not in SANITIZERS_BY_CLASS:
        return GateDecision.keep_open()
    if class_id in {"arbitrary_options_update", "options_update"}:
        return GateDecision.keep_open()
    snippet = candidate.snippet or candidate.sink_node
    vulnerability_type = (
        "sql" if class_id in {"sql_injection", "sqli"}
        else "xss" if class_id in {"xss", "reflected_xss", "stored_xss"}
        else "path" if class_id in {"local_file_inclusion", "lfi", "path_traversal"}
        else ""
    )
    proof = candidate.metadata.get("sanitizer_proof")
    if not isinstance(proof, dict) or not vulnerability_type:
        return GateDecision.keep_open()
    sanitizer = str(proof.get("sanitizer", "")).lower().strip()
    sink_argument = str(proof.get("sink_argument", "")).strip()
    tainted_argument = str(proof.get("tainted_argument", "")).strip()
    if (
        proof.get("status") != "clears"
        or proof.get("provenance") != "cog3_graph"
        or proof.get("vulnerability_type") != vulnerability_type
        or get_sanitizer_evidence(sanitizer, vulnerability_type) != "clears"
        or not sink_argument
        or re.sub(r"\s+", "", sink_argument) != re.sub(r"\s+", "", tainted_argument)
        or proof.get("taint_relation_proven") is not True
        or proof.get("sink_argument_proven") is not True
        or proof.get("context_proven") is not True
        or proof.get("citations_verified") is not True
        or proof.get("cited_locations_exist") is not True
    ):
        return GateDecision.keep_open()
    call_args = _call_arguments(snippet, re.escape(sanitizer))
    if not call_args or re.sub(r"\s+", "", call_args[0]) != re.sub(r"\s+", "", sink_argument):
        return GateDecision.keep_open()

    return _kill(
        candidate,
        "G9",
        "TYPED_SANITIZER_PROOF",
        f"Typed evidence links {sanitizer}() to the tainted sink argument and vulnerability context.",
        {"sanitizer": sanitizer, "sink_argument": sink_argument, "proof": proof},
    )


# ---------------------------------------------------------------------------
# Gate Pipeline Orchestration
# ---------------------------------------------------------------------------

GATE_PIPELINE: tuple[tuple[str, Callable[[CandidatePath], GateDecision]], ...] = (
    ("G0", gate_g0_wordfence_scope),
    ("G1", gate_g1_excluded_path),
    ("G2", gate_g2_arbitrary_options_enhanced),
    ("G2a", gate_g2a_user_meta_key_control),
    ("G3", gate_g3_reachability),
    ("G4", gate_g4_lfi_autoloader),
    ("G5", gate_g5_privesc_sink),
    ("G6", gate_g6_sql_injection),
    ("G7", gate_g7_xss_escaping),
    ("G8", gate_g8_unserialize_exec),
    ("G9", gate_g9_sanitizer_aware),
)


def evaluate_all_gates(
    candidate: CandidatePath,
    *,
    wordfence_decjan_mode: bool = False,
) -> GateDecision:
    """Run G0—G9 in deterministic order; return the first kill decision or KEEP OPEN.

    When ``wordfence_decjan_mode`` is True, G0 first enforces the Dec 15 -
    Jan 15 Wordfence Standard high-threat scope (seven accepted classes only).
    """
    for gate_name, gate_fn in GATE_PIPELINE:
        if gate_name == "G0":
            decision = gate_fn(candidate, enabled=wordfence_decjan_mode)
        else:
            decision = gate_fn(candidate)
        if decision.killed:
            return decision
    return GateDecision.keep_open()


__all__ = [
    "AGENT_KILL_REQUIREMENTS", "BLOCKLIST_AS_KILLING", "DANGEROUS_KEY_SUFFIXES",
    "DANGEROUS_XML_FLAGS", "ENHANCED_SANITIZERS_BY_CLASS", "EXTRACT_PATTERN",
    "HIGH_RISK_KEY_PATTERNS", "PARSE_STR_NO_ARRAY", "PARSE_STR_TWO_ARG",
    "SAFE_OPTION_NAMES", "SAFE_XML_FLAGS", "SHORTCODE_PATTERNS", "SHORTCODE_SINK_CLASS",
    "SLASH_STATE_EVIDENCE", "SLASH_STATE_TRACKING", "SINK_CLASS_PROFILES",
    "STORAGE_COMPLETE_READERS", "STORAGE_COMPLETE_WRITERS", "STORAGE_JOIN_KEYS",
    "STORAGE_PROVENANCE_GRAPH", "STORAGE_READERS", "STORAGE_WRITERS", "TYPE_EVIDENCE",
    "WP_REDIRECT_EVIDENCE", "WITNESS_CONFIDENCE_ADJUSTMENT", "adjust_confidence",
    "adjust_confidence_with_witnesses", "detect_second_order_flow", "detect_wordpress_sink_patterns",
    "CandidatePath", "ENHANCED_SANITIZERS_BY_CLASS", "GATE_PIPELINE", "GateDecision",
    "SANITIZERS_BY_CLASS", "SANITIZER_EVIDENCE", "WORDFENCE_DECJAN_ACCEPTED_CLASSES",
    "WORDFENCE_DECJAN_CWE_MAP", "WORDFENCE_DECJAN_MODE", "canonicalize_path",
    "evaluate_all_gates", "fingerprint_evidence_summary", "gate_g0_wordfence_scope",
    "gate_g1_excluded_path", "gate_g2_arbitrary_options",
    "gate_g2_arbitrary_options_enhanced", "gate_g2_storage_provenance",
    "gate_g2a_user_meta_key_control", "gate_g3_reachability", "gate_g4_lfi_autoloader",
    "gate_g5_privesc_sink", "gate_g6_sql_injection", "gate_g7_xss_escaping",
    "gate_g8_unserialize_exec", "gate_g9_sanitizer_aware", "generate_sarif_finding",
    "get_enhanced_evidence_type", "get_sanitizer_evidence", "get_slash_state_evidence",
    "get_sink_class_precision", "get_type_evidence", "integrate_phpstan_evidence",
    "set_wordfence_decjan_mode",
    "semantic_fingerprint", "update_sink_class_stats", "validate_agent_kill_recommendation",
]
