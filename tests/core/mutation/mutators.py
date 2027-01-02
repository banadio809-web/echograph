"""Deterministic PHP source mutators for the mutation harness (gap 10)."""
from __future__ import annotations
import re

CAP_GUARD_RE = re.compile(r"if\s*\(\s*!?\s*current_user_can\s*\([^)]*\)\s*\)\s*\{[^}]*\}", re.S)
NONCE_RE = re.compile(r"(check_admin_referer|check_ajax_referer|wp_verify_nonce)\s*\([^;]*;?")
SANITIZER_RE = re.compile(r"(esc_html|esc_attr|esc_url|sanitize_text_field|absint|intval)\s*\(")
COND_RE = re.compile(r"\b(if|elseif)\s*\(")


def _sub_once(pattern, repl, src):
    new, n = pattern.subn(repl, src, count=1)
    return new, n > 0


def remove_guard(src):
    new, ok = _sub_once(CAP_GUARD_RE, "", src)
    desc = "removed capability guard block"
    if not ok:
        new, ok = _sub_once(re.compile(r"current_user_can\s*\([^)]*\)\s*&&?"), "", src)
        desc = "removed current_user_can term"
        if not ok:
            new, ok = _sub_once(re.compile(r"current_user_can\s*\([^)]*\)\s*;"), "", src)
            desc = "removed standalone current_user_can call"
    return new, desc, ok


def remove_nonce(src):
    new, ok = _sub_once(NONCE_RE, "", src)
    return new, "removed nonce verification call", ok


def swap_sanitizer(src):
    """Swap a context-correct sanitizer for a wrong-context / no-op one."""
    swaps = [
        (re.compile(r"\besc_html\s*\("), "wp_unslash("),
        (re.compile(r"\besc_attr\s*\("), "wp_unslash("),
        (re.compile(r"\besc_url\s*\("), "wp_unslash("),
        (re.compile(r"\bsanitize_text_field\s*\("), "wp_unslash("),
        (re.compile(r"\babsint\s*\("), "wp_unslash("),
        (re.compile(r"\bintval\s*\("), "wp_unslash("),
    ]
    for pat, repl in swaps:
        new, ok = _sub_once(pat, repl, src)
        if ok:
            return new, "swapped sanitizer -> wp_unslash (no escaping)", True
    return src, "no sanitizer found", False


def weaken_cap(src):
    new, ok = _sub_once(re.compile(r"manage_options|manage_network|install_plugins|activate_plugins|edit_users|promote_users"),
                        "read", src)
    if not ok:
        new, ok = _sub_once(re.compile(r"current_user_can\s*\(\s*(['\"])read\1"), r"current_user_can(\1read\1", src)
    return new, "weakened capability to 'read'", ok


def invert_condition(src):
    """Invert the first if condition: if (X) ... -> if (!(X)) ... (only for simple conds)."""
    m = COND_RE.search(src)
    if not m:
        return src, "no condition found", False
    i = src.find("(", m.start())
    depth = 0
    j = i
    while j < len(src):
        if src[j] == "(":
            depth += 1
        elif src[j] == ")":
            depth -= 1
            if depth == 0:
                break
        j += 1
    if j >= len(src):
        return src, "unbalanced condition", False
    cond = src[i + 1:j]
    new = src[:i + 1] + "!(" + cond + ")" + src[j:]
    return new, "inverted first condition", True


def change_sink_arg(src):
    """Mutate a sink argument: first quoted literal arg of update_option -> $_POST."""
    pat = re.compile(r"(update_option\s*\(\s*)(['\"])[^'\"]*\2")
    new, n = pat.subn(r"\1$_POST['opt']", src, count=1)
    if n == 0:
        pat2 = re.compile(r"(\$wpdb->query\s*\(\s*)(['\"])[^'\"]*\2")
        new, n = pat2.subn(r"\1$_GET['q']", src, count=1)
    return new, "changed sink argument to user input", n > 0


MUTATORS = {
    "remove_guard": remove_guard,
    "swap_sanitizer": swap_sanitizer,
    "weaken_cap": weaken_cap,
    "remove_nonce": remove_nonce,
    "invert_condition": invert_condition,
    "change_sink_arg": change_sink_arg,
}