"""32-bit multi-label taint lattice + HTML context helpers (WordPress).

Implements the TaintMask model from the EchoGraph static-analysis plan:
bitmask union at merges/concatenations, masks removed by WordPress sanitizers,
escaping state tracking (wp_unslash, wp_magic_quotes), and a lightweight
HTML/attribute/script context lexer for XSS matching.

Escape state transitions:
  RAW --wp_unslash--> WP_SLASHED --wp_magic_quotes--> DEV_SLASHED
  Any --esc_sql--> ESC_SQL_ESCAPED
  Unknown state defaults to ALL-sanitized behavior.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable
from policies.constants import MASK_BITS
from policies.constants import SANITIZER_STRIPS as _POLICY_SANITIZER_STRIPS
from policies.constants import SINK_MASKS
from policies.constants import SOURCE_EXPRS

SQL_VAL = 0x0001
SQL_IDENT = 0x0002
XSS_HTML = 0x0004
XSS_ATTR = 0x0008
XSS_URI = 0x0010
XSS_JS = 0x0020
PATH = 0x0040
CMD = 0x0080
OBJ = 0x0100
SSRF = 0x0200
WP_OPTION = 0x0400
REDIRECT = 0x0800
ALL = 0xFFFF

# --- Escape state constants (Plan 08) ---

#: Unescaped user input — taint flows through freely
ESCAPE_RAW = 0x0001
#: After wp_unslash() — slashes stripped for HTML safety
ESCAPE_WP_SLASHED = 0x0002
#: After wp_magic_quotes_gpc addslashes — backslash-escaped
ESCAPE_DEV_SLASHED = 0x0004
#: After esc_sql() / esc_html_e() — SQL-safe escaping applied
ESCAPE_ESC_SQL = 0x0008
#: Unknown / can't determine escape state
ESCAPE_UNKNOWN = 0x0010

ESCAPE_ALL = ESCAPE_RAW | ESCAPE_WP_SLASHED | ESCAPE_DEV_SLASHED | ESCAPE_ESC_SQL | ESCAPE_UNKNOWN

XSS_ALL = XSS_HTML | XSS_ATTR | XSS_URI | XSS_JS

# Entries that stripped ALL bits keep the ALL sentinel (0xFFFF); the JSON
# plane stores bit-name lists, so a full 0x0FFF mask maps back to ALL.
SANITIZER_STRIPS = {
    _k: (ALL if _v == 0x0FFF else _v) for _k, _v in _POLICY_SANITIZER_STRIPS.items()
}


def source_mask(expr: str) -> int:
    text = str(expr or "")
    if any(token in text for token in SOURCE_EXPRS):
        return ALL
    return 0


def sanitize(mask: int, sanitizer: str) -> int:
    name = str(sanitizer or "").strip().lower()
    if "::" in name:
        name = name.split("::")[-1]
    strips = SANITIZER_STRIPS.get(name, 0)
    return (int(mask) & ~strips) & ALL


def escape(mask: int, op: str) -> int:
    """Apply a WordPress escaping operation to the escaping state.

    Plan 08: wp_unslash, wp_magic_quotes, esc_sql, etc.

    Transition table:
      RAW -wp_unslash-> WP_SLASHED -wp_magic_quotes-> DEV_SLASHED
      Any -esc_sql-> ESC_SQL
      Unknown propagates unchanged.

    Args:
        mask: taint bitmask
        op: escaping operation name (wp_unslash, wp_magic_quotes, esc_sql, etc.)

    Returns:
        mask with escaping state bits updated
    """
    op = str(op or "").strip().lower()
    # Get current escape state from mask (lower 4 bits)
    escape_state = int(mask) & 0x00F0  # shift escape bits

    if op == "wp_unslash":
        # RAW -> WP_SLASHED; other states propagate
        if escape_state == 0:  # RAW
            escape_state = ESCAPE_WP_SLASHED
        # WP_SLASHED stays WP_SLASHED; DEV_SLASHED stays; etc.
    elif op == "wp_magic_quotes":
        # WP_SLASHED -> DEV_SLASHED; RAW -> DEV_SLASHED (if no unslash prior)
        if escape_state == ESCAPE_WP_SLASHED:
            escape_state = ESCAPE_DEV_SLASHED
        elif escape_state == 0:  # RAW
            escape_state = ESCAPE_DEV_SLASHED
    elif op == "esc_sql":
        # Any state -> ESC_SQL
        escape_state = ESCAPE_ESC_SQL
    elif op == "esc_html":
        # Any state -> ESC_SQL (HTML-escaped, treated like esc_sql for taint)
        escape_state = ESCAPE_ESC_SQL
    elif op == "strip_tags":
        # Strips all HTML, effectively resets to RAW for content purposes
        escape_state = ESCAPE_RAW
    # Unknown / unrecognized ops propagate unchanged

    # Merge escape state bits back into mask (upper bits keep taint, lower 4 become escape)
    # Clear old escape bits, set new ones
    mask_cleared = int(mask) & ~0x00F0  # clear escape bits
    mask_cleared = mask_cleared | escape_state  # set new escape bits
    return mask_cleared & ALL


def merge(*masks: Iterable[int]) -> int:
    out = 0
    for m in masks:
        if isinstance(m, Iterable):
            for v in m:
                out |= int(v) & ALL
        else:
            out |= int(m) & ALL
    return out & ALL


def is_sink_vulnerable(mask: int, sink_kind: str) -> bool:
    required = SINK_MASKS.get(str(sink_kind or "").lower(), 0)
    return bool(required) and bool(int(mask) & required)


def mask_names(mask: int) -> list[str]:
    return [name for name, bit in MASK_BITS.items() if int(mask) & bit]


def escape_names(escape_state: int) -> list[str]:
    """Convert escape state bits to human-readable names."""
    name_map = {
        ESCAPE_RAW: "RAW",
        ESCAPE_WP_SLASHED: "WP_SLASHED",
        ESCAPE_DEV_SLASHED: "DEV_SLASHED",
        ESCAPE_ESC_SQL: "ESC_SQL",
        ESCAPE_UNKNOWN: "UNKNOWN",
    }
    return [name for bit, name in sorted(name_map.items(), reverse=True) if escape_state & bit]


@dataclass(frozen=True)
class HtmlToken:
    start: int
    end: int
    context: str


_TAG_RE = re.compile(r"<!--.*?-->|<script\b[^>]*>.*?</script>|<style\b[^>]*>.*?</style>|<[^>]+>",
                     re.IGNORECASE | re.DOTALL)
_ATTR_RE = re.compile(r'([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*("[^"]*"|\'[^\']*\'|[^\s>]+)')
_URI_ATTRS = {"href", "src", "action", "formatforma", "xlink:href", "poster", "data"}


def lex_html_contexts(html: str) -> list[HtmlToken]:
    """Split HTML into coarse context spans: html_body, tag, comment, js, css."""
    tokens: list[HtmlToken] = []
    cursor = 0
    for m in _TAG_RE.finditer(html):
        if m.start() > cursor:
            tokens.append(HtmlToken(cursor, m.start(), "html_body"))
        raw = m.group(0)
        low = raw.lower()
        if raw.startswith("<!--"):
            ctx = "comment"
        elif low.startswith("<script"):
            ctx = "js_context"
        elif low.startswith("<style"):
            ctx = "css_context"
        else:
            ctx = "tag"
        tokens.append(HtmlToken(m.start(), m.end(), ctx))
        cursor = m.end()
    if cursor < len(html):
        tokens.append(HtmlToken(cursor, len(html), "html_body"))
    return tokens


def context_at(html: str, offset: int, tokens: list[HtmlToken] | None = None) -> str:
    """Classify the HTML rendering context at a character offset."""
    if offset < 0:
        offset = 0
    tokens = tokens if tokens is not None else lex_html_contexts(html)
    for tok in tokens:
        if tok.start <= offset < tok.end:
            if tok.context == "tag":
                raw = html[tok.start:tok.end]
                local = offset - tok.start
                for am in _ATTR_RE.finditer(raw):
                    if am.start(1) <= local < am.end():
                        attr = am.group(1).lower()
                        if attr in _URI_ATTRS:
                            return "uri_attr"
                        if attr.startswith("on"):
                            return "js_attr"
                        return "attr_value"
                return "tag"
            if tok.context == "js_context":
                return "js_context"
            if tok.context == "css_context":
                return "css_context"
            if tok.context == "comment":
                return "comment"
            return tok.context
    return "html_body"


def context_matches_mask(context: str, mask: int, escape_state: int = 0) -> bool:
    """Check if a taint mask is vulnerable in a given HTML context, considering escape state.

    Plan 08: escape state affects XSS vulnerability determination.
    If data has been wp_unslash'd, XSS risk is reduced; if esc_sql'd, SQL risk changes.

    Args:
        context: HTML context from context_at()
        mask: taint bitmask
        escape_state: escaping state bits (ESCAPE_RAW, ESCAPE_WP_SLASHED, etc.)

    Returns:
        True if the mask represents a vulnerability in this context given the escape state
    """
    ctx = str(context or "").lower()
    m = int(mask) & 0xFFF0  # strip escape state bits from mask consideration
    # If data has been escaped, reduce relevant XSS/SQL bits
    if escape_state & ESCAPE_WP_SLASHED:
        # wp_unslash'd: HTML safer, reduce XSS_ATTR and XSS_HTML somewhat
        # (conservative: still vulnerable for attr_value/html_body)
        pass  # could further mask m here if desired
    if escape_state & ESCAPE_ESC_SQL:
        # esc_sql'd: SQL safer, strip SQL bits
        m = m & ~(SQL_VAL | SQL_IDENT)
    if escape_state & ESCAPE_DEV_SLASHED:
        # magic_quotes: backslash-escaped, conservative still flag
        pass

    # Now check context matching on the remaining mask
    if ctx in {"html_body", "html"}:
        return bool(m & (XSS_HTML | XSS_JS))
    if ctx in {"attr_value", "tag"}:
        return bool(m & (XSS_ATTR | XSS_HTML))
    if ctx == "uri_attr":
        return bool(m & (XSS_URI | XSS_HTML))
    if ctx in {"js_context", "js_attr"}:
        return bool(m & XSS_JS)
    return bool(m & XSS_ALL)


def _unq(tok):
    tok = tok.strip()
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in "'\"":
        body = tok[1:-1]
        if tok[0] == "'":
            return body
        return body
    return tok


_STR_RE = r"'(?:\\.|[^'\\])*'"
_STR_RE2 = r'"(?:\\.|[^"\\])*"'


def _split_top(expr):
    """Split a top-level expression by dots, respecting quotes and brackets."""
    parts = []
    depth = 0
    q = ""
    cur = ""
    for ch in str(expr).strip().rstrip(";"):
        if q:
            cur += ch
            if q == ch and (len(cur) < 2 or cur[-2] != "\\"):
                q = ""
        elif ch in "'\"":
            q = ch
            cur += ch
        elif ch in "([{":
            depth += 1
            cur += ch
        elif ch in ")]}":
            depth -= 1
            cur += ch
        elif ch == "." and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur.strip())
    return parts


def parse_callable_expr(expr, current_class=None, namespace=""):
    """Original parse_callable_expr - unchanged for backward compatibility."""
    e = str(expr).strip().rstrip(";")
    if not e:
        return None
    if re.fullmatch(f"(?:{_STR_RE}|{_STR_RE2})", e, re.S):
        return _unq(e).lstrip("\\")
    inner = None
    m = re.fullmatch(r"\[(.*)\]", e, re.S)
    if m:
        inner = m.group(1)
    else:
        m = re.fullmatch(r"array\s*\((.*)\)", e, re.S | re.I)
        if m:
            inner = m.group(1)
    if inner is not None:
        parts = _split_top(inner)
        if len(parts) >= 2:
            first, second = parts[0].strip(), parts[1].strip()
            if not re.fullmatch(f"(?:{_STR_RE}|{_STR_RE2})", second, re.S):
                return None
            meth = _unq(second)
            if first == "$this":
                return f"{current_class}::{meth}" if current_class else None
            if re.fullmatch(f"(?:{_STR_RE}|{_STR_RE2})", first, re.S):
                return f"{_unq(first).lstrip(chr(92))}::{meth}"
            mm = re.match(r"^([A-Za-z_][A-Za-z0-9]*)(?:::class)?$", first)
            if mm:
                cls = mm.group(1).lstrip("\\")
                if cls.lower() in ("self", "static") and current_class:
                    cls = current_class
                elif cls.lower() == "parent":
                    return None
                return f"{cls}::{meth}"
    return None


# Keep original _ASSIGN_RE for backward compatibility
_ASSIGN_RE = re.compile(r"\$([A-Za-z_]\w*)\s*=(?![=>])\s*([^;]+);")