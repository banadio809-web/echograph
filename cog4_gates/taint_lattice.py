"""32-bit multi-label taint lattice + HTML context helpers (WordPress).

Implements the TaintMask model from the EchoGraph static-analysis plan:
bitmask union at merges/concatenations, masks removed by WordPress sanitizers,
and a lightweight HTML/attribute/script context lexer for XSS matching.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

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

MASK_BITS = {
    "SQL_VAL": SQL_VAL,
    "SQL_IDENT": SQL_IDENT,
    "XSS_HTML": XSS_HTML,
    "XSS_ATTR": XSS_ATTR,
    "XSS_URI": XSS_URI,
    "XSS_JS": XSS_JS,
    "PATH": PATH,
    "CMD": CMD,
    "OBJ": OBJ,
    "SSRF": SSRF,
    "WP_OPTION": WP_OPTION,
    "REDIRECT": REDIRECT,
}

XSS_ALL = XSS_HTML | XSS_ATTR | XSS_URI | XSS_JS

SANITIZER_STRIPS = {
    "absint": ALL,
    "intval": ALL,
    "intcast": ALL,
    "sanitize_key": ALL,
    "sanitize_text_field": XSS_HTML,
    "esc_attr": XSS_HTML | XSS_ATTR,
    "esc_url": XSS_HTML | XSS_ATTR | XSS_URI,
    "esc_html": XSS_HTML,
    "esc_html__": XSS_HTML,
    "esc_textarea": XSS_HTML,
    "wp_kses_post": XSS_HTML | XSS_ATTR | XSS_JS,
    "wp_strip_all_tags": XSS_HTML,
    "wp_sanitize_redirect": REDIRECT,
}

SINK_MASKS = {
    "sql": SQL_VAL | SQL_IDENT,
    "sql_ident": SQL_IDENT,
    "xss": XSS_ALL,
    "echo": XSS_ALL,
    "file": PATH,
    "path": PATH,
    "command": CMD,
    "serialize": OBJ,
    "ssrf": SSRF,
    "option": WP_OPTION,
    "redirect": REDIRECT,
}

SOURCE_EXPRS = (
    "$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES", "WP_REST_Request",
    "extract(",
)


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


@dataclass(frozen=True)
class HtmlToken:
    start: int
    end: int
    context: str


_TAG_RE = re.compile(r"<!--.*?-->|<script\b[^>]*>.*?</script>|<style\b[^>]*>.*?</style>|<[^>]+>",
                     re.IGNORECASE | re.DOTALL)
_ATTR_RE = re.compile(r'([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*("[^"]*"|\'[^\']*\'|[^\s>]+)')
_URI_ATTRS = {"href", "src", "action", "formaction", "xlink:href", "poster", "data"}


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


def context_matches_mask(context: str, mask: int) -> bool:
    ctx = str(context or "").lower()
    m = int(mask)
    if ctx in {"html_body", "html"}:
        return bool(m & (XSS_HTML | XSS_JS))
    if ctx in {"attr_value", "tag"}:
        return bool(m & (XSS_ATTR | XSS_HTML))
    if ctx == "uri_attr":
        return bool(m & (XSS_URI | XSS_HTML))
    if ctx in {"js_context", "js_attr"}:
        return bool(m & XSS_JS)
    return bool(m & XSS_ALL)
