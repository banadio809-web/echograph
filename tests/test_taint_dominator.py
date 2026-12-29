"""Tests for the TaintMask lattice, HTML context lexer, and dominator guard."""

from __future__ import annotations

from cog4_gates.taint_lattice import (
    ALL,
    XSS_ATTR,
    XSS_HTML,
    XSS_URI,
    SQL_VAL,
    context_at,
    context_matches_mask,
    is_sink_vulnerable,
    merge,
    sanitize,
    source_mask,
)
from cog4_gates.dominator_guard import (
    CAP_MANAGE_OPTIONS,
    GuardBlock,
    prove_dominator_guard,
)


def test_sanitizers_strip_expected_bits():
    assert sanitize(ALL, "sanitize_text_field") == ALL & ~XSS_HTML
    assert sanitize(ALL, "esc_attr") == ALL & ~(XSS_HTML | XSS_ATTR)
    assert sanitize(ALL, "esc_url") == ALL & ~(XSS_HTML | XSS_ATTR | XSS_URI)
    assert sanitize(ALL, "absint") == 0
    assert sanitize(ALL, "intval") == 0


def test_merge_and_source_and_sink_match():
    assert source_mask("$_GET['x']") == ALL
    assert source_mask("$_POST['x']") == ALL
    assert source_mask("'safe'") == 0
    assert merge(SQL_VAL, XSS_HTML) == SQL_VAL | XSS_HTML
    assert is_sink_vulnerable(ALL, "sql") is True
    assert is_sink_vulnerable(XSS_URI, "sql") is False


def test_html_context_lexer():
    html = '<a href="/x">link</a><div onclick="go()">t</div><script>var q=1;</script><!-- hi -->'
    assert context_at(html, html.index("/x")) == "uri_attr"
    assert context_at(html, html.index("go()")) == "js_attr"
    assert context_at(html, html.index("link")) == "html_body"
    assert context_at(html, html.index("var q")) == "js_context"
    assert context_at(html, html.index("hi")) == "comment"
    assert context_matches_mask("uri_attr", XSS_URI) is True
    assert context_matches_mask("js_context", XSS_HTML) is False


def test_dominator_guard_proves_dominating_guard():
    blocks = [
        GuardBlock("entry", ("guard",)),
        GuardBlock("guard", ("sink",), capability_level=CAP_MANAGE_OPTIONS,
                   nonce_verified=True),
        GuardBlock("sink"),
    ]
    result = prove_dominator_guard(
        blocks, "entry", "sink", required_capability=CAP_MANAGE_OPTIONS,
        require_nonce=True,
    )
    assert result["proven"] is True
    assert result["capability_level"] == CAP_MANAGE_OPTIONS
    assert result["nonce_verified"] is True


def test_dominator_guard_rejects_bypass_path():
    blocks = [
        GuardBlock("entry", ("guard", "sink")),
        GuardBlock("guard", ("sink",), capability_level=CAP_MANAGE_OPTIONS,
                   nonce_verified=True),
        GuardBlock("sink"),
    ]
    result = prove_dominator_guard(
        blocks, "entry", "sink", required_capability=CAP_MANAGE_OPTIONS,
    )
    assert result["proven"] is False


def test_noreturn_prunes_successors():
    blocks = [
        GuardBlock("entry", ("guard",)),
        GuardBlock("guard", ("sink",), capability_level=CAP_MANAGE_OPTIONS,
                   noreturn=True),
        GuardBlock("sink"),
    ]
    result = prove_dominator_guard(blocks, "entry", "sink",
                                   required_capability=CAP_MANAGE_OPTIONS)
    assert result["proven"] is False
    assert result["reachable"] is False
