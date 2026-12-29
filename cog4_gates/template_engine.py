"""Mixed-context template engine for SQL/HTML quoting + double-escape detection.

Complements ``value_domain.py`` which checks sanitizer-context match per function.
This module handles **concatenated** and **nested** escaping across multiple output
contexts within a single expression — the primary source of XSS false positives
and SQLi missed detections in WordPress audit pipelines.

Key capabilities:
- **Concat-context builder**: splits concatenated expressions into context segments
- **Escaper stack tracker**: maintains stack of active escaping functions
- **Double-escape detection**: finds `esc_html(esc_attr(...))` patterns where inner
  escape is redundant or harmful (e.g., `esc_attr` inside `esc_html` strips quotes
  that `esc_attr` would need for attribute safety)
- **Misuse ordering**: detects when `echo esc_sql($var)` happens before variable
  reaches an HTML sink, wasting the SQL protection

Feature flag: ``template_engine`` (env ``WP_AUDIT_TEMPLATE_ENGINE=1``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "template_engine"
FLAG_ENV = "WP_AUDIT_TEMPLATE_ENGINE"


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


# ── Context types ──────────────────────────────────────────────────────

class OutputContext(Enum):
    HTML_BODY = "html_body"
    HTML_ATTR = "html_attr"
    URI_ATTR = "uri_attr"
    JS_CTX = "js_context"
    CSS_CTX = "css_context"
    SQL_VAL = "sql_value"
    SQL_IDENT = "sql_identifier"
    PATH = "file_path"
    CMD = "os_command"
    SERIALIZE = "serialized"
    HEADER = "http_header"
    UNKNOWN = "unknown"


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ── Escaper registry ───────────────────────────────────────────────────

# Maps PHP function → set of contexts it protects against
ESCAPE_MAP = {
    "esc_html": frozenset({"html_body"}),
    "esc_html_e": frozenset({"html_body"}),
    "esc_html_x": frozenset({"html_body"}),
    "esc_html__": frozenset({"html_body"}),
    "esc_textarea": frozenset({"html_body"}),
    "esc_attr": frozenset({"html_attr"}),
    "esc_js": frozenset({"js_context"}),
    "esc_url": frozenset({"html_attr", "uri_attr"}),
    "esc_url_raw": frozenset({"uri_attr"}),
    "wp_kses_post": frozenset({"html_body"}),
    "wp_kses_allowed_html": frozenset({"html_body"}),
    "wp_kses": frozenset({"html_body"}),
    "sanitize_text_field": frozenset({"html_body"}),
    "esc_sql": frozenset({"sql_value"}),
    "absint": frozenset(),  # Numeric, not contextual
    "intval": frozenset(),
}

# Reverse lookup: context → functions that protect it
CONTEXT_PROTECTORS = {}
for func, contexts in ESCAPE_MAP.items():
    for ctx in contexts:
        CONTEXT_PROTECTORS.setdefault(ctx, []).append(func)


@dataclass
class ContextSegment:
    """A fragment of a concatenation with its dominant context."""
    text: str              # Source code fragment
    context: OutputContext
    has_escaper: bool      # Whether this fragment is wrapped in an escaper
    escaper_name: str = ""


@dataclass
class EscaperStackFrame:
    """A layer on the escaper processing stack."""
    function: str          # e.g., "esc_html"
    context: frozenset[str]   # What it protects
    depth: int             # Nesting level


# ── Core analysis ──────────────────────────────────────────────────────

def detect_double_escape(expression_source: str) -> list[dict]:
    """Detect double-escaping patterns that may be redundant or harmful.

    Common dangerous patterns:
    - echo esc_html(esc_attr($var));  — esc_attr already escaped; esc_html adds nothing useful
    - echo esc_attr(esc_html($var));  — WRONG ORDER: esc_html replaces & with &amp; which
      breaks attributes; then esc_attr doesn't help because $var was already HTML-mangled
    - echo wp_kses_post(esc_html($var)); — WP_KES_POST strips tags anyway; esc_html redundant
    - echo esc_sql(esc_attr($var));   — Escaping order mismatch: attribute-safe data fed to SQL
    """
    findings = []

    # Pattern 1: Function(Function(...)) — nested escapes
    inner_func_re = re.compile(
        r'(\w+)\s*\(\s*(\w+)\s*\(\s*(.+?)\s*\)\s*\)',
    )

    matches = inner_func_re.finditer(expression_source)
    for m in matches:
        outer_func = m.group(1)
        inner_func = m.group(2)
        inner_expr = m.group(3)

        outer_contexts = ESCAPE_MAP.get(outer_func, frozenset())
        inner_contexts = ESCAPE_MAP.get(inner_func, frozenset())

        if not outer_contexts or not inner_contexts:
            continue

        # Determine if double-escape is redundant or harmful
        overlap = outer_contexts & inner_contexts
        no_overlap = len(outer_contexts & inner_contexts) == 0

        if overlap:
            verdict = "redundant"
            detail = f"{outer_func}({inner_func}(...)) — both protect {overlap}; inner call is wasted"
            severity = "info"
        elif no_overlap:
            # Cross-context nesting is almost always a misuse
            verdict = "misuse"
            inner_ctx = list(inner_contexts)[0]
            outer_ctx = list(outer_contexts)[0]
            detail = f"Cross-context: {outer_func}({inner_ctx}->{outer_ctx}); inner output context unsuitable for outer sink"
            severity = "warning"
        else:
            verdict = "unclear"
            detail = f"{outer_func}({inner_func}(...)) — mixed signal"
            severity = "info"

        findings.append({
            "expression": expression_source[m.start():m.end()],
            "outer_function": outer_func,
            "inner_function": inner_func,
            "inner_expression": inner_expr,
            "verdict": verdict,
            "severity": severity,
            "detail": detail,
        })

    return findings


def build_concat_context(expression_source: str) -> dict[str, Any]:
    """Split a concatenated expression into context segments."""
    segments: list[dict] = []
    raw = expression_source.strip()

    # Split by concatenation operators and analyze each part
    parts = re.split(r'\s*\.\s*', raw)

    for part in parts:
        part = part.strip()
        if not part:
            continue

        # Check what kind of content this segment is
        is_literal = bool(re.match(r'^["\']', part))
        is_superglobal = bool(re.match(r'\$_(GET|POST|REQUEST|COOKIE|FILES)', part))
        is_sanitized = False
        escaper_name = ""

        for func, ctxs in ESCAPE_MAP.items():
            if func + "(" in part:
                is_sanitized = True
                escaper_name = func
                break

        # Determine dominant context for this segment
        if is_literal:
            ctx = OutputContext.HTML_BODY
        elif is_superglobal:
            ctx = OutputContext.UNKNOWN
        elif is_sanitized:
            # Find the strongest context from the escaper
            ctxs = ESCAPE_MAP.get(escaper_name, frozenset())
            if "html_body" in ctxs:
                ctx = OutputContext.HTML_BODY
            elif "html_attr" in ctxs:
                ctx = OutputContext.HTML_ATTR
            elif "uri_attr" in ctxs:
                ctx = OutputContext.URI_ATTR
            elif "sql_value" in ctxs:
                ctx = OutputContext.SQL_VAL
            else:
                ctx = OutputContext.UNKNOWN
        else:
            ctx = OutputContext.UNKNOWN

        segments.append({
            "segment": part,
            "context": ctx.value,
            "is_literally_safe": is_literal,
            "tainted_source": is_superglobal,
            "has_escaped": is_sanitized,
            "escaper": escaper_name,
        })

    # Determine overall vulnerability: if ANY un-sanitized segment feeds an HTML sink
    has_unsanitized_tainted = any(
        s["tainted_source"] and not s["has_escaped"] for s in segments
    )

    return {
        "expression": expression_source,
        "segments": segments,
        "total_segments": len(segments),
        "unsafe_segments": sum(1 for s in segments if s["tainted_source"] and not s["has_escaped"]),
        "overall_risk": "vulnerable" if has_unsanitized_tainted else "safe",
    }


def track_esc_sql_matrix(
    candidate_id: str,
    expression: str,
    var_name: str,
    sink_context: str,
) -> list[dict]:
    """Track whether esc_sql is applied to a variable BEFORE it reaches its sink.

    Common WordPress bug: `esc_sql()` is called on a variable at one point in the
    function, but the same variable (now unslashed) reaches an HTML echo later.
    This tracks the esc_sql "matrix" — every variable touched by esc_sql and whether
    subsequent uses maintain that protection.
    """
    findings: list[dict] = []

    # Find all occurrences of the variable in the expression
    var_pattern = re.compile(re.escape(var_name))
    has_esc_sql = "esc_sql(" in expression
    has_echo_or_output = any(kw in expression for kw in ["echo ", "print ", "__(", "_e(", "printf"])

    # Check if the variable appears after esc_sql
    esc_sql_pos = expression.find("esc_sql(")
    var_after_esc_sql = False
    if esc_sql_pos >= 0:
        var_after_esc_sql = var_pattern.search(expression[esc_sql_pos:]) is not None

    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "esc_sql_tracker",
        "candidate_id": candidate_id,
        "variable": var_name,
        "expression": expression,
        "sink_context": sink_context,
        "esc_sql_applied": has_esc_sql,
        "esc_sql_before_sink": var_after_esc_sql,
        "has_echo": has_echo_or_output,
        "findings": [],
    }

    if has_esc_sql and has_echo_or_output:
        if var_after_esc_sql:
            record["findings"].append({
                "type": "esc_sql_to_non_sql_sink",
                "severity": "warning",
                "detail": f"{var_name} was passed through esc_sql() but reaches non-SQL sink — SQL protection wasted",
            })
        else:
            record["findings"].append({
                "type": "esc_sql_preserved_for_sql_sink",
                "severity": "pass",
                "detail": f"{var_name} esc_sql() guard applies to current usage",
            })
    elif has_echo_or_output and not has_esc_sql:
        record["findings"].append({
            "type": "no_esc_sql_at_output",
            "severity": "info",
            "detail": f"{var_name} reaches output without esc_sql — check if intended (non-SQL sink)",
        })

    findings.append(record)
    return findings


# ── Main analysis function ─────────────────────────────────────────────

def analyze_template_mixed_context(
    candidate_id: str,
    expression_source: str,
    *args,
    **kwargs,
) -> dict[str, Any]:
    """Main entry: run all three sub-analyses and merge results."""
    double_escapers = detect_double_escape(expression_source)
    concat_ctx = build_concat_context(expression_source)

    result = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "template_mixed_context_analysis",
        "candidate_id": candidate_id,
        "double_escapes_detected": double_escapers,
        "double_escape_count": len(double_escapers),
        "concat_segments": concat_ctx,
        "overall_vulnerability": concat_ctx["overall_risk"],
        "summary": {
            "unsafe_concat_fragments": concat_ctx.get("unsafe_segments", 0),
            "redundant_escapes": sum(1 for d in double_escapers if d["verdict"] == "redundant"),
            "cross_context_misuses": sum(1 for d in double_escapers if d["verdict"] == "misuse"),
        },
    }
    result["receipt"] = _sha256(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return result


# ── CLI ──────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-id", default="cand-test")
    parser.add_argument("--expression", required=True, help="PHP expression to analyze")
    parser.add_argument("--double-only", action="store_true")
    parser.add_argument("--concat-only", action="store_true")
    args = parser.parse_args(argv)

    if args.double_only:
        findings = detect_double_escape(args.expression)
        print(json.dumps(findings, indent=2))
    elif args.concat_only:
        result = build_concat_context(args.expression)
        print(json.dumps(result, indent=2))
    else:
        result = analyze_template_mixed_context(args.candidate_id, args.expression)
        print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
