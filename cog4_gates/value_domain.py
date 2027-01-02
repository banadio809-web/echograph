"""Sanitizer-context lattice and value-domain solver (Plan 08 foundation).

Models sanitizer transfer effects per PHP output/sink context and solves a small
set of value-domain targets with explicit reachable/unreachable/unknown verdicts.

Feature flag: ``sanitizer_context_value_domain`` (env
``WP_AUDIT_SANITIZER_CONTEXT_VALUE_DOMAIN=1``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os

from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "sanitizer_context_value_domain"
FLAG_ENV = "WP_AUDIT_SANITIZER_CONTEXT_VALUE_DOMAIN"

CONTEXTS = (
    "html_body", "html_attr", "js", "url", "sql_value", "sql_identifier",
    "path", "option_key", "header", "serialized",
)

# sanitizer -> contexts where its transformation actually protects the value
SAFE_CONTEXTS: dict[str, frozenset[str]] = {
    "esc_html": frozenset({"html_body", "html_attr"}),
    "esc_attr": frozenset({"html_attr"}),
    "esc_js": frozenset({"js"}),
    "esc_url": frozenset({"url"}),
    "wp_kses": frozenset({"html_body"}),
    "wp_kses_post": frozenset({"html_body"}),
    "sanitize_text_field": frozenset({"html_body"}),
    "sanitize_key": frozenset({"option_key"}),
    "sanitize_email": frozenset({"header"}),
    "sanitize_file_name": frozenset({"path"}),
    "basename": frozenset({"path"}),
    "realpath": frozenset({"path"}),
    "esc_sql": frozenset({"sql_value"}),
    "absint": frozenset({"numeric"}),
    "intval": frozenset({"numeric"}),
    "floatval": frozenset({"numeric"}),
}


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sanitizer_effect(function_name: str, context: str) -> dict[str, Any]:
    """Return the context-specific effect of a sanitizer/escaping function."""
    func = function_name.strip()
    effect = "effective" if context in SAFE_CONTEXTS.get(func, frozenset()) else "context_mismatch"
    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "sanitizer_effect",
        "function": func,
        "context": context,
        "effect": effect,
        "evidence_version": "wp-sanitizer-table-1",
    }
    record["receipt"] = _sha256(json.dumps(record, sort_keys=True, separators=(",", ":")))
    return record


def _verdict(
    candidate_id: str,
    target: str,
    *,
    reachable: bool | None,
    witness_class: str,
    proof: str,
    unknown_reason: str | None = None,
    value_domain: dict[str, Any] | None = None,
) -> dict[str, Any]:
    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "domain_verdict",
        "candidate_id": candidate_id,
        "target": target,
        "reachable": reachable,
        "witness_class": witness_class,
        "proof": proof,
        "unknown_reason": unknown_reason,
        "value_domain": value_domain or {},
    }
    record["receipt"] = _sha256(json.dumps(record, sort_keys=True, separators=(",", ":")))
    return record


def solve_target(
    candidate_id: str,
    *,
    context: str,
    target: str,
    sanitizers: list[str] | None = None,
    allowlist: list[str] | None = None,
    comparison: str = "strict",
    regex: str | None = None,
    anchored: bool = True,
) -> dict[str, Any]:
    """Solve whether an attacker-controlled value can still reach the target."""
    sanitizers = list(sanitizers or [])
    effects = {name: sanitizer_effect(name, context)["effect"] for name in sanitizers}
    effective = [name for name, effect in effects.items() if effect == "effective"]
    value_domain = {
        "context": context,
        "sanitizers_applied": sanitizers,
        "effects": effects,
        "allowlist": allowlist,
        "comparison": comparison,
        "regex": regex,
        "anchored": anchored,
    }

    if target == "option_key_control":
        if allowlist:
            if comparison == "strict":
                return _verdict(
                    candidate_id, target, reachable=False, witness_class="allowlist",
                    proof="strict in_array allowlist restricts the key domain",
                    value_domain=value_domain,
                )
            return _verdict(
                candidate_id, target, reachable=None, witness_class="loose_allowlist",
                proof="loose in_array comparison does not prove key control",
                unknown_reason="loose_allowlist_type_juggling",
                value_domain=value_domain,
            )
        return _verdict(
            candidate_id, target, reachable=True, witness_class="open_key_domain",
            proof="no allowlist constrains the attacker-controlled key",
            value_domain=value_domain,
        )

    if target == "path_traversal":
        if regex is not None:
            if anchored:
                return _verdict(
                    candidate_id, target, reachable=False, witness_class="anchored_regex",
                    proof="anchored preg_match validates the full path token",
                    value_domain=value_domain,
                )
            return _verdict(
                candidate_id, target, reachable=True, witness_class="unanchored_regex",
                proof="unanchored preg_match allows traversal characters outside the match",
                value_domain=value_domain,
            )
        if any(name in effective for name in ("basename", "realpath", "sanitize_file_name")):
            return _verdict(
                candidate_id, target, reachable=False, witness_class="path_sanitizer",
                proof="path-only sanitizer removes traversal components",
                value_domain=value_domain,
            )
        return _verdict(
            candidate_id, target, reachable=True, witness_class="open_path_domain",
            proof="no path-only normalization constrains the value",
            value_domain=value_domain,
        )

    if target == "negative_or_string_sql":
        if any(name in {"absint", "intval", "floatval"} for name in effective) or any(
            name in {"absint", "intval", "floatval"} for name in sanitizers
        ):
            return _verdict(
                candidate_id, target, reachable=False, witness_class="numeric_domain",
                proof="numeric conversion restricts the value to a number",
                value_domain=value_domain,
            )
        return _verdict(
            candidate_id, target, reachable=True, witness_class="open_value_domain",
            proof="no numeric conversion constrains the SQL value",
            value_domain=value_domain,
        )

    if target == "authorised_object_selection":
        return _verdict(
            candidate_id, target, reachable=True, witness_class="numeric_id_selection",
            proof="numeric conversion does not verify object authorization or ownership",
            value_domain=value_domain,
        )

    if target == "sql_injection":
        if any(name in {"esc_sql", "prepare"} for name in effective):
            return _verdict(
                candidate_id, target, reachable=False, witness_class="sql_context_safe",
                proof="SQL-context escaping constrains the value",
                value_domain=value_domain,
            )
        if any(name in {"esc_html", "esc_attr", "sanitize_text_field"} for name in sanitizers):
            return _verdict(
                candidate_id, target, reachable=True, witness_class="context_mismatch",
                proof="HTML/text sanitizer does not protect a SQL value context",
                value_domain=value_domain,
            )
        return _verdict(
            candidate_id, target, reachable=True, witness_class="open_value_domain",
            proof="no SQL-context protection is applied",
            value_domain=value_domain,
        )

    if target.startswith("extension=") or target.startswith("role=") or target.startswith("value="):
        target_value = target.split("=", 1)[1]
        if allowlist:
            if target_value in allowlist and comparison == "strict":
                return _verdict(
                    candidate_id, target, reachable=False, witness_class="value_not_in_allowlist",
                    proof="target value is excluded by the strict allowlist",
                    value_domain=value_domain,
                )
            if target_value not in allowlist:
                return _verdict(
                    candidate_id, target, reachable=False, witness_class="value_not_in_allowlist",
                    proof="target value is outside the allowlist",
                    value_domain=value_domain,
                )
            return _verdict(
                candidate_id, target, reachable=None, witness_class="loose_allowlist",
                proof="loose comparison cannot prove the target value is excluded",
                unknown_reason="loose_allowlist_type_juggling",
                value_domain=value_domain,
            )
        return _verdict(
            candidate_id, target, reachable=True, witness_class="open_value_domain",
            proof="no constraint excludes the target value",
            value_domain=value_domain,
        )

    return _verdict(
        candidate_id, target, reachable=None, witness_class="unknown",
        proof="target is not modeled by the current context lattice",
        unknown_reason="unmodeled_target",
        value_domain=value_domain,
    )


def validate_value_domain_record(record: dict[str, Any]) -> None:
    record_type = record.get("record_type")
    required_by_type = {
        "value_domain": {"candidate_id", "variable", "context", "domain_kind", "sanitizers_applied"},
        "sanitizer_effect": {"function", "context", "effect", "evidence_version"},
        "domain_verdict": {"candidate_id", "target", "reachable", "witness_class", "proof", "unknown_reason"},
    }
    if record_type not in required_by_type:
        raise ValueError("unknown value-domain record_type")
    missing = sorted(required_by_type[record_type] - set(record))
    if missing:
        raise ValueError(f"value-domain {record_type} missing fields: {', '.join(missing)}")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported value-domain schema_version")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-id", default="candidate")
    parser.add_argument("--context", required=True, choices=CONTEXTS)
    parser.add_argument("--target", required=True)
    parser.add_argument("--sanitizer", action="append", default=[])
    parser.add_argument("--allowlist", nargs="*", default=None)
    parser.add_argument("--comparison", choices=["strict", "loose"], default="strict")
    parser.add_argument("--regex", default=None)
    parser.add_argument("--unanchored", action="store_true")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    verdict = solve_target(
        args.candidate_id, context=args.context, target=args.target,
        sanitizers=args.sanitizer, allowlist=args.allowlist,
        comparison=args.comparison, regex=args.regex, anchored=not args.unanchored,
    )
    validate_value_domain_record(verdict)
    text = json.dumps(verdict, sort_keys=True)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
