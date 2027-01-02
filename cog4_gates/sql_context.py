"""SQL query-context solver (Plan 13 foundation).

Models wpdb->prepare placeholders, quoted-placeholder misuse, identifier
allowlists, ORDER BY fragments, and raw concatenated query contexts.

Feature flag: ``sql_query_context_solver`` (env
``WP_AUDIT_SQL_QUERY_CONTEXT_SOLVER=1``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "sql_query_context_solver"
FLAG_ENV = "WP_AUDIT_SQL_QUERY_CONTEXT_SOLVER"

_PLACEHOLDER_RE = re.compile(r"%(s|d|f|i)")
_STRUCTURAL_CONTEXTS = frozenset({"identifier", "table", "list", "order_by", "limit"})
_VALUE_CONTEXTS = frozenset({"value", "quoted_value", "like"})


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _receipt(record: dict[str, Any]) -> str:
    return _sha256(json.dumps({k: v for k, v in record.items() if k != "receipt"}, sort_keys=True, separators=(",", ":")))


def _quoted_mask(template: str) -> list[bool]:
    mask = [False] * len(template)
    quote = ""
    escape = False
    for idx, ch in enumerate(template):
        if quote:
            mask[idx] = True
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
            mask[idx] = True
    return mask


def parse_template(template: str) -> list[dict[str, Any]]:
    mask = _quoted_mask(template)
    parts: list[dict[str, Any]] = []
    for match in _PLACEHOLDER_RE.finditer(template):
        kind = match.group(1)
        quoted = any(mask[i] for i in range(match.start(), match.end()))
        context = "identifier" if kind == "i" else ("numeric_value" if kind in {"d", "f"} else "string_value")
        if quoted:
            context = "quoted_value"
        parts.append(
            {
                "placeholder": match.group(0),
                "placeholder_type": kind,
                "position": match.start(),
                "quoted": quoted,
                "context": context,
            }
        )
    return parts


def analyze_prepare(
    candidate_id: str,
    *,
    sink: str = "wpdb->query",
    query_template: str,
    args: list[Any] | None = None,
    used_return: bool = True,
    allowlist: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Analyze a wpdb->prepare-style query template and emit records."""
    placeholders = parse_template(query_template)
    args = list(args or [])
    records: list[dict[str, Any]] = []
    for part in placeholders:
        fragment = {
            "schema_version": SCHEMA_VERSION,
            "record_type": "query_fragment",
            "candidate_id": candidate_id,
            "source": "prepare_argument",
            "context": part["context"],
            "sanitizers": [],
            "placeholder_type": part["placeholder_type"],
            "quoted": part["quoted"],
        }
        fragment["receipt"] = _receipt(fragment)
        records.append(fragment)

    quoted_misuse = any(p["placeholder_type"] == "s" and p["quoted"] for p in placeholders)
    has_identifier = any(p["placeholder_type"] == "i" for p in placeholders)
    identifier_values = [
        args[idx] for idx, part in enumerate(placeholders)
        if part["placeholder_type"] == "i" and idx < len(args)
    ]
    identifier_allowlisted = bool(allowlist) and all(
        str(value) in set(allowlist) for value in identifier_values
    ) if has_identifier else True

    if quoted_misuse:
        verdict, reason = "candidate", "quoted_placeholder_misuse"
    elif has_identifier and not identifier_allowlisted:
        verdict, reason = "candidate", "identifier_placeholder_unvalidated"
    elif not used_return:
        verdict, reason = "candidate", "prepare_return_ignored"
    elif len(args) != len(placeholders):
        verdict, reason = "unknown", "argument_placeholder_count_mismatch"
    else:
        verdict, reason = "killed", None

    candidate = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "sql_candidate",
        "candidate_id": candidate_id,
        "actor": "unknown",
        "sink": sink,
        "query_template": query_template,
        "attacker_fragments": [
            {"position": p["position"], "context": p["context"], "placeholder": p["placeholder"]}
            for p in placeholders
        ],
        "contexts": sorted({p["context"] for p in placeholders}),
        "prepare_evidence": {
            "function": sink,
            "used_return": used_return,
            "placeholder_count": len(placeholders),
            "args_count": len(args),
            "allowlist": allowlist or [],
            "quoted_placeholders": [p["placeholder"] for p in placeholders if p["quoted"]],
        },
        "verdict": verdict,
        "unknown_reason": reason if verdict != "killed" else None,
    }
    if reason and verdict == "candidate":
        candidate["reason_code"] = reason
    candidate["receipt"] = _receipt(candidate)
    records.append(candidate)
    return records


def analyze_raw_query(
    candidate_id: str,
    *,
    sink: str = "wpdb->get_results",
    query_template: str,
    fragments: list[dict[str, Any]],
    allowlist: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Analyze a raw/concatenated query with contextual attacker fragments."""
    records: list[dict[str, Any]] = []
    unsafe: list[str] = []
    for index, fragment in enumerate(fragments):
        context = str(fragment.get("context") or "value")
        source = str(fragment.get("source") or "request")
        sanitizers = [str(s) for s in fragment.get("sanitizers") or []]
        quoted = bool(fragment.get("quoted", context == "quoted_value"))
        frag = {
            "schema_version": SCHEMA_VERSION,
            "record_type": "query_fragment",
            "candidate_id": candidate_id,
            "source": source,
            "context": context,
            "sanitizers": sanitizers,
            "placeholder_type": None,
            "quoted": quoted,
        }
        frag["receipt"] = _receipt(frag)
        records.append(frag)
        if context in _STRUCTURAL_CONTEXTS:
            if not allowlist:
                unsafe.append(f"{context}_fragment_without_allowlist")
        elif context in _VALUE_CONTEXTS:
            if "esc_sql" not in sanitizers and "prepare" not in sanitizers:
                unsafe.append(f"value_fragment_without_sql_escape_{index}")
    if unsafe:
        verdict, reason = "candidate", unsafe[0]
    else:
        verdict, reason = "killed", None
    candidate = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "sql_candidate",
        "candidate_id": candidate_id,
        "actor": "unknown",
        "sink": sink,
        "query_template": query_template,
        "attacker_fragments": [
            {"source": f.get("source"), "context": f.get("context"), "sanitizers": f.get("sanitizers") or []}
            for f in fragments
        ],
        "contexts": sorted({str(f.get("context") or "value") for f in fragments}),
        "prepare_evidence": {"function": sink, "used_return": False, "allowlist": allowlist or []},
        "verdict": verdict,
        "unknown_reason": reason if verdict != "killed" else None,
    }
    if reason and verdict == "candidate":
        candidate["reason_code"] = reason
    candidate["receipt"] = _receipt(candidate)
    records.append(candidate)
    return records


def classify_wpdb_array(
    candidate_id: str,
    *,
    operation: str,
    key_domain: str,
    value_domain: str,
    table_domain: str,
) -> dict[str, Any]:
    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "wpdb_array_flow",
        "candidate_id": candidate_id,
        "operation": operation,
        "key_domain": key_domain,
        "value_domain": value_domain,
        "table_domain": table_domain,
    }
    record["receipt"] = _receipt(record)
    return record


def validate_sql_context_record(record: dict[str, Any]) -> None:
    record_type = record.get("record_type")
    required_by_type = {
        "sql_candidate": {
            "candidate_id", "actor", "sink", "query_template", "attacker_fragments",
            "contexts", "prepare_evidence", "verdict",
        },
        "query_fragment": {
            "candidate_id", "source", "context", "sanitizers", "placeholder_type", "quoted",
        },
        "wpdb_array_flow": {
            "candidate_id", "operation", "key_domain", "value_domain", "table_domain",
        },
    }
    if record_type not in required_by_type:
        raise ValueError("unknown SQL-context record_type")
    missing = sorted(required_by_type[record_type] - set(record))
    if missing:
        raise ValueError(f"SQL-context {record_type} missing fields: {', '.join(missing)}")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported SQL-context schema_version")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-id", default="candidate")
    parser.add_argument("--template", required=True)
    parser.add_argument("--arg", action="append", default=[])
    parser.add_argument("--allowlist", nargs="*", default=None)
    parser.add_argument("--not-used", action="store_true")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    records = analyze_prepare(
        args.candidate_id, query_template=args.template, args=args.arg,
        allowlist=args.allowlist, used_return=not args.not_used,
    )
    text = "\n".join(json.dumps(r, sort_keys=True) for r in records if validate_sql_context_record(r) is None)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
