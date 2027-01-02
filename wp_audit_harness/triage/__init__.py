"""Active-learning triage slice (Plan 20, Wave 1 foundation).

Builds one bounded, ordered review slice per candidate from existing receipts
and source context, attributes sink lines, optionally consults the guard
prover, captures human labels, and selects uncertain/cluster-representative
candidates next.

Feature flag: ``active_learning_triage_slice`` (env
``WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE=1``); default off.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from policies.constants import TRIAGE_NONCE_MINT_RE as _NONCE_MINT_RE
from policies.constants import TRIAGE_NONCE_VERIFY_RE as _NONCE_VERIFY_RE
from policies.constants import TRIAGE_SANITIZERS as _SANITIZERS

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "active_learning_triage_slice"
FLAG_ENV = "WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE"

DISPOSITIONS = {
    "true_positive", "false_positive", "out_of_scope", "unresolved", "needs_runtime",
}
REASON_CODES = {
    "guard_dominates": "A dominating guard protects the sink.",
    "missing_guard": "No required capability or nonce guard found.",
    "nonce_not_auth": "Nonce only protects CSRF, not authorization.",
    "wrong_actor": "Attacker role is above the paid program scope.",
    "not_reachable": "Entrypoint or path is not reachable.",
    "false_sink": "Matched operation is not a security sink.",
    "needs_runtime": "Static evidence is insufficient; local lab needed.",
    "duplicate": "Equivalent finding is already known/reported.",
    "other": "Free-text note required.",
}


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _normalize_line(text: str) -> str:
    return " ".join(text.split())


def attribute_sink_line(
    source: str,
    reported_line: int,
    *,
    sink_expr: str = "",
    code_slice: str = "",
) -> dict[str, Any]:
    """Locate the exact sink line in source, preferring the reported line."""
    lines = source.splitlines()
    needle = _normalize_line(sink_expr or code_slice)
    if needle:
        candidates: list[int] = []
        for idx, line in enumerate(lines, start=1):
            if needle and needle in _normalize_line(line):
                candidates.append(idx)
        if not candidates and len(needle) > 24:
            short = needle[:24]
            candidates = [
                idx for idx, line in enumerate(lines, start=1)
                if short in _normalize_line(line)
            ]
        if candidates:
            best = min(candidates, key=lambda ln: (abs(ln - reported_line), ln))
            return {
                "line": best,
                "reported_line": reported_line,
                "attribution": "source_match",
                "exact": best == reported_line,
                "snippet": lines[best - 1].strip()[:500],
            }
    if 1 <= reported_line <= len(lines):
        return {
            "line": reported_line,
            "reported_line": reported_line,
            "attribution": "reported",
            "exact": False,
            "snippet": lines[reported_line - 1].strip()[:500],
        }
    return {
        "line": reported_line,
        "reported_line": reported_line,
        "attribution": "unresolved",
        "exact": False,
        "snippet": "",
    }


def _nonce_evidence(source: str) -> dict[str, list[dict[str, Any]]]:
    mints: list[dict[str, Any]] = []
    verifies: list[dict[str, Any]] = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        for match in _NONCE_MINT_RE.finditer(line):
            mints.append({"function": match.group(1), "line": lineno, "expr": line.strip()[:300]})
        for match in _NONCE_VERIFY_RE.finditer(line):
            verifies.append({"function": match.group(1), "line": lineno, "expr": line.strip()[:300]})
    return {"mints": mints, "verifies": verifies}


def _sanitizer_evidence(source: str) -> list[dict[str, Any]]:
    observed: list[dict[str, Any]] = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        for name in _SANITIZERS:
            if re.search(rf"\b{name}\s*\(", line):
                observed.append({"sanitizer": name, "line": lineno})
    return observed


def _guard_verdict(source: str | None, sink_line: int, candidate_id: str, file_path: str) -> dict[str, Any]:
    if not source:
        return {"verdict": "unknown", "decision": "keep", "unknown_reason": "source_unavailable",
                "dominating_guards": [], "ineffective_guards": [], "nonce": {"mints": [], "verifies": []}}
    from cog4_gates.guard_prover import prove_guard_dominance

    proof = prove_guard_dominance(source, candidate_id=candidate_id, sink_line=sink_line, source_file=file_path)
    return {
        "verdict": proof["verdict"],
        "decision": proof["decision"],
        "dominating_guards": proof["dominating_guards"],
        "ineffective_guards": proof["ineffective_guards"],
        "nonce": _nonce_evidence(source),
    }




def _sink_validity_flags(source: str | None, sink_line: int, sink_expr: str, code_slice: str) -> list[str]:
    text = source or code_slice or ""
    line_text = ""
    if source and 1 <= sink_line <= len(source.splitlines()):
        line_text = source.splitlines()[sink_line - 1]
    combined = (sink_expr + " " + line_text).strip()
    lowered = combined.lower()
    flags: list[str] = []
    if re.search(r"php://(?:input|output|stdin|stdout)", lowered):
        flags.append("php_stream_pseudo_file")
    if "$_FILES" in combined and "tmp_name" in lowered and re.search(
        r"\b(?:file_get_contents|readfile|unlink|wp_delete_file)\s*\(", combined
    ):
        flags.append("upload_tmp_file")
    if re.search(r"\bwp_handle_upload\s*\(", combined):
        flags.append("wp_handle_upload")
    if re.search(r"\bupdate(?:_site)?_option\s*\(\s*['\"]", combined):
        flags.append("option_key_literal")
    # Internal paths and framework-owned option keys are common false positives.
    if re.search(r"\b(?:file_get_contents|readfile|fopen|file_put_contents|fwrite|unlink|wp_delete_file)\s*\(", combined):
        if any(const in combined for const in ("ABSPATH", "WP_CONTENT_DIR", "WP_PLUGIN_DIR", "__DIR__", "__FILE__", "dirname(__FILE__)", "plugin_dir_path", "plugin_dir_url", "A2OPT_DIR")):
            flags.append("internal_constant_file_path")
        elif not re.search(r"\$_(?:GET|POST|REQUEST|FILES|COOKIE|SERVER)\b", combined) and "$" in combined and not re.search(r"\$_(?:GET|POST|REQUEST|FILES|COOKIE|SERVER)\b", text[-4000:]):
            flags.append("no_request_file_source")
    if re.search(r"\bupdate(?:_site)?_option\s*\(\s*\$this->", combined):
        flags.append("option_key_internal_expression")
    return flags


def build_slice(
    candidate: dict[str, Any],
    *,
    source: str | None = None,
    source_file: str = "",
) -> dict[str, Any]:
    candidate_id = str(
        candidate.get("candidate_id") or candidate.get("finding_id")
        or candidate.get("id") or candidate.get("path_id") or "candidate"
    )
    file_path = str(candidate.get("file_path") or candidate.get("file") or candidate.get("canonical_file") or source_file)
    reported_line = int(candidate.get("line_start") or candidate.get("line") or 0)
    sink_expr = str(candidate.get("sink_type") or candidate.get("sink_symbol") or "")
    code_slice = str(candidate.get("code_slice") or candidate.get("snippet") or "")

    if source is not None:
        attribution = attribute_sink_line(
            source, reported_line or 1, sink_expr=sink_expr, code_slice=code_slice
        )
    else:
        attribution = {
            "line": reported_line, "reported_line": reported_line,
            "attribution": "unresolved" if reported_line else "unresolved",
            "exact": False, "snippet": code_slice[:500],
        }
    sink_line = int(attribution["line"] or reported_line or 0)
    validity_flags = _sink_validity_flags(source, sink_line, sink_expr, code_slice)

    actor_raw = candidate.get("actor") or candidate.get("auth_context")
    actor = str(actor_raw).strip() if actor_raw else "unknown"
    if actor.lower() in {"", "none", "unknown"}:
        actor = "unknown"

    guard_verdict = _guard_verdict(source, sink_line, candidate_id, file_path)
    sanitizers = _sanitizer_evidence(source) if source else []

    unknown_checks: list[dict[str, str]] = []
    if actor == "unknown":
        unknown_checks.append({"unknown": "actor", "next_check": "resolve entrypoint registration actor"})
    if source is None:
        unknown_checks.append({"unknown": "source", "next_check": "attach source file for the candidate"})
    if guard_verdict["verdict"] == "unknown":
        unknown_checks.append({"unknown": "guard", "next_check": "run guard-dominance prover on the sink"})

    payout = candidate.get("payout_estimate")
    if not isinstance(payout, (int, float)):
        payout = {"status": "unknown", "note": "needs routing/EV inputs"}
        unknown_checks.append({"unknown": "payout", "next_check": "route candidate and compute EV"})
    dedupe = candidate.get("dedupe_verdict") or candidate.get("duplicate_evidence")
    if not dedupe:
        dedupe = {"status": "unknown", "note": "no dedupe cache evidence on candidate"}
        unknown_checks.append({"unknown": "duplicate", "next_check": "check dedupe cache"})

    slice_record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "candidate_id": candidate_id,
        "file": file_path,
        "actor": actor,
        "entrypoint_evidence": candidate.get("entrypoint_evidence") or candidate.get("entrypoints") or {
            "status": "unknown",
            "hook": candidate.get("hook") or candidate.get("entrypoint"),
        },
        "path_hops": candidate.get("path_hops") or candidate.get("intermediates") or [],
        "guard_verdict": guard_verdict,
        "sanitizer_verdict": {
            "observed": sanitizers,
            "status": "observed" if sanitizers else "none_observed",
        },
        "sink_evidence": {
            "reported_line": reported_line,
            "line": sink_line,
            "attribution": attribution["attribution"],
            "exact": attribution["exact"],
            "snippet": attribution["snippet"],
            "expression": sink_expr,
            "class": candidate.get("vulnerability_type") or candidate.get("cwe_candidate") or candidate.get("cwe") or "unknown",
            "validity_flags": validity_flags,
            "triage_priority": "low" if validity_flags else "normal",
        },
        "payout_estimate": payout,
        "duplicate_evidence": dedupe,
        "closure": candidate.get("closure") or {
            "complete": bool(candidate.get("closure_complete", False)),
            "unknown_reasons": [item["unknown"] for item in unknown_checks],
        },
        "unknown_checks": unknown_checks,
        "cheapest_next_check": unknown_checks[0]["next_check"] if unknown_checks else "ready to label",
    }
    body = json.dumps(slice_record, sort_keys=True, separators=(",", ":"))
    slice_record["receipt"] = _sha256(body)
    return slice_record


def validate_triage_slice(record: dict[str, Any]) -> None:
    required = {
        "schema_version", "candidate_id", "actor", "entrypoint_evidence", "path_hops",
        "guard_verdict", "sanitizer_verdict", "sink_evidence", "payout_estimate",
        "duplicate_evidence", "closure", "unknown_checks", "cheapest_next_check", "receipt",
    }
    missing = sorted(required - set(record))
    if missing:
        raise ValueError(f"triage slice missing fields: {', '.join(missing)}")
    if record["schema_version"] != SCHEMA_VERSION:
        raise ValueError("unsupported triage slice schema_version")


def capture_label(
    candidate_id: str,
    *,
    disposition: str,
    reason: str,
    human_minutes: float,
    labeller: str,
    labelled_at: str | None = None,
) -> dict[str, Any]:
    if disposition not in DISPOSITIONS:
        raise ValueError(f"invalid disposition: {disposition}")
    if not reason.strip():
        raise ValueError("reason is required")
    if human_minutes < 0:
        raise ValueError("human_minutes must be non-negative")
    label = {
        "schema_version": SCHEMA_VERSION,
        "candidate_id": candidate_id,
        "disposition": disposition,
        "reason": reason,
        "human_minutes": round(float(human_minutes), 2),
        "labeller": labeller,
        "labelled_at": labelled_at or _now(),
    }
    body = json.dumps(label, sort_keys=True, separators=(",", ":"))
    label["receipt"] = _sha256(body)
    return label


def validate_human_label(record: dict[str, Any]) -> None:
    required = {"schema_version", "candidate_id", "disposition", "reason", "human_minutes", "labeller", "labelled_at", "receipt"}
    missing = sorted(required - set(record))
    if missing:
        raise ValueError(f"human label missing fields: {', '.join(missing)}")
    if record["disposition"] not in DISPOSITIONS:
        raise ValueError("invalid human-label disposition")


def cluster_key(slice_record: dict[str, Any]) -> str:
    sink = slice_record.get("sink_evidence") or {}
    expr = _normalize_line(str(sink.get("expression") or ""))
    m = re.match(r"([A-Za-z_][A-Za-z0-9_>:-]*)", expr)
    sink_name = m.group(1) if m else expr[:48]
    return f"{sink.get('class') or 'unknown'}::{sink_name}"


def select_active_slices(
    slices: list[dict[str, Any]],
    *,
    labelled_ids: set[str] | None = None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Rank unlabelled slices by uncertainty and cluster representativeness."""
    labelled_ids = labelled_ids or set()
    remaining = [s for s in slices if s.get("candidate_id") not in labelled_ids]
    cluster_counts: dict[str, int] = {}
    for item in remaining:
        key = cluster_key(item)
        cluster_counts[key] = cluster_counts.get(key, 0) + 1

    def score(item: dict[str, Any]) -> tuple[float, str]:
        unknowns = len(item.get("unknown_checks") or [])
        cluster = cluster_counts.get(cluster_key(item), 1)
        cluster_boost = 1.0 / (1.0 + cluster)
        payout = item.get("payout_estimate")
        ev = float(payout) if isinstance(payout, (int, float)) else 0.0
        # Bound EV contribution so a large estimated payout cannot drown out
        # uncertainty/cluster coverage in active selection.
        ev_component = min(1.0, max(0.0, ev) / 100.0)
        total = 0.6 * unknowns + 0.3 * cluster_boost + 0.15 * ev_component
        return (-total, str(item.get("candidate_id")))

    return sorted(remaining, key=score)[: max(0, limit)]


def suggest_cluster_label(
    target: dict[str, Any],
    labeled_slices: list[dict[str, Any]],
    labels: dict[str, dict[str, Any]],
) -> dict[str, Any] | None:
    """Return a suggestion only; a human must confirm it."""
    key = cluster_key(target)
    for item in labeled_slices:
        if item.get("candidate_id") == target.get("candidate_id"):
            continue
        if cluster_key(item) != key:
            continue
        label = labels.get(str(item.get("candidate_id")))
        if label:
            return {
                "candidate_id": target.get("candidate_id"),
                "cluster": key,
                "source_candidate_id": item.get("candidate_id"),
                "suggested_disposition": label.get("disposition"),
                "suggested_reason": label.get("reason"),
                "propagation": "suggestion_only",
                "requires_human_confirmation": True,
            }
    return None


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    items: list[dict[str, Any]] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSONL at line {lineno}: {exc}") from exc
        if not isinstance(item, dict):
            raise ValueError(f"JSONL line {lineno} must be an object")
        items.append(item)
    return items


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--queue", required=True, type=Path)
    parser.add_argument("--source-root", type=Path, default=None)
    parser.add_argument("--mode", choices=["active", "linear"], default="active")
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--label", default=None, help="candidate_id to label")
    parser.add_argument("--disposition", default=None)
    parser.add_argument("--reason", default=None)
    parser.add_argument("--minutes", type=float, default=0.0)
    parser.add_argument("--labeller", default=os.environ.get("USER") or "operator")
    parser.add_argument("--labels-out", type=Path, default=None)
    args = parser.parse_args(argv)

    candidates = _load_jsonl(args.queue)
    slices: list[dict[str, Any]] = []
    for candidate in candidates:
        file_path = str(candidate.get("file_path") or candidate.get("file") or "")
        source = None
        if args.source_root and file_path:
            candidate_file = args.source_root / file_path
            if candidate_file.is_file():
                source = candidate_file.read_text(encoding="utf-8", errors="ignore")
        slice_record = build_slice(candidate, source=source, source_file=file_path)
        validate_triage_slice(slice_record)
        slices.append(slice_record)

    out_path = args.out or args.queue.with_name(args.queue.stem + "_triage_slices.jsonl")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as handle:
        for item in slices:
            handle.write(json.dumps(item, sort_keys=True) + "\n")

    if args.label:
        if not (args.disposition and args.reason):
            raise SystemExit("--label requires --disposition and --reason")
        label = capture_label(
            args.label, disposition=args.disposition, reason=args.reason,
            human_minutes=args.minutes, labeller=args.labeller,
        )
        validate_human_label(label)
        labels_out = args.labels_out or args.queue.with_name("triage_labels.jsonl")
        labels_out.parent.mkdir(parents=True, exist_ok=True)
        with labels_out.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(label, sort_keys=True) + "\n")

    if args.mode == "active":
        selected = select_active_slices(slices, limit=args.limit)
    else:
        selected = slices[: args.limit]
    print(json.dumps({"slices": len(slices), "selected": len(selected), "out": str(out_path)}, sort_keys=True))
    return 0
