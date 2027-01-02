"""Producer wiring + program-outcome feedback/calibration loop (gap 9).

Maps runner/state verdicts to feedback.TriageLabel values, records program
outcomes (accepted/rejected/duplicate/payout/...) against the lifecycle
store, and only exposes a detector reliability as *calibrated* once enough
held-out labels exist (n >= CALIBRATION_MIN_N). Below that threshold the
reliability stays None and priors.expected_value labels it uncalibrated --
no score is faked.

Outcome -> benchmark truth mapping (benchmark_records_from_labels):
  accepted, payout            -> truth positive
  rejected, duplicate, refuted,
  patched_retest              -> truth negative (no longer / never a real,
                                   reportable finding; patched_retest is the
                                   patched-version negative control)
  pending (incl. submitted)   -> skipped (no label truth yet)
Prediction mirrors triage: real -> finding, unresolved -> inconclusive,
everything else -> cleared.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from pathlib import Path
from typing import Any, Iterable

from ..evaluation import BenchmarkRecord, evaluate_labeled_findings
from .feedback import OUTCOMES, TRIAGE_LABELS, TriageLabel, calibration, precision_by

CALIBRATION_MIN_N = 30

_OUTCOME_ALIASES = {
    "submitted": "pending",
    "paid": "payout",
    "closed_duplicate": "duplicate",
    "patched": "patched_retest",
    "retest_patched": "patched_retest",
}

VERDICT_TO_TRIAGE = {
    "confirmed_candidate": "real",
    "refuted_candidate": "fp_pattern",
}


def normalize_outcome(outcome: str) -> str:
    raw = str(outcome or "").strip().lower()
    if raw in OUTCOMES:
        return raw
    if raw in _OUTCOME_ALIASES:
        return _OUTCOME_ALIASES[raw]
    raise ValueError(f"unknown program outcome: {outcome!r} (expected one of {OUTCOMES} or {sorted(_OUTCOME_ALIASES)})")


def _first(result: dict, *keys: str) -> str:
    for key in keys:
        value = result.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


def verdict_to_triage_label(result: dict, *, detector: str = "", minutes_spent: float = 0.0) -> TriageLabel | None:
    if not isinstance(result, dict):
        return None
    verdict = str(result.get("verdict") or "").strip()
    explicit = str(result.get("triage") or "").strip()
    if explicit in TRIAGE_LABELS and not verdict:
        triage = explicit
    elif verdict in VERDICT_TO_TRIAGE:
        triage = VERDICT_TO_TRIAGE[verdict]
    elif explicit in TRIAGE_LABELS:
        triage = explicit
    else:
        return None
    if triage == "fp_pattern":
        blob = " ".join(str(result.get(k) or "") for k in ("classification", "guard_pattern", "guard")).lower()
        if "capabilit" in blob:
            triage = "gated_by_capability"
        elif "nonce" in blob:
            triage = "gated_by_nonce"
        elif "signature" in blob or "hmac" in blob:
            triage = "gated_by_signature"
    candidate_id = _first(result, "candidate_id", "hypothesis_id", "occurrence_id", "finding_id", "slug")
    payout_value = None
    payout = result.get("payout_usd")
    if payout is not None and not isinstance(payout, bool):
        try:
            payout_value = float(payout)
        except (TypeError, ValueError):
            payout_value = None
    minutes = None
    if minutes_spent:
        minutes = float(minutes_spent)
    elif result.get("minutes_spent") is not None:
        try:
            minutes = float(result["minutes_spent"])
        except (TypeError, ValueError):
            minutes = None
    outcome = str(result.get("outcome") or "pending").strip().lower()
    if outcome not in OUTCOMES:
        outcome = _OUTCOME_ALIASES.get(outcome, "pending")
    label = TriageLabel(
        candidate_id=candidate_id or "unknown",
        triage=triage, outcome=outcome,
        detector=detector or _first(result, "detector", "rule_id", "rule"),
        vuln_class=_first(result, "vuln_class", "sink_class", "sink_kind"),
        guard_pattern=_first(result, "guard_pattern", "guard"),
        entry_type=_first(result, "entry_type", "entrypoint_kind", "entrypoint_id"),
        privilege=_first(result, "privilege", "actor"),
        payout_usd=payout_value, minutes_spent=minutes,
        patched_version_negative=bool(result.get("patched_version_negative") or outcome == "patched_retest"),
    )
    label.validate()
    return label


def detector_calibration(labels: Iterable[TriageLabel]) -> dict[str, Any]:
    rows = [label for label in labels if isinstance(label, TriageLabel)]
    grouped: dict[str, list[TriageLabel]] = {}
    for label in rows:
        grouped.setdefault(label.detector or "unspecified", []).append(label)
    per_detector: dict[str, Any] = {}
    for detector, group in sorted(grouped.items()):
        n = len(group)
        tp = sum(1 for label in group if label.triage == "real")
        prec = round(tp / n, 4) if n else None
        calibrated = n >= CALIBRATION_MIN_N
        per_detector[detector] = {
            "n": n, "precision": prec,
            "reliability": prec if calibrated else None,
            "calibrated": calibrated,
            "provenance": (f"held_out_labels n={n} >= {CALIBRATION_MIN_N}" if calibrated else f"uncalibrated: n={n} < {CALIBRATION_MIN_N} held-out labels"),
        }
    return {"per_detector": per_detector, "calibration_min_n": CALIBRATION_MIN_N,
            "threshold_note": f"calibrated only at n>={CALIBRATION_MIN_N} held-out labels; below that, reliability is None (uncalibrated)"}


def calibrated_reliability(labels: Iterable[TriageLabel], detector: str) -> float | None:
    per = detector_calibration(labels)["per_detector"]
    entry = per.get(detector or "unspecified") or per.get("unspecified")
    if not entry or not entry["calibrated"]:
        return None
    return entry["reliability"]


def calibration_inputs(labels: Iterable[TriageLabel], detector: str) -> dict[str, Any]:
    entry = detector_calibration(labels)["per_detector"].get(detector or "unspecified")
    if not entry or not entry["calibrated"]:
        return {"detector_reliability": None, "calibration_ref": None, "calibration_split": None, "calibrated": False}
    return {"detector_reliability": entry["reliability"], "calibration_ref": f"outcome-feedback:{detector or 'unspecified'}", "calibration_split": "held_out", "calibrated": True}


def _labels_from_store(store: Any) -> list[TriageLabel]:
    labels: list[TriageLabel] = []
    try:
        rows = store.conn.execute("SELECT evidence_json FROM eg_evidence").fetchall()
    except Exception:
        return labels
    for (raw,) in rows:
        try:
            payload = json.loads(raw)
        except (TypeError, ValueError):
            continue
        if not isinstance(payload, dict):
            continue
        ld = payload.get("label") or payload.get("triage_label")
        if isinstance(ld, dict) and ld.get("triage") in TRIAGE_LABELS:
            keep = {k: ld.get(k) for k in TriageLabel.__dataclass_fields__ if k in ld}
            try:
                keep.setdefault("candidate_id", "unknown")
                keep.setdefault("triage", "unresolved")
                labels.append(TriageLabel(**keep))
            except TypeError:
                continue
    return labels


def _refresh_queue_score(store: Any, occurrence_id: str, labels: list[TriageLabel], detector: str = "") -> dict[str, Any]:
    detector_name = detector or (labels[0].detector if labels else "")
    calib = detector_calibration(labels)["per_detector"].get(detector_name or "unspecified", {})
    record = {"model_version": "outcome-feedback-v1", "score": calibrated_reliability(labels, detector_name),
              "detector": detector_name, "calibrated": bool(calib.get("calibrated")), "precision": calib.get("precision"),
              "n": calib.get("n", 0), "provenance": calib.get("provenance", "uncalibrated: no labels")}
    store.record_queue_score(occurrence_id, record)
    return record


def record_program_outcome(store: Any, occurrence_id: str, outcome: str, *, payout_usd: float | None = None, program: str = "", detail: str = "", labels: Iterable[TriageLabel] | None = None, detector: str = "") -> dict[str, Any]:
    canonical = normalize_outcome(outcome)
    if payout_usd is not None:
        payout_usd = float(payout_usd)
        if not math.isfinite(payout_usd) or payout_usd < 0:
            raise ValueError("payout_usd must be a finite non-negative number or None")
    payload = {"kind": "program_outcome", "outcome": canonical, "requested_outcome": str(outcome), "payout_usd": payout_usd, "program": program, "detail": detail}
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    evidence_ref = f"program_outcome:{canonical}:{digest}"
    existing = None
    try:
        existing = store.conn.execute("SELECT evidence_id FROM eg_evidence WHERE occurrence_id = ? AND evidence_ref = ?", (occurrence_id, evidence_ref)).fetchone()
    except Exception:
        existing = None
    evidence_id = store.record_evidence(occurrence_id, evidence_ref, payload)
    all_labels = list(labels or []) + _labels_from_store(store)
    queue_record = _refresh_queue_score(store, occurrence_id, all_labels, detector)
    return {"occurrence_id": occurrence_id, "outcome": canonical, "requested_outcome": str(outcome), "payout_usd": payout_usd, "program": program, "evidence_id": evidence_id, "duplicate": existing is not None, "queue_score": queue_record, "calibrated_reliability": queue_record["score"]}


def _resolve_occurrence(store: Any, outcome: dict) -> str | None:
    occ = _first(outcome, "occurrence_id")
    conn = getattr(store, "conn", None)
    if occ and conn is not None:
        row = conn.execute("SELECT occurrence_id FROM eg_candidate_occurrence WHERE occurrence_id = ?", (occ,)).fetchone()
        return occ if row else None
    if occ:
        return occ
    root = _first(outcome, "root_cause_id", "root_cause")
    cand = _first(outcome, "candidate_id", "hypothesis_id")
    if conn is not None and root:
        row = conn.execute("SELECT occurrence_id FROM eg_candidate_occurrence WHERE root_cause_id = ? LIMIT 1", (root,)).fetchone()
        if row:
            return str(row[0])
    if conn is not None and cand:
        row = conn.execute("SELECT occurrence_id FROM eg_candidate_occurrence WHERE candidate_key = ? LIMIT 1", (cand,)).fetchone()
        if row:
            return str(row[0])
    return None


def join_outcomes_to_queue(store: Any, outcomes: list[dict]) -> dict[str, Any]:
    joined = 0
    skipped = 0
    reasons: list[str] = []
    joined_ids: list[str] = []
    for outcome in outcomes or []:
        if not isinstance(outcome, dict):
            skipped += 1
            reasons.append("malformed_outcome:not_a_dict")
            continue
        occ_id = _resolve_occurrence(store, outcome)
        if not occ_id:
            skipped += 1
            reasons.append("unknown_occurrence")
            continue
        raw_outcome = _first(outcome, "outcome", "status")
        try:
            canonical = normalize_outcome(raw_outcome) if raw_outcome else "pending"
        except ValueError:
            skipped += 1
            reasons.append(f"unknown_outcome:{raw_outcome}")
            continue
        payout = outcome.get("payout_usd")
        labels: list[TriageLabel] = []
        lab = verdict_to_triage_label(outcome, detector=str(outcome.get("detector") or ""))
        if lab is not None:
            labels = [lab]
        try:
            result = record_program_outcome(store, occ_id, canonical, payout_usd=float(payout) if payout is not None else None, program=str(outcome.get("program") or ""), detail=str(outcome.get("detail") or outcome.get("note") or ""), labels=labels, detector=str(outcome.get("detector") or ""))
        except ValueError as exc:
            skipped += 1
            reasons.append(f"invalid_outcome:{exc}")
            continue
        if result["duplicate"]:
            skipped += 1
            reasons.append("duplicate_outcome")
            continue
        route = _first(outcome, "decision", "route")
        policy = _first(outcome, "policy_version")
        if route and policy:
            try:
                store.record_program_decision(occ_id, {"decision": route, "policy_version": policy, "outcome": canonical, "payout_usd": result["payout_usd"], "program": result["program"]})
            except Exception as exc:
                reasons.append(f"program_decision_failed:{exc}")
        joined += 1
        joined_ids.append(occ_id)
    return {"joined": joined, "skipped": skipped, "reasons": reasons, "joined_occurrence_ids": joined_ids}


_TRUTH_BY_OUTCOME = {"accepted": "positive", "payout": "positive", "rejected": "negative", "duplicate": "negative", "refuted": "negative", "patched_retest": "negative"}
_PREDICTION_BY_TRIAGE = {"real": "finding", "unresolved": "inconclusive"}


def benchmark_records_from_labels(labels: Iterable[TriageLabel]) -> list[BenchmarkRecord]:
    records: list[BenchmarkRecord] = []
    for label in labels or []:
        if not isinstance(label, TriageLabel):
            continue
        truth = _TRUTH_BY_OUTCOME.get(label.outcome)
        if truth is None:
            continue
        finding_id = label.candidate_id or "unknown"
        plugin_id = finding_id.split(":")[0] or "unknown-plugin"
        records.append(BenchmarkRecord(plugin_id=plugin_id, finding_id=finding_id, sink_class=label.vuln_class or "unspecified", truth=truth, prediction=_PREDICTION_BY_TRIAGE.get(label.triage, "cleared"), rule_id=label.detector or "", triage_seconds=(label.minutes_spent * 60.0 if label.minutes_spent is not None else None)))
    return records


def evaluate_feedback_loop(labels: Iterable[TriageLabel], scored: dict[str, float] | None = None) -> dict[str, Any]:
    rows = [label for label in (labels or []) if isinstance(label, TriageLabel)]
    if not rows:
        return {"status": "insufficient_data", "precision": precision_by([]), "calibration": {}, "detector_calibration": detector_calibration([]), "benchmark": None}
    records = benchmark_records_from_labels(rows)
    try:
        benchmark: Any = evaluate_labeled_findings(records) if records else {"status": "insufficient_data", "note": "no decided outcomes yet"}
    except ValueError as exc:
        benchmark = {"status": "error", "error": str(exc)}
    return {"status": "ok", "precision": precision_by(rows), "calibration": calibration(rows, scored or {}), "detector_calibration": detector_calibration(rows), "benchmark": benchmark}


def _records_from_file(path: str | Path) -> list[dict]:
    p = Path(path)
    text = p.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if p.suffix == ".jsonl":
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    data = json.loads(text)
    if isinstance(data, list):
        return [r for r in data if isinstance(r, dict)]
    return [data] if isinstance(data, dict) else []


def labels_from_artifacts(paths: Iterable[str | Path] | str | Path) -> list[TriageLabel]:
    if isinstance(paths, (str, Path)):
        paths = [paths]
    labels: list[TriageLabel] = []
    for path in paths or []:
        for record in _records_from_file(path):
            if record.get("verdict") or str(record.get("triage") or "") in TRIAGE_LABELS:
                lab = verdict_to_triage_label(record, detector=str(record.get("detector") or ""), minutes_spent=float(record.get("minutes_spent") or 0.0))
                if lab is not None:
                    labels.append(lab)
    return labels


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print("usage: echograph {outcomes --db X --file outcomes.jsonl | calibration --file labels.jsonl}")
        return 0 if argv else 2
    command, rest = argv[0], argv[1:]
    if command not in ("outcomes", "calibration"):
        print(f"unknown command: {command}", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(prog=f"echograph-{command}")
    parser.add_argument("--file", required=True)
    if command == "outcomes":
        parser.add_argument("--db", required=True)
    args = parser.parse_args(rest)
    if command == "calibration":
        labels = labels_from_artifacts([args.file])
        print(json.dumps({"labels": len(labels), "precision": precision_by(labels), "detector_calibration": detector_calibration(labels)}, indent=2, sort_keys=True))
        return 0
    from .store import LifecycleStore, connect
    conn = connect(args.db)
    try:
        store = LifecycleStore(conn)
        result = join_outcomes_to_queue(store, _records_from_file(args.file))
    finally:
        conn.close()
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())