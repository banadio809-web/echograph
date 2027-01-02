"""Feedback loop (§12.1-12.3): outcome labels, evaluation metrics with
patched-version negative controls, and packet completeness. Seeds are this
run's source-verified verdicts (investigations report) — precision by
detector/class/guard/entry/privilege is computed only once labels exist.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, asdict
from typing import Any, Iterable, Mapping

TRIAGE_LABELS = ("real", "gated_by_capability", "gated_by_nonce", "gated_by_signature",
                 "known", "duplicate", "out_of_scope", "needs_auth", "fp_pattern", "unresolved")
OUTCOMES = ("pending", "accepted", "rejected", "duplicate", "payout", "refuted", "patched_retest")

# Seed labels from the 50-Vanilla source verification (report §12.1 example).
SEED_LABELS: list[dict[str, Any]] = [
    {"slug": "rox-appointment-booking", "triage": "gated_by_signature", "note": "wp_check_password before auth cookie"},
    {"slug": "bold-pagos-en-linea", "triage": "gated_by_signature", "note": "HMAC-SHA256 + hash_equals webhook"},
    {"slug": "gwolle-gb", "triage": "gated_by_capability", "note": "cap or admin opt-in + nonce + allowlist"},
    {"slug": "media-cleaner", "triage": "out_of_scope", "note": "manage_options permission_callback"},
    {"slug": "woo-product-feed-pro", "triage": "out_of_scope", "note": "cap+nonce+allowlist settings"},
]


@dataclass
class TriageLabel:
    candidate_id: str
    triage: str
    outcome: str = "pending"
    detector: str = ""
    vuln_class: str = ""
    guard_pattern: str = ""
    entry_type: str = ""
    privilege: str = ""
    payout_usd: float | None = None
    minutes_spent: float | None = None
    patched_version_negative: bool = False

    def validate(self) -> None:
        if self.triage not in TRIAGE_LABELS:
            raise ValueError(f"unknown triage label: {self.triage}")
        if self.outcome not in OUTCOMES:
            raise ValueError(f"unknown outcome: {self.outcome}")

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return asdict(self)


def precision_by(labels: Iterable[TriageLabel]) -> dict[str, Any]:
    """Precision grouped by detector/class/guard/entry/privilege (§12.2).

    A label counts as a true positive only when triage == 'real'. Patched-
    version labels are negative controls: firing on them is a false positive
    and is reported separately so a detector cannot hide behind them.
    """
    rows = [label for label in labels if isinstance(label, TriageLabel)]
    def agg(group: list[TriageLabel]) -> dict[str, Any]:
        tp = sum(1 for label in group if label.triage == "real")
        fp = sum(1 for label in group if label.triage != "real")
        neg_ctrl_fp = sum(1 for label in group if label.patched_version_negative and label.triage == "real")
        mins = sum(label.minutes_spent or 0 for label in group)
        payout = sum(label.payout_usd or 0 for label in group if label.outcome == "payout")
        return {"precision": round(tp / (tp + fp), 4) if (tp + fp) else None,
                "tp": tp, "fp": fp, "patched_negative_fired": neg_ctrl_fp,
                "usd_per_hour": round(payout / (mins / 60.0), 2) if mins else None}
    out: dict[str, Any] = {"overall": agg(rows)}
    for field_name in ("detector", "vuln_class", "guard_pattern", "entry_type", "privilege"):
        buckets: dict[str, list[TriageLabel]] = defaultdict(list)
        for label in rows:
            buckets[getattr(label, field_name) or "unspecified"].append(label)
        out[f"by_{field_name}"] = {k: agg(v) for k, v in sorted(buckets.items())}
    return out


def calibration(labels: Iterable[TriageLabel], scored: Mapping[str, float]) -> dict[str, Any]:
    """Bucket predicted P(real) vs observed rate (§12.2 calibration)."""
    buckets: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for label in labels:
        p = scored.get(label.candidate_id)
        if p is None:
            continue
        b = f"{int(p * 10) / 10:.1f}"
        buckets[b][1] += 1
        buckets[b][0] += 1 if label.triage == "real" else 0
    return {b: {"n": n, "observed_real_rate": round(tp / n, 4) if n else None}
            for b, (tp, n) in sorted(buckets.items())}


@dataclass
class PacketCompleteness:
    root_cause_title: bool = False
    affected_component: bool = False
    version_range: bool = False
    required_privilege: bool = False
    reproducible_steps: bool = False
    observable_impact: bool = False
    cvss_justification: bool = False
    remediation: bool = False
    tracking: bool = False
    verdict_confirmed: bool = False

    def missing(self) -> list[str]:
        return [k for k, v in asdict(self).items() if not v]

    @property
    def complete(self) -> bool:
        return not self.missing()
