"""Obligation declarations and status transitions.

Obligation kinds (from the seven-system roadmap):
- authorization: only the named principals may perform the effect
- confidentiality: only authorized principals may read the protected record
- state_transition: requested transitions must respect domain states/invariants
- value_conservation: money/quantity conserved across request transitions

A candidate obligation is a signal. It becomes a verified violation only when
closure supplies an isolated-lab observation whose receipt matches the
obligation's evidence fingerprint. Otherwise it stays candidate_signal or unknown.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from .contract import canonical_json, seal

OBLIGATION_KINDS = frozenset({
    "authorization",
    "confidentiality",
    "state_transition",
    "value_conservation",
})


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _id(*parts: Any) -> str:
    return _sha256_text(canonical_json(list(parts)))[:32]


@dataclass(frozen=True)
class ObligationSpec:
    obligation_id: str
    kind: str
    subject_refs: tuple[str, ...]
    requirement: str
    signal: str
    evidence_refs: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.kind not in OBLIGATION_KINDS:
            raise ValueError(f"unknown obligation kind: {self.kind}")

    def to_record(self) -> dict[str, Any]:
        record = {
            "schema_version": "1.0.0",
            "record_type": "obligation",
            "obligation_id": self.obligation_id,
            "kind": self.kind,
            "subject_refs": list(self.subject_refs),
            "requirement": self.requirement,
            "signal": self.signal,
            "evidence_refs": list(self.evidence_refs),
        }
        return seal(record)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "ObligationSpec":
        body = {k: v for k, v in raw.items() if k != "receipt"}
        if _sha256_text(canonical_json(body)) != str(raw.get("receipt", "")):
            raise ValueError("obligation receipt mismatch")
        return cls(
            obligation_id=str(raw["obligation_id"]),
            kind=str(raw["kind"]),
            subject_refs=tuple(str(x) for x in raw.get("subject_refs", [])),
            requirement=str(raw.get("requirement", "")),
            signal=str(raw.get("signal", "")),
            evidence_refs=tuple(str(x) for x in raw.get("evidence_refs", [])),
        )


def obligation_candidate(spec: ObligationSpec) -> dict[str, Any]:
    """A candidate obligation is always a signal, never a violation."""
    record = spec.to_record()
    record["status"] = "candidate_signal"
    record["signal_level"] = "candidate"
    record["receipt"] = _sha256_text(canonical_json({k: v for k, v in record.items() if k != "receipt"}))
    return record


def obligation_status(
    obligation: dict[str, Any],
    *,
    verification: dict[str, Any] | None = None,
) -> str:
    """Return candidate_signal, verified_violation, refuted, or unknown.

    Verification must be an isolated-lab record with a receipt and an explicit
    verdict; anything else cannot promote the obligation.
    """
    if not verification:
        return "candidate_signal"
    if verification.get("source") != "isolated_lab":
        return "candidate_signal"
    if not verification.get("receipt"):
        return "candidate_signal"
    # Recorded authentication is required: a present-but-unverified receipt
    # (unsigned, forged, expired, replayed) cannot promote or refute.
    if verification.get("receipt_authenticated") is not True:
        return "candidate_signal"
    verdict = str(verification.get("verdict") or "").lower()
    if verdict in {"confirmed", "verified_violation"}:
        if verification.get("matches_obligation") is True:
            return "verified_violation"
        return "candidate_signal"
    if verdict in {"refuted", "refuted_by_lab"}:
        return "refuted"
    return "unknown"


def fingerprint(spec: ObligationSpec) -> str:
    body = {
        "obligation_id": spec.obligation_id,
        "kind": spec.kind,
        "subject_refs": list(spec.subject_refs),
        "requirement": spec.requirement,
        "signal": spec.signal,
    }
    return _sha256_text(canonical_json(body))
