"""Immutable output contract and validation for Cog 2 eligibility decisions."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"

VALID_PHASES = frozenset({"PHASE_A", "PHASE_B"})
VALID_DECISIONS = frozenset(
    {
        "AUDIT",
        # Routing undeterminable from available evidence (mVDP cache
        # missing/corrupt/stale, or installs unknown offline). REVIEW is
        # neither eligible nor parked: never auto-submittable, never
        # silently dropped.
        "REVIEW",
        "PARK",
        "ROUTE_PATCHSTACK",
        "ROUTE_WORDFENCE",
        "ROUTE_OWN_PROGRAM",
        "ROUTE_HACKERONE",
    }
)
VALID_ROLES = frozenset(
    {
        "NONE",
        "UNAUTH",
        "SUBSCRIBER",
        "CUSTOMER",
        "CONTRIBUTOR",
        "AUTHOR",
        "EDITOR",
        "SHOP_MANAGER",
        "ADMINISTRATOR",
        "UNFILTERED_HTML",
    }
)
VALID_INSTALL_RISK_FLAGS = frozenset({"NONE", "INSTALL-ELIGIBILITY-RISK"})
VALID_MVDP_STATUSES = frozenset(
    {"LISTED", "UNLISTED", "STALE", "STALE_LISTED", "MISSING", "CORRUPT"}
)
# Cache states where mVDP membership is genuinely unknown (vs UNLISTED).
MVDP_UNKNOWN_STATUSES = frozenset({"STALE", "STALE_LISTED", "MISSING", "CORRUPT"})

REQUIRED_KEYS = (
    "schema_version",
    "phase",
    "decision",
    "eligible_classes",
    "max_attacker_role",
    "role_mask",
    "install_risk_flag",
    "policy_version",
    "mvdp_status",
    "reasons",
)


def _validate_via_plane(payload: dict[str, Any], schema_path: Path) -> None:
    """Schema validation through the single plane validator (S8).

    The strict structural checks in validate_decision_dict are domain
    rules and stay; the JSON-Schema leg routes through policies.loader
    (mandatory jsonschema, stamp+hash cached).
    """
    from policies.loader import PolicyValidationError, validate_document

    try:
        validate_document(payload, schema_path, label="eligibility decision")
    except PolicyValidationError as exc:
        raise ValueError(str(exc)) from exc


def _default_schema_path() -> Path:
    return (
        Path(__file__).resolve().parent.parent
        / "schema"
        / "eligibility_decision.schema.json"
    )


def validate_decision_dict(
    payload: dict[str, Any], schema_path: Path | None = None
) -> None:
    """Validate a serialized eligibility decision dict against the contract.

    Runs the strict structural domain checks, then validates against
    ``eligibility_decision.schema.json`` through the single plane validator
    (mandatory jsonschema, stamp+hash cached) — S8.
    """
    if not isinstance(payload, dict):
        raise ValueError("Decision payload must be a JSON object.")

    extra = set(payload.keys()) - set(REQUIRED_KEYS)
    if extra:
        raise ValueError(f"Unexpected decision fields: {sorted(extra)}")

    missing = [k for k in REQUIRED_KEYS if k not in payload]
    if missing:
        raise ValueError(f"Missing required decision fields: {missing}")

    if payload["schema_version"] != SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported schema_version: {payload['schema_version']!r}"
        )
    if payload["phase"] not in VALID_PHASES:
        raise ValueError(f"Invalid phase: {payload['phase']!r}")
    if payload["decision"] not in VALID_DECISIONS:
        raise ValueError(f"Invalid decision: {payload['decision']!r}")
    if payload["max_attacker_role"] not in VALID_ROLES:
        raise ValueError(
            f"Invalid max_attacker_role: {payload['max_attacker_role']!r}"
        )
    if payload["install_risk_flag"] not in VALID_INSTALL_RISK_FLAGS:
        raise ValueError(
            f"Invalid install_risk_flag: {payload['install_risk_flag']!r}"
        )
    if payload["mvdp_status"] not in VALID_MVDP_STATUSES:
        raise ValueError(f"Invalid mvdp_status: {payload['mvdp_status']!r}")
    if not isinstance(payload["policy_version"], str) or not payload[
        "policy_version"
    ].strip():
        raise ValueError("policy_version must be a non-empty string.")
    if not isinstance(payload["eligible_classes"], list) or not all(
        isinstance(item, str) for item in payload["eligible_classes"]
    ):
        raise ValueError("eligible_classes must be a list of strings.")
    if not isinstance(payload["reasons"], list) or not all(
        isinstance(item, str) for item in payload["reasons"]
    ):
        raise ValueError("reasons must be a list of strings.")

    _validate_via_plane(payload, schema_path or _default_schema_path())


@dataclass(frozen=True)
class EligibilityDecision:
    """Immutable Stage 0 eligibility and routing decision."""

    phase: str
    decision: str
    eligible_classes: tuple[str, ...]
    max_attacker_role: str
    role_mask: dict[str, str]
    install_risk_flag: str
    policy_version: str
    mvdp_status: str
    reasons: tuple[str, ...]
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        validate_decision_dict(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "phase": self.phase,
            "decision": self.decision,
            "eligible_classes": list(self.eligible_classes),
            "max_attacker_role": self.max_attacker_role,
            "role_mask": dict(self.role_mask),
            "install_risk_flag": self.install_risk_flag,
            "policy_version": self.policy_version,
            "mvdp_status": self.mvdp_status,
            "reasons": list(self.reasons),
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False) + "\n"


@dataclass(frozen=True)
class ReportRoutingRevalidation:
    """Report-time routing/source comparison; not a report-readiness verdict."""

    previous_decision: dict[str, Any]
    current_decision: EligibilityDecision
    scanned_source_sha256: str | None
    current_source_sha256: str | None
    source_current: bool
    policy_current: bool
    decision_unchanged: bool
    routing_current: bool
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "previous_decision": dict(self.previous_decision),
            "current_decision": self.current_decision.to_dict(),
            "scanned_source_sha256": self.scanned_source_sha256,
            "current_source_sha256": self.current_source_sha256,
            "source_current": self.source_current,
            "policy_current": self.policy_current,
            "decision_unchanged": self.decision_unchanged,
            "routing_current": self.routing_current,
            "report_ready": False,
            "reasons": list(self.reasons),
        }
