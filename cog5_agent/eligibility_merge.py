"""Merge Cog 2 eligibility + Cog 5 reachability + dedupe into one verdict.

A candidate is a packet-worthy SURVIVOR only when all three legs pass:

1. Cog 2 routed the plugin somewhere auditable (AUDIT / ROUTE_*) and
   the vulnerability class is in the decision's eligible classes
   (when the decision lists any).
2. Traced minimum attacker role is within the decision's
   ``max_attacker_role`` -- Contributor only when the decision allows
   it (Patchstack mVDP LISTED), never for Wordfence.
3. Dedupe is CLEAR (when a dedupe verdict is supplied).  DUPLICATE
   stamps DO-NOT-SUBMIT; UNKNOWN parks fail-closed.

Anything else is PARK (known out-of-scope), REVIEW (unknown leg), or
DO-NOT-SUBMIT (known duplicate) with explicit reasons -- never a
silent survivor.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .reachability import ROLE_RANK, ReachabilityVerdict, role_rank
from policies.class_registry import eligibility_aliases

_DECISION_PROGRAMS: dict[str, tuple[str, ...]] = {
    "AUDIT": ("wordfence", "patchstack"),
    "ROUTE_WORDFENCE": ("wordfence",),
    "ROUTE_PATCHSTACK": ("patchstack",),
    # Cog 2 ownership routes are first-class programs.  They are not
    # "away from Wordfence/Patchstack": the route itself is the in-scope
    # program claim, so Cog5 must not PARK them.  Names match
    # cog6_export/scope_engine/router.py ("automattic_hackerone") and
    # policies/own-bounty.json program_type ("own_public_bounty").
    "ROUTE_OWN_PROGRAM": ("own_public_bounty",),
    "ROUTE_HACKERONE": ("automattic_hackerone",),
    "PARK": (),
    # REVIEW is a recognized no-claim decision (Cog2 could not route:
    # installs/mVDP evidence unknown). It is NOT "unrecognized" -- the
    # programs leg is simply pending; reachability + dedupe still decide.
    # The canonical gate (cog6 evaluate_scope) remains the final word at
    # packaging time.
    "REVIEW": (),
}

_OWNERSHIP_ROUTES = frozenset({"ROUTE_HACKERONE", "ROUTE_OWN_PROGRAM"})

_ROLE_ALIASES = {
    "unauth": "unauthenticated",
    "none": "unauthenticated",
    "admin": "administrator",
}


def normalize_role(role: str | None) -> str | None:
    if not role:
        return None
    low = str(role).strip().lower()
    return _ROLE_ALIASES.get(low, low)


def normalize_class(vuln_class: str) -> str:
    return str(vuln_class or "").strip().lower().replace("-", "_").replace(" ", "_")


# Class-spelling normalization is single-sourced in
# policies.constants (COG2_TO_SCOPE_ALIASES / cog2_to_scope_class);
# this module no longer keeps a private alias table.


@dataclass(frozen=True)
class MergedEligibility:
    disposition: str  # SURVIVOR | PARK | REVIEW | DO-NOT-SUBMIT
    programs: tuple[str, ...]
    min_role: str | None
    reasons: tuple[str, ...] = ()
    dedupe_status: str = "NOT_CHECKED"
    eligibility_decision: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "disposition": self.disposition,
            "programs": list(self.programs),
            "min_role": self.min_role,
            "reasons": list(self.reasons),
            "dedupe_status": self.dedupe_status,
            "eligibility_decision": self.eligibility_decision,
        }


def merge_eligibility(
    *,
    eligibility: dict[str, Any] | None,
    reachability: ReachabilityVerdict,
    vuln_class: str,
    dedupe_status: str | None = None,
) -> MergedEligibility:
    """Combine the three legs.  ``eligibility=None`` = leg not supplied.

    When a leg is not supplied the merge can still PARK/REVIEW on the
    legs present, but the caller decides whether a SURVIVOR without
    that leg is acceptable (the real adapter requires all legs when
    configured; see RealTriageAdapter.require_* flags).
    """
    reasons: list[str] = []
    decision = ""
    programs: tuple[str, ...] = ()
    min_role = reachability.min_role

    # Canonicalise: accept both the Cog6 DedupeVerdict values
    # (DEDUPE_CLEAR / DEDUPE_PUBLIC_ISSUE / DEDUPE_INCOMPLETE_PATCH_TAIL /
    # DEDUPE_UNKNOWN) and the legacy short forms (CLEAR/DUPLICATE/UNKNOWN)
    # so Cog5 and Cog6 share one vocabulary (item 3).
    if dedupe_status is not None:
        _ds = str(dedupe_status).strip().upper()
        dedupe_status = {
            "DEDUPE_CLEAR": "DEDUPE_CLEAR", "CLEAR": "DEDUPE_CLEAR",
            "DEDUPE_PUBLIC_ISSUE": "DEDUPE_PUBLIC_ISSUE",
            "DUPLICATE": "DEDUPE_PUBLIC_ISSUE",
            "DEDUPE_INCOMPLETE_PATCH_TAIL": "DEDUPE_INCOMPLETE_PATCH_TAIL",
            "DEDUPE_UNKNOWN": "DEDUPE_UNKNOWN", "UNKNOWN": "DEDUPE_UNKNOWN",
        }.get(_ds, _ds)
    # Leg 3 first: a known duplicate stamps regardless of other legs.
    if dedupe_status in ("DEDUPE_PUBLIC_ISSUE", "DEDUPE_INCOMPLETE_PATCH_TAIL"):
        return MergedEligibility(
            "DO-NOT-SUBMIT", (), min_role,
            ("dedupe found a public duplicate / incomplete-patch tail",),
            dedupe_status, str((eligibility or {}).get("decision", "")),
        )

    # Leg 2: reachability.
    if reachability.disposition == "BLOCKED":
        return MergedEligibility(
            "PARK", (), None,
            ("entry gate blocks every caller (e.g. permission_callback __return_false)",),
            dedupe_status or "NOT_CHECKED", str((eligibility or {}).get("decision", "")),
        )
    if reachability.disposition == "REVIEW" or min_role is None:
        reasons.extend(reachability.unknown_reasons or ("reachability unknown",))
        return MergedEligibility(
            "REVIEW", (), min_role, tuple(reasons),
            dedupe_status or "NOT_CHECKED", str((eligibility or {}).get("decision", "")),
        )
    if reachability.disposition == "HIGH_ROLE":
        return MergedEligibility(
            "PARK", (), min_role,
            (f"minimum attacker role {min_role} is above program ceilings "
             "(unauthenticated/Subscriber/Customer, Contributor mVDP-only)",),
            dedupe_status or "NOT_CHECKED", str((eligibility or {}).get("decision", "")),
        )

    # Leg 1: Cog 2 eligibility decision.
    if eligibility is not None:
        decision = str(eligibility.get("decision", "")).strip().upper()
        if decision not in _DECISION_PROGRAMS:
            return MergedEligibility(
                "REVIEW", (), min_role,
                (f"unrecognized eligibility decision {decision!r}; fail-closed",),
                dedupe_status or "NOT_CHECKED", decision,
            )
        programs = _DECISION_PROGRAMS.get(decision, ())
        if decision == "REVIEW":
            return MergedEligibility(
                "REVIEW", (), min_role,
                ("Cog 2 decision REVIEW: routing evidence unknown "
                 "(mVDP cache missing/stale or installs unknown); no "
                 "program claimed yet -- refresh evidence and re-evaluate "
                 "via the canonical gate before filing",),
                dedupe_status or "NOT_CHECKED", decision,
            )
        if not programs:
            return MergedEligibility(
                "PARK", (), min_role,
                (f"Cog 2 decision {decision} routes away from Wordfence/Patchstack",),
                dedupe_status or "NOT_CHECKED", decision,
            )
        from policies.constants import cog2_to_scope_class
        eligible_classes = [
            cog2_to_scope_class(c) for c in (eligibility.get("eligible_classes") or [])
        ]
        if eligible_classes:
            # The candidate class arrives in Cog4/Cog5 spellings
            # (file_read, sqli, sql_injection) while eligible_classes
            # holds Cog2 spellings (arbitrary_file_read, ...). Pass if
            # ANY accepted spelling of the candidate class is listed:
            # eligibility_aliases() unifies all three vocabularies.
            accepted = {normalize_class(vuln_class)} | {
                normalize_class(a) for a in eligibility_aliases(normalize_class(vuln_class))
            }
            if not (accepted & set(eligible_classes)):
                return MergedEligibility(
                    "PARK", (), min_role,
                    (f"vuln class {vuln_class!r} not in eligible_classes {eligible_classes}",),
                    dedupe_status or "NOT_CHECKED", decision,
                )
        max_role = normalize_role(eligibility.get("max_attacker_role"))
        mvdp_status = str(eligibility.get("mvdp_status", "")).strip().upper()
        # Cog 2 uses "NONE" as a sentinel (no per-finding ceiling), not a
        # WordPress role.  Cog5 must not PARK an ownership route on that
        # sentinel: the route itself is the in-scope program claim.  A
        # real role ceiling on an ownership route still applies.
        raw_max_role = str(eligibility.get("max_attacker_role") or "").strip()
        skip_role_ceiling = (
            decision in _OWNERSHIP_ROUTES and raw_max_role.upper() in {"", "NONE"}
        )
        if (
            max_role is not None
            and role_rank(max_role) is not None
            and not skip_role_ceiling
        ):
            if ROLE_RANK[min_role] > ROLE_RANK[max_role]:
                return MergedEligibility(
                    "PARK", (), min_role,
                    (f"minimum role {min_role} exceeds eligibility ceiling {max_role}",),
                    dedupe_status or "NOT_CHECKED", decision,
                )
        # Contributor is Patchstack-mVDP-only, never Wordfence.
        # Ownership routes are not Wordfence/Patchstack routing decisions,
        # so their own program (HackerOne / plugin bounty) is not subject
        # to the Patchstack mVDP-only Contributor filter.
        if min_role == "contributor" and decision not in _OWNERSHIP_ROUTES:
            if mvdp_status != "LISTED":
                return MergedEligibility(
                    "PARK", (), min_role,
                    ("Contributor prerequisite requires Patchstack mVDP listing; "
                     f"mvdp_status={mvdp_status or 'unknown'}",),
                    dedupe_status or "NOT_CHECKED", decision,
                )
            programs = tuple(p for p in programs if p == "patchstack")
            if not programs:
                return MergedEligibility(
                    "PARK", (), min_role,
                    ("Contributor prerequisite is out of scope for the routed program(s)",),
                    dedupe_status or "NOT_CHECKED", decision,
                )
            reasons.append("Contributor role routed to Patchstack mVDP only")
        if str(eligibility.get("install_risk_flag", "")).upper() == "INSTALL-ELIGIBILITY-RISK":
            reasons.append("install-eligibility risk flagged by Cog 2; verify installs before filing")

    # Dedupe unknown parks even when the other legs pass.
    if dedupe_status == "DEDUPE_UNKNOWN":
        return MergedEligibility(
            "REVIEW", (), min_role,
            (*reasons, "dedupe UNKNOWN (missing/stale/corrupt source); fail-closed, no packet"),
            dedupe_status, decision,
        )
    if dedupe_status not in (None, "DEDUPE_CLEAR"):
        return MergedEligibility(
            "REVIEW", (), min_role,
            (*reasons, f"unrecognized dedupe status {dedupe_status!r}; fail-closed"),
            dedupe_status, decision,
        )

    return MergedEligibility(
        "SURVIVOR", programs, min_role, tuple(reasons),
        dedupe_status or "NOT_CHECKED", decision,
    )
