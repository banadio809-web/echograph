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

_DECISION_PROGRAMS: dict[str, tuple[str, ...]] = {
    "AUDIT": ("wordfence", "patchstack"),
    "ROUTE_WORDFENCE": ("wordfence",),
    "ROUTE_PATCHSTACK": ("patchstack",),
    "ROUTE_OWN_PROGRAM": (),
    "ROUTE_HACKERONE": (),
    "PARK": (),
}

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


# Cog5/cog4 class spellings -> eligibility eligible_classes spellings.
_CLASS_ALIASES: dict[str, tuple[str, ...]] = {
    "sqli": ("sqli", "sql_injection"),
    "sql_injection": ("sql_injection", "sqli"),
    "xss": ("xss", "stored_xss", "reflected_xss"),
    "stored_xss": ("stored_xss", "xss"),
    "reflected_xss": ("reflected_xss", "xss"),
    "obj_inj": ("obj_inj", "object_injection", "php_object_injection", "deserialization"),
    "object_injection": ("object_injection", "php_object_injection", "obj_inj"),
    "lfi": ("lfi", "local_file_inclusion", "path_traversal", "arbitrary_file_read"),
    "authz": ("authz", "missing_authorization", "broken_access_control", "idor", "priv_esc", "auth_session", "auth_bypass_admin"),
    "auth_session": ("auth_session", "auth_bypass_admin", "authentication_bypass"),
    "csrf": ("csrf",),
    "ssrf": ("ssrf",),
    "file_upload": ("file_upload", "arbitrary_file_upload"),
    "arbitrary_file_upload": ("arbitrary_file_upload", "file_upload"),
    "file_delete": ("file_delete", "arbitrary_file_delete", "arbitrary_file_deletion"),
    "rce": ("rce", "remote_code_execution", "code_injection", "command_injection"),
    "options_update": ("options_update", "arbitrary_options_update", "settings_change"),
    "arbitrary_options_update": ("arbitrary_options_update", "options_update"),
    "priv_esc": ("priv_esc", "privilege_escalation"),
}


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
                 "(mVDP cache missing/stale or installs unknown); "
                 "refresh evidence and re-evaluate, do not PARK/submit",),
                dedupe_status or "NOT_CHECKED", decision,
            )
        if not programs:
            return MergedEligibility(
                "PARK", (), min_role,
                (f"Cog 2 decision {decision} routes away from Wordfence/Patchstack",),
                dedupe_status or "NOT_CHECKED", decision,
            )
        eligible_classes = [
            normalize_class(c) for c in (eligibility.get("eligible_classes") or [])
        ]
        if eligible_classes:
            wanted = _CLASS_ALIASES.get(normalize_class(vuln_class), (normalize_class(vuln_class),))
            if not any(w in eligible_classes for w in wanted):
                return MergedEligibility(
                    "PARK", (), min_role,
                    (f"vuln class {vuln_class!r} not in eligible_classes {eligible_classes}",),
                    dedupe_status or "NOT_CHECKED", decision,
                )
        max_role = normalize_role(eligibility.get("max_attacker_role"))
        mvdp_status = str(eligibility.get("mvdp_status", "")).strip().upper()
        if max_role is not None and role_rank(max_role) is not None:
            if ROLE_RANK[min_role] > ROLE_RANK[max_role]:
                return MergedEligibility(
                    "PARK", (), min_role,
                    (f"minimum role {min_role} exceeds eligibility ceiling {max_role}",),
                    dedupe_status or "NOT_CHECKED", decision,
                )
        # Contributor is Patchstack-mVDP-only, never Wordfence.
        if min_role == "contributor":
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
