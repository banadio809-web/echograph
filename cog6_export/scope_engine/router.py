from dataclasses import dataclass, asdict
from typing import Optional
from .gate import TIERS  # S1: single home (gate.py)
@dataclass
class Policy:
    wordfence_tier: str = "standard"
    wordfence_pending: int = 0
    wordfence_bounty_estimate_usd: Optional[float] = None
    # XP is relative, not dollars; only compare dollars to dollars (Zeroday vs WF estimate).
    # Both-eligible with no dollar comparison defaults to Wordfence for high/common bands.
    both_eligible_default: str = "wordfence"
@dataclass
class RouteDecision:
    route_to: str
    route_basis: str
    exclusivity_lock: bool = True
    do_not_submit_to: list = None
    disclosure_only_if_patchstack: bool = False
    submitted_to: Optional[str] = None
    submitted_at: Optional[str] = None
    outcome: str = "pending"
    reasons: list = None
    def to_dict(self): return asdict(self)
def _missing(ev):
    m=getattr(ev,'missing_evidence',None)
    if m is not None:
        return m
    out=[]
    for r in (getattr(ev,'wordfence_reasons',[]) or [])+(getattr(ev,'patchstack_reasons',[]) or []):
        if str(r).startswith('UNKNOWN'):
            out.append(str(r))
    return out
def route(wf,ps,plugin,finding,policy=None,ledger=None,fingerprint=None):
    policy=policy or Policy()
    if ledger is not None and fingerprint and ledger.is_locked(fingerprint):
        locked=ledger.locked_route(fingerprint)
        return RouteDecision(
            locked,
            "ledger_lock",
            True,
            [],
            ps.disclosure_only,
            reasons=[f"already locked to {locked}; re-route requires disclosure-only override"],
        )
    if finding.submitted_elsewhere:
        return RouteDecision(
            "none",
            "already_submitted_elsewhere",
            True,
            ["wordfence"],
            True,
            reasons=[
                f"submitted to {finding.submitted_elsewhere}; Patchstack disclosure-only only "
                "(5.1/9.3), no XP"
            ],
        )
    if plugin.is_automattic:
        return RouteDecision(
            "automattic_hackerone",
            "automattic_first",
            True,
            ["wordfence", "patchstack"],
            False,
            reasons=["Automattic component: HackerOne first (Patchstack 5.2)"],
        )
    if plugin.patchstack_mvdp=="yes":
        if ps.status=="eligible":
            return RouteDecision(
                "patchstack",
                "mvdp_direct",
                True,
                ["wordfence"],
                False,
                reasons=["mVDP must be reported directly to Patchstack (6.6)"],
            )
        if ps.status=="unknown":
            return RouteDecision(
                "hold",
                "mvdp_unknown_evidence",
                True,
                ["wordfence"],
                False,
                reasons=[
                    "mVDP: hold for Patchstack evidence, do not route to Wordfence first"
                ] + _missing(ps),
            )
        return RouteDecision(
            "none",
            "mvdp_ineligible",
            True,
            ["wordfence"],
            False,
            reasons=[
                "mVDP component but Patchstack-ineligible even under mVDP relaxations"
            ],
        )
    w,p=wf.status,ps.status
    if w=="eligible" and p=="ineligible":
        return RouteDecision("wordfence","wordfence_only",True,["patchstack"],False)
    if w=="ineligible" and p=="eligible":
        return RouteDecision("patchstack","patchstack_only",True,["wordfence"],False)
    if w=="eligible" and p=="eligible":
        limit=TIERS.get(policy.wordfence_tier,TIERS["standard"])["pending_limit"]
        if policy.wordfence_pending>=limit:
            return RouteDecision(
                "patchstack",
                "both_wordfence_queue_full",
                True,
                ["wordfence"],
                False,
                reasons=[
                    f"Wordfence queue {policy.wordfence_pending}/{limit} at "
                    f"{policy.wordfence_tier} tier"
                ],
            )
        if (
            ps.zeroday_tier_usd
            and policy.wordfence_bounty_estimate_usd
            and ps.zeroday_tier_usd>policy.wordfence_bounty_estimate_usd
        ):
            return RouteDecision(
                "patchstack",
                "both_zeroday_beats_wordfence_estimate",
                True,
                ["wordfence"],
                False,
                reasons=[
                    f"Zeroday ${ps.zeroday_tier_usd:g} > Wordfence estimate "
                    f"${policy.wordfence_bounty_estimate_usd:g}"
                ],
            )
        dest=policy.both_eligible_default
        return RouteDecision(
            dest,
            "both_expected_value",
            True,
            ["patchstack" if dest=="wordfence" else "wordfence"],
            False,
            reasons=[
                f"both eligible; default {dest} (XP estimate {ps.xp_estimate}, "
                f"Zeroday {ps.zeroday_tier_usd}, WF estimate "
                f"{policy.wordfence_bounty_estimate_usd})"
            ],
        )
    if w=="unknown" and p=="eligible":
        return RouteDecision(
            "patchstack",
            "patchstack_eligible_wordfence_unknown",
            True,
            ["wordfence"],
            False,
            reasons=["Wordfence unknown: " + "; ".join(_missing(wf))],
        )
    if w=="eligible" and p=="unknown":
        return RouteDecision(
            "wordfence",
            "wordfence_eligible_patchstack_unknown",
            True,
            ["patchstack"],
            False,
            reasons=["Patchstack unknown: " + "; ".join(_missing(ps))],
        )
    if w=="unknown" and p=="unknown":
        return RouteDecision(
            "hold",
            "unknown_both",
            True,
            [],
            False,
            reasons=_missing(wf)+_missing(ps),
        )
    if w=="unknown" or p=="unknown":
        return RouteDecision(
            "hold",
            "unknown_one_ineligible_other",
            True,
            [],
            False,
            reasons=_missing(wf)+_missing(ps),
        )
    return RouteDecision(
        "none",
        "neither_eligible",
        False,
        [],
        False,
        reasons=["neither eligible; vendor_only only by explicit human decision"],
    )
