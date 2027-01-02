"""S1 thin adapter: normalize class -> evaluate_scope -> router.route.

The single alias table lives in policies/constants.py (COG2_TO_SCOPE_ALIASES);
the single decision lives in scope_engine/gate.py:evaluate_scope. This
module only: builds DTOs from finding/manifest/eligibility (+ optional
scope_evidence), calls the gate, applies exclusivity routing + ledger,
and stamps decision/reasons/unknown_fields into the returned dict (which
__main__ puts in the summary -> run receipt). Unknown evidence stays
unknown and is now reported via unknown_fields instead of hidden.
"""
from __future__ import annotations
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

_ACTOR_MAP = {
    "unauthenticated": "unauthenticated", "subscriber": "subscriber",
    "customer": "customer", "contributor": "contributor", "author": "author",
    "editor": "editor", "administrator": "admin", "admin": "admin",
}
_XSS_KIND = {"reflected_xss": "reflected", "dom_xss": "dom", "stored_xss": "stored"}


def _actor(auth_context: str) -> str:
    return _ACTOR_MAP.get(str(auth_context).strip().lower(), "unknown")


def _vuln_class(finding: Any) -> str:
    from policies.constants import cog2_to_scope_class
    raw = str(getattr(finding, "vulnerability_type", "") or "")
    return cog2_to_scope_class(raw)


def _evidence(manifest: Any, eligibility: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    plugin_ev: dict[str, Any] = {}
    finding_ev: dict[str, Any] = {}
    for source in (manifest, eligibility):
        raw = getattr(source, "raw", None)
        if not isinstance(raw, dict):
            continue
        evidence = raw.get("scope_evidence")
        if isinstance(evidence, dict):
            if isinstance(evidence.get("plugin"), dict):
                plugin_ev.update(evidence["plugin"])
            if isinstance(evidence.get("finding"), dict):
                finding_ev.update(evidence["finding"])
    return plugin_ev, finding_ev


def _as_evaluation(decision, program):
    """Shim ScopeDecision -> pre-S1 Evaluation shape for router.route()."""
    from cog6_export.scope_engine.models import Evaluation, Reason
    reasons_src = decision.wordfence_reasons if program == "wordfence" else decision.patchstack_reasons
    reasons = []
    for r in reasons_src:
        outcome, _, msg = str(r).partition(": ")
        reasons.append(Reason(program, outcome.lower(), msg.strip()))
    ev = Evaluation(program, decision.wordfence_status if program == "wordfence" else decision.patchstack_status,
                    reasons, rules_version=decision.rules_version,
                    xp_estimate=decision.xp_estimate if program == "patchstack" else None,
                    zeroday_tier_usd=decision.zeroday_tier_usd if program == "patchstack" else None,
                    bounty_estimate_usd=decision.wordfence_bounty_estimate_usd if program == "wordfence" else None,
                    disclosure_only=decision.disclosure_only if program == "patchstack" else False)
    return ev


def evaluate_scope_routing(finding: Any, manifest: Any, eligibility: Any, *, wordfence_tier: str = "standard", wordfence_pending: int = 0, ledger_path: Path | str | None = None, wordfence_slowdown: bool | None = None, as_of: date | None = None) -> dict[str, Any]:
    """Evaluate scope via the single gate and route one survivor finding."""
    try:
        from cog6_export.scope_engine import Finding as ScopeFinding, Ledger, Plugin, Policy, Researcher, evaluate_scope, fingerprint, route
    except Exception as exc:
        return {"status": "unavailable", "reason": f"scope engine not importable: {exc}", "blocked_programs": []}
    plugin_ev, finding_ev = _evidence(manifest, eligibility)
    manifest_raw = getattr(manifest, "raw", {}) or {}
    plugin_dict: dict[str, Any] = {"slug": finding.plugin_slug, "active_installs": manifest_raw.get("active_installs_live", manifest_raw.get("active_installs")), "last_updated_at": manifest_raw.get("last_updated_at")}
    plugin_dict.update(plugin_ev)
    plugin = Plugin.from_dict(plugin_dict)
    vuln_class = _vuln_class(finding)
    finding_dict: dict[str, Any] = {"vuln_class": vuln_class, "actor": _actor(finding.auth_context), "xss_kind": _XSS_KIND.get(vuln_class), "default_config": None, "identifier_guessable": None, "demonstrated_impact": None, "working_exploit": None, "file_path_control": "unknown", "file_extension_control": "unknown", "known_duplicate": "unknown"}
    finding_dict.update(finding_ev)
    scope_finding = ScopeFinding.from_dict(finding_dict)
    eval_date = as_of or datetime.now(timezone.utc).date()
    if wordfence_slowdown is None:
        wordfence_slowdown = date(2026, 12, 15) <= eval_date <= date(2027, 1, 15)
    # slowdown flag: gate derives window from bundle as_of; pass it explicitly.
    researcher = Researcher(wordfence_tier=wordfence_tier, wordfence_pending=wordfence_pending, wordfence_slowdown=wordfence_slowdown)
    gate = evaluate_scope(scope_finding, plugin, researcher, evidence={"plugin": plugin_ev, "finding": finding_ev}, as_of=eval_date)
    wf = _as_evaluation(gate, "wordfence")
    ps = _as_evaluation(gate, "patchstack")
    fp = fingerprint(finding.plugin_slug, finding.missing_control, finding.auth_context, finding.sink_type, finding.cwe_candidate)
    ledger = Ledger(ledger_path) if ledger_path else None
    decision = route(wf, ps, plugin, scope_finding, Policy(wordfence_tier=wordfence_tier, wordfence_pending=wordfence_pending), ledger=ledger, fingerprint=fp)
    blocked: list[str] = []
    if ledger is not None:
        for program in ("wordfence", "patchstack"):
            try:
                ledger.assert_can_package(fp, program)
            except ValueError:
                blocked.append(program)
    return {"status": "evaluated", "wordfence_window": "slowdown" if wordfence_slowdown else "standard", "fingerprint": fp, "gate_decision": gate.decision, "decision": decision.to_dict(), "reasons": gate.reasons, "unknown_fields": gate.unknown_fields, "policy_version": gate.policy_version, "rules_version": gate.rules_version, "wordfence": wf.to_dict(), "patchstack": ps.to_dict(), "blocked_programs": blocked}

