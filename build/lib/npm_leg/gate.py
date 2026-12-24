"""npm candidate gating against the exact 110 list + Dec 2026 rules.

Dispositions: PASS (in-scope-shaped; still needs dedupe + lab proof +
human approval before any filing), REVIEW (a required fact is unknown
-- fail-closed), OUT (known out of scope).  Unknown facts never PASS.

Rules encoded (scope doc 3.3/3.4):
- Listed package: vulnerable code in the listed package itself,
  supported stable version, documented/default usage, package alone
  causes impact, AC:H out, DoS/ReDoS out, prototype pollution needs a
  working exploit, XSS must run on page open (click-required out),
  app mistakes out.  No weekly-download minimum for listed packages.
- The 12 rules-page-only packages are unverified in the form: OUT.
- Unlisted package: only supply-chain scope (malicious live version /
  publish-pipeline weakness / dependency confusion) at >=100,000
  weekly downloads; proof must stop before harm (interface only --
  nothing here publishes or probes anything).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .scope import SUPPLY_CHAIN_MIN_WEEKLY_DOWNLOADS, NpmScope, load_npm_scope

SUPPLY_CHAIN_KINDS = frozenset({
    "malicious_live_version",
    "publish_pipeline_weakness",
    "dependency_confusion",
})


@dataclass(frozen=True)
class NpmCandidate:
    package: str
    version: str = ""
    vuln_class: str = ""  # e.g. xss, sqli, prototype_pollution, dos, redos, ssrf...
    # Tri-state facts: True / False / None(unknown -> REVIEW).
    in_listed_package_itself: bool | None = None
    supported_stable: bool | None = None
    documented_default_usage: bool | None = None
    package_alone_causes_impact: bool | None = None
    app_mistake: bool | None = None
    attack_complexity_high: bool | None = None
    xss_click_required: bool | None = None  # only relevant for xss
    has_working_exploit: bool | None = None  # required for prototype_pollution
    # Supply-chain leg (unlisted packages):
    supply_chain_kind: str = ""
    weekly_downloads: int | None = None


@dataclass(frozen=True)
class NpmGateDecision:
    disposition: str  # PASS | REVIEW | OUT
    route: str  # patchstack-npm | patchstack-npm-supply-chain | none
    package: str
    listed: bool
    family: str | None = None
    reasons: tuple[str, ...] = ()
    checks: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "disposition": self.disposition,
            "route": self.route,
            "package": self.package,
            "listed": self.listed,
            "family": self.family,
            "reasons": list(self.reasons),
            "checks": dict(self.checks),
        }


def evaluate_npm_candidate(
    candidate: NpmCandidate, scope: NpmScope | None = None
) -> NpmGateDecision:
    scope = scope or load_npm_scope()
    pkg = candidate.package.strip()
    checks: dict[str, str] = {}
    reasons: list[str] = []

    def out(reason: str) -> NpmGateDecision:
        reasons.append(reason)
        return NpmGateDecision("OUT", "none", pkg, scope.is_listed(pkg),
                               scope.family_of(pkg), tuple(reasons), checks)

    def review(reason: str) -> NpmGateDecision:
        reasons.append(reason)
        return NpmGateDecision("REVIEW", "none", pkg, scope.is_listed(pkg),
                               scope.family_of(pkg), tuple(reasons), checks)

    if not pkg:
        checks["package"] = "missing"
        return review("package name missing")
    if scope.is_rules_page_only(pkg):
        checks["listed_110"] = "rules_page_only_unverified"
        return out(
            f"{pkg} is one of the 12 rules-page-only packages, unverified in the "
            "110-package report form list; not fileable until the form shows it"
        )

    if not scope.is_listed(pkg):
        checks["listed_110"] = "no"
        # Supply-chain leg is the only route for unlisted packages.
        if candidate.supply_chain_kind not in SUPPLY_CHAIN_KINDS:
            return out(
                f"{pkg} is not in the exact 110 list and no supply-chain kind "
                f"{sorted(SUPPLY_CHAIN_KINDS)} was claimed"
            )
        checks["supply_chain_kind"] = candidate.supply_chain_kind
        if candidate.weekly_downloads is None:
            checks["weekly_downloads"] = "unknown"
            return review(
                "weekly downloads unknown; supply-chain scope needs "
                f">={SUPPLY_CHAIN_MIN_WEEKLY_DOWNLOADS:,} (record count + date checked)"
            )
        checks["weekly_downloads"] = str(candidate.weekly_downloads)
        if candidate.weekly_downloads < SUPPLY_CHAIN_MIN_WEEKLY_DOWNLOADS:
            return out(
                f"weekly downloads {candidate.weekly_downloads:,} below supply-chain "
                f"floor {SUPPLY_CHAIN_MIN_WEEKLY_DOWNLOADS:,}"
            )
        reasons.append(
            "supply-chain scope; proof must stop before harm "
            "(no publishing a confusion package, no account takeover, no exfiltration)"
        )
        return NpmGateDecision(
            "PASS", "patchstack-npm-supply-chain", pkg, False, None,
            tuple(reasons), checks,
        )

    checks["listed_110"] = "yes"
    vuln = candidate.vuln_class.strip().lower().replace("-", "_").replace(" ", "_")
    if vuln in ("dos", "redos", "denial_of_service", "regex_dos"):
        checks["vuln_class"] = vuln
        return out(f"{vuln} is out of scope for Patchstack npm (DoS/ReDoS out)")
    if candidate.app_mistake is True:
        checks["app_mistake"] = "yes"
        return out("app mistake / documented-unsafe usage is out; package alone must cause impact")
    if candidate.attack_complexity_high is True:
        checks["attack_complexity"] = "high"
        return out("AC:H is out of scope for Patchstack npm")
    if vuln == "xss" and candidate.xss_click_required is True:
        checks["xss_click_required"] = "yes"
        return out("click-required XSS is out; XSS must run on page open")

    # Tri-state required facts: False = OUT, None = REVIEW.
    required: list[tuple[str, bool | None, str]] = [
        ("in_listed_package_itself", candidate.in_listed_package_itself,
         "vulnerable code must be in the listed package itself, not only a dependency/app code"),
        ("supported_stable", candidate.supported_stable,
         "must affect a supported stable version"),
        ("documented_default_usage", candidate.documented_default_usage,
         "documented/default usage required"),
        ("package_alone_causes_impact", candidate.package_alone_causes_impact,
         "the package alone must cause the impact"),
    ]
    if vuln == "prototype_pollution":
        required.append((
            "has_working_exploit", candidate.has_working_exploit,
            "prototype pollution needs a working exploit",
        ))
    if vuln == "xss":
        required.append((
            "xss_runs_on_page_open",
            None if candidate.xss_click_required is None
            else (not candidate.xss_click_required),
            "XSS must run on page open (no click)",
        ))
    for name, value, why in required:
        if value is False:
            checks[name] = "no"
            return out(why)
        if value is None:
            checks[name] = "unknown"
            return review(f"{name} unknown (fail-closed): {why}")
        checks[name] = "yes"
    if candidate.app_mistake is None:
        checks["app_mistake"] = "unknown"
        return review("app_mistake unknown (fail-closed): confirm documented/default usage, not app error")
    checks["app_mistake"] = "no"
    if candidate.attack_complexity_high is None:
        checks["attack_complexity"] = "unknown"
        return review("attack complexity unknown (fail-closed): AC:H is out, confirm AC:L")
    checks["attack_complexity"] = "low"

    reasons.append(
        "in exact 110 list; no weekly-download minimum for listed packages; "
        "still needs dedupe (incl. upstream GitHub issues), lab proof, human approval"
    )
    return NpmGateDecision(
        "PASS", "patchstack-npm", pkg, True, scope.family_of(pkg),
        tuple(reasons), checks,
    )
