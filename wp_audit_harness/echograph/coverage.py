"""EchoSpider coverage model upgrades (§10.3): roles, baseline diff, seed,
frontier, failure taxonomy. Pure planning helpers — no lab execution here;
runtime_lab/runner (Lab A, authoritative per S9) remains the executor;
the former Lab B stack is retired to experimental/echograph-lab/.
Snapshot/rollback is tracked as a
per-plugin requirement flag so state can never silently leak between plugins.

Taxonomy note: role and failure names here intentionally mirror the live
EchoSpider stack so plans, daemon events, and pipeline summaries can be
joined directly:
- roles: STANDARD_ROLES defined below (anonymous, not "unauthenticated"
  — that spelling belongs to the static scanner's actor vocabulary in
  cog7_seven.scanner_bridge and is normalized there);
- failures: cog7_seven.echospider_pipeline.classify_lab_failure codes.
"""
from __future__ import annotations

from dataclasses import dataclass

# Cog7-separate local copy: core (wp_audit_harness) must not import cog7_seven
# at module load time. STANDARD_ROLES mirrors cog7_seven.echospider.STANDARD_ROLES
# and is kept in sync manually; both must contain the same role set.
STANDARD_ROLES = frozenset({
    "anonymous", "subscriber", "contributor", "author", "editor",
    "administrator", "customer", "shop_manager",
})

# Single source of truth lives in this module for core pipeline use;
# Labs plans order anonymous first (cheapest, no account needed),
# then ascending privilege.
ROLE_ORDER = ("anonymous", "subscriber", "customer", "contributor",
              "author", "editor", "shop_manager", "administrator")
ROLES = tuple(role for role in ROLE_ORDER if role in STANDARD_ROLES)

# Failures the planner distinguishes. Mirrors classify_lab_failure() in
# cog7_seven.echospider_pipeline (worker_timeout is emitted by the Go
# daemon when a role worker exceeds budget + grace).
FAILURE_KINDS = ("missing_dependency", "license_gate", "setup_gate",
                 "php_extension_missing", "resource_limit",
                 "activation_fatal", "worker_failed", "activation_failed",
                 "baseline_failed", "worker_timeout",
                 "missing_role_account")

_ROLE_ALIASES = {"unauthenticated": "anonymous"}


def canonical_role(role: str) -> str:
    """Map scanner-side actor names onto EchoSpider role names."""
    role = str(role or "").strip().lower()
    return _ROLE_ALIASES.get(role, role)


def canonical_failure(kind: str) -> str:
    """Map legacy coverage failure names onto pipeline taxonomy."""
    aliases = {
        "setup_requirement": "setup_gate",
        "quarantined": "activation_fatal",
        "cog3_timeout": "resource_limit",
        "launch_crash": "worker_failed",
    }
    return aliases.get(str(kind or ""), str(kind or ""))


@dataclass(frozen=True)
class LabPlan:
    slug: str
    roles: tuple[str, ...] = ROLES
    baseline_required: bool = True
    snapshot_required: bool = True
    seed_kinds: tuple[str, ...] = ("post", "private_post", "user", "order",
                                   "product", "comment", "media", "plugin_object")
    frontier_sources: tuple[str, ...] = (
        "admin_menus", "settings_pages", "rest_routes", "shortcodes",
        "blocks", "cron_callbacks", "ajax_actions", "js_nonce_sources",
        "settings_unlock_flows")


def plan_for(slug: str, *, custom_roles: tuple[str, ...] = ()) -> LabPlan:
    extra = tuple(
        r for r in (canonical_role(r) for r in custom_roles)
        if r not in ROLES)
    return LabPlan(slug=slug, roles=ROLES + extra)


def attribute_events(baseline: list, target: list) -> list:
    """Baseline attribution: events also present without the plugin are core/
    baseline (nonces, endpoints, scripts) and must not be attributed (§10.3).

    Thin planning-side mirror of
    cog7_seven.echospider.attribute_events_to_baseline; prefer that function
    for live event streams (it also annotates provenance in place).
    """
    def key(e) -> tuple:
        return (str(e.get("kind", "")), str(e.get("path", "") or e.get("target", "")),
                str(e.get("nonce_action", "")))
    base = {key(e) for e in baseline}
    attributed, suppressed = [], []
    for e in target:
        (suppressed if key(e) in base else attributed).append(dict(e))
    return attributed


def classify_failure(stderr: str = "", *, timed_out: bool = False, crashed: bool = False,
                     missing_dep: bool = False, license_gate: bool = False) -> str:
    """Mirror of classify_lab_failure() taxonomy (see module docstring).

    Kept as a planning helper so LabPlan consumers need not import the
    pipeline orchestrator; return values are canonical failure kinds.
    """
    if crashed:
        return "worker_failed"
    if timed_out:
        return "resource_limit"
    if license_gate:
        return "license_gate"
    if missing_dep:
        return "missing_dependency"
    s = (stderr or "").lower()
    # Ordered to mirror classify_lab_failure() precedence in the pipeline.
    if "dependency missing" in s or "requires plugin" in s or \
            "missing required plugin" in s or "plugin dependency" in s:
        return "missing_dependency"
    if "license required" in s or "license key" in s or \
            "premium license" in s or "subscription required" in s:
        return "license_gate"
    if "undefined function" in s or "extension missing" in s or \
            "required php extension" in s or "class not found" in s:
        return "php_extension_missing"
    if "setup required" in s or "setup wizard" in s or \
            "finish setup" in s or "configuration required" in s:
        return "setup_gate"
    if "timed out" in s or "timeout" in s or "out of memory" in s:
        return "resource_limit"
    if "fatal error" in s or "parse error" in s or "activation failed" in s:
        return "activation_fatal"
    return "activation_fatal" if stderr else "setup_gate"


def seed_requirements(vuln_class: str) -> list[str]:
    needs = {
        "idor": ["private_object_owned_by_a", "same_role_user_b", "a_own_object_control"],
        "file_upload": ["media_library_baseline", "canary_filename"],
        "options_update": ["canary_option", "guarded_control_option"],
    }
    base = ["post", "private_post", "user_a", "user_b_same_role"]
    return list(dict.fromkeys(base + needs.get(str(vuln_class).lower(), [])))


def prioritized_schedule(groups_ev: list[tuple[str, float]]) -> list[str]:
    """EV-scheduled lab order (§9.3/§10.3): highest EV first, never bookmark order."""
    return [g for g, _ in sorted(groups_ev, key=lambda t: -t[1])]
