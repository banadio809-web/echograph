"""EchoSpider coverage model upgrades (§10.3): roles, baseline diff, seed,
frontier, failure taxonomy. Pure planning helpers — no lab execution here;
runtime_lab/runner remains the executor. Snapshot/rollback is tracked as a
per-plugin requirement flag so state can never silently leak between plugins.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Mapping

ROLES = ("unauthenticated", "subscriber", "customer", "contributor",
         "author", "editor", "shop_manager", "administrator")

FAILURE_KINDS = ("missing_dependency", "license_gate", "php_extension_missing",
                 "activation_fatal", "setup_requirement", "quarantined", "cog3_timeout", "launch_crash")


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
    roles = ROLES + tuple(r for r in custom_roles if r not in ROLES)
    return LabPlan(slug=slug, roles=roles)


def attribute_events(baseline: list[Mapping[str, Any]],
                     target: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Baseline attribution: events also present without the plugin are core/
    baseline (nonces, endpoints, scripts) and must not be attributed (§10.3)."""
    def key(e: Mapping[str, Any]) -> tuple:
        return (str(e.get("kind", "")), str(e.get("path", "") or e.get("target", "")),
                str(e.get("nonce_action", "")))
    base = {key(e) for e in baseline}
    attributed, suppressed = [], []
    for e in target:
        (suppressed if key(e) in base else attributed).append(dict(e))
    return attributed


def classify_failure(stderr: str = "", *, timed_out: bool = False, crashed: bool = False,
                     missing_dep: bool = False, license_gate: bool = False) -> str:
    if crashed:
        return "launch_crash"
    if timed_out:
        return "cog3_timeout"
    if license_gate:
        return "license_gate"
    if missing_dep:
        return "missing_dependency"
    s = (stderr or "").lower()
    if "class" in s and "not found" in s:
        return "missing_dependency"
    for needle, kind in (("class not found", "missing_dependency"),
                         ("extension", "php_extension_missing"),
                         ("license", "license_gate"),
                         ("fatal error", "activation_fatal")):
        if needle in s:
            return kind
    return "quarantined" if stderr else "setup_requirement"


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
