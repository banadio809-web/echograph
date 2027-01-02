"""Coverage taxonomy must mirror the live EchoSpider stack."""
from __future__ import annotations

from cog7_seven.echospider import STANDARD_ROLES
from cog7_seven.echospider_pipeline import classify_lab_failure
from wp_audit_harness.echograph.coverage import (
    FAILURE_KINDS,
    ROLES,
    canonical_failure,
    canonical_role,
    classify_failure,
    plan_for,
)


def test_roles_match_echospider_standard_roles():
    assert set(ROLES) == set(STANDARD_ROLES)
    assert ROLES[0] == "anonymous"
    assert "unauthenticated" not in ROLES


def test_canonical_role_maps_scanner_spelling():
    assert canonical_role("unauthenticated") == "anonymous"
    assert canonical_role(" Subscriber ") == "subscriber"
    assert canonical_role("custom:manager") == "custom:manager"


def test_plan_for_accepts_custom_roles_and_aliases():
    plan = plan_for("my-plugin", custom_roles=("unauthenticated", "shop_manager", "loyalty_member"))
    assert plan.roles[0] == "anonymous"
    assert "loyalty_member" in plan.roles
    assert len(plan.roles) == len(set(plan.roles))  # no duplicates


def test_failure_kinds_cover_pipeline_taxonomy():
    for needle, expected in [
        ("license required", "license_gate"),
        ("plugin dependency missing", "missing_dependency"),
        ("PHP fatal error", "activation_fatal"),
        ("required php extension missing", "php_extension_missing"),
        ("setup wizard incomplete", "setup_gate"),
        ("request timed out", "resource_limit"),
    ]:
        code = classify_lab_failure("activate", needle)
        assert canonical_failure(code["failure_code"]) in FAILURE_KINDS, needle
        assert classify_failure(needle, ) == code["failure_code"] or \
            canonical_failure(classify_failure(needle)) == code["failure_code"]


def test_legacy_failure_names_map_to_canonical():
    assert canonical_failure("setup_requirement") == "setup_gate"
    assert canonical_failure("quarantined") == "activation_fatal"
    assert canonical_failure("cog3_timeout") == "resource_limit"
    assert canonical_failure("launch_crash") == "worker_failed"
    assert canonical_failure("license_gate") == "license_gate"
