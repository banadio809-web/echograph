"""Tests for Plan 08: sanitizer-context lattice and value-domain solver."""

from __future__ import annotations

from cog4_gates.value_domain import (
    feature_enabled,
    sanitizer_effect,
    solve_target,
    validate_value_domain_record,
)


def test_esc_html_before_sql_does_not_kill_sql_injection() -> None:
    verdict = solve_target(
        "c1", context="sql_value", target="sql_injection", sanitizers=["esc_html"]
    )
    validate_value_domain_record(verdict)
    assert verdict["reachable"] is True
    assert verdict["witness_class"] == "context_mismatch"


def test_in_array_strict_allowlist_kills_but_loose_is_unknown() -> None:
    strict = solve_target(
        "c2", context="option_key", target="option_key_control",
        allowlist=["theme_mods", "blogname"], comparison="strict",
    )
    loose = solve_target(
        "c3", context="option_key", target="option_key_control",
        allowlist=["theme_mods", "blogname"], comparison="loose",
    )
    assert strict["reachable"] is False
    assert strict["witness_class"] == "allowlist"
    assert loose["reachable"] is None
    assert loose["unknown_reason"] == "loose_allowlist_type_juggling"


def test_anchored_preg_match_kills_traversal_but_unanchored_does_not() -> None:
    anchored = solve_target(
        "c4", context="path", target="path_traversal", regex=r"^[a-z0-9]+$", anchored=True
    )
    unanchored = solve_target(
        "c5", context="path", target="path_traversal", regex=r"[a-z0-9]+", anchored=False
    )
    assert anchored["reachable"] is False
    assert unanchored["reachable"] is True


def test_absint_kills_numeric_sql_target_but_not_object_authorization() -> None:
    sql = solve_target(
        "c6", context="sql_value", target="negative_or_string_sql", sanitizers=["absint"]
    )
    obj = solve_target(
        "c7", context="object_selection", target="authorised_object_selection", sanitizers=["absint"]
    )
    assert sql["reachable"] is False
    assert obj["reachable"] is True


def test_sanitizer_effect_is_context_specific_and_records_validate() -> None:
    good = sanitizer_effect("esc_html", "html_body")
    mismatch = sanitizer_effect("esc_html", "sql_value")
    assert good["effect"] == "effective"
    assert mismatch["effect"] == "context_mismatch"
    validate_value_domain_record(good)
    validate_value_domain_record(mismatch)
    for record in (good, mismatch):
        validate_value_domain_record(record)


def test_value_domain_is_deterministic_and_validation_rejects_malformed() -> None:
    first = solve_target("c8", context="html_body", target="sql_injection", sanitizers=["esc_html"])
    second = solve_target("c8", context="html_body", target="sql_injection", sanitizers=["esc_html"])
    assert first == second
    try:
        validate_value_domain_record({"record_type": "domain_verdict"})
    except ValueError as exc:
        assert "missing fields" in str(exc)
    else:
        raise AssertionError("malformed value-domain record accepted")


def test_feature_flag_defaults_off(monkeypatch) -> None:
    from cog4_gates.value_domain import FLAG_ENV

    monkeypatch.delenv(FLAG_ENV, raising=False)
    assert feature_enabled() is False
    monkeypatch.setenv(FLAG_ENV, "1")
    assert feature_enabled() is True
