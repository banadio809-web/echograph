"""Tests for Plan 10: mass-assignment and key-control detector."""

from __future__ import annotations

from pathlib import Path

from cog4_gates.mass_assignment import (
    analyze_workspace,
    feature_enabled,
    validate_mass_assignment_record,
)


def _write(tmp_path: Path, text: str) -> Path:
    root = tmp_path / "plugin"
    root.mkdir()
    (root / "main.php").write_text(text, encoding="utf-8")
    return root


def _candidates(records: list[dict]) -> list[dict]:
    return [r for r in records if r.get("record_type") == "mass_assignment_candidate"]


def test_post_user_update_with_role_reachable_is_candidate(tmp_path: Path) -> None:
    plugin = _write(tmp_path, "<?php\nwp_update_user($_POST);\n")
    records = analyze_workspace(plugin)
    candidates = _candidates(records)
    assert len(candidates) == 1
    assert candidates[0]["verdict"] == "candidate"
    assert "role" in candidates[0]["dangerous_keys_reachable"]


def test_unset_role_removes_role_but_other_dangerous_keys_remain(tmp_path: Path) -> None:
    plugin = _write(
        tmp_path,
        "<?php\nunset($_POST['role']);\nwp_update_user($_POST);\n",
    )
    candidates = _candidates(analyze_workspace(plugin))
    assert len(candidates) == 1
    assert "role" not in candidates[0]["dangerous_keys_reachable"]
    assert "user_level" in candidates[0]["dangerous_keys_reachable"]
    assert candidates[0]["verdict"] == "candidate"


def test_foreach_post_to_update_option_is_candidate(tmp_path: Path) -> None:
    plugin = _write(
        tmp_path,
        "<?php\nforeach ($_POST as $key => $value) { update_option($key, $value); }\n",
    )
    candidates = _candidates(analyze_workspace(plugin))
    assert len(candidates) == 1
    assert candidates[0]["sink"] == "options_update"
    assert candidates[0]["verdict"] == "candidate"


def test_allowlist_rebuild_with_fixed_keys_kills_mass_assignment(tmp_path: Path) -> None:
    plugin = _write(
        tmp_path,
        "<?php\n"
        "$allowed = ['display_name' => true, 'user_email' => true];\n"
        "$data = array_intersect_key($_POST, $allowed);\n"
        "wp_update_user($data);\n",
    )
    candidates = _candidates(analyze_workspace(plugin))
    assert len(candidates) == 1
    assert candidates[0]["verdict"] == "kill"
    assert candidates[0]["dangerous_keys_reachable"] == []
    assert candidates[0]["allowlist_evidence"] == ["display_name", "user_email"]


def test_mass_assignment_records_are_deterministic_and_validated(tmp_path: Path) -> None:
    plugin = _write(tmp_path, "<?php\nwp_update_user($_POST);\n")
    first = analyze_workspace(plugin)
    second = analyze_workspace(plugin)
    assert first == second
    for record in first:
        validate_mass_assignment_record(record)
    try:
        validate_mass_assignment_record({"record_type": "array_flow"})
    except ValueError as exc:
        assert "missing fields" in str(exc)
    else:
        raise AssertionError("malformed record accepted")


def test_feature_flag_defaults_off(monkeypatch) -> None:
    from cog4_gates.mass_assignment import FLAG_ENV

    monkeypatch.delenv(FLAG_ENV, raising=False)
    assert feature_enabled() is False
    monkeypatch.setenv(FLAG_ENV, "1")
    assert feature_enabled() is True
