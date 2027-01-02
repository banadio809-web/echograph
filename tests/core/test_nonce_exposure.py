"""Tests for Plan 06: nonce-exposure graph."""

from __future__ import annotations

from pathlib import Path

from cog4_gates.nonce_exposure import (
    analyze_workspace,
    feature_enabled,
    validate_nonce_record,
)


def _write(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "plugin"
    root.mkdir()
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


def _by_type(records: list[dict], record_type: str) -> list[dict]:
    return [r for r in records if r.get("record_type") == record_type]


def test_public_shortcode_mint_verified_in_nopriv_ajax_is_exposed(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "main.php": (
                "<?php\n"
                "add_shortcode('eg_form', 'eg_form_cb');\n"
                "function eg_form_cb() { echo wp_create_nonce('eg_save'); }\n"
                "add_action('wp_ajax_nopriv_eg_save', 'eg_save');\n"
                "function eg_save() { check_ajax_referer('eg_save'); update_option('x', 1); }\n"
            )
        },
    )
    records = analyze_workspace(root)
    mints = _by_type(records, "nonce_mint")
    pairs = _by_type(records, "nonce_pair")
    assert mints[0]["exposure_kind"] == "shortcode"
    assert mints[0]["min_actor"] == "anonymous"
    assert pairs and pairs[0]["verdict"] == "exposed"


def test_admin_settings_mint_protects_admin_post(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "main.php": (
                "<?php\n"
                "add_action('admin_menu', 'eg_menu');\n"
                "function eg_menu() { add_menu_page('T', 'T', 'manage_options', 'eg', 'eg_settings'); }\n"
                "function eg_settings() { wp_nonce_field('eg_admin_save'); }\n"
                "add_action('admin_post_eg_admin_save', 'eg_admin_post');\n"
                "function eg_admin_post() { check_admin_referer('eg_admin_save'); update_option('x', 1); }\n"
            )
        },
    )
    records = analyze_workspace(root)
    mints = _by_type(records, "nonce_mint")
    pairs = _by_type(records, "nonce_pair")
    assert mints[0]["min_actor"] == "administrator"
    assert pairs and pairs[0]["verdict"] == "admin_only_protected"


def test_localized_script_nonce_is_marked_localized_and_exposed(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "main.php": (
                "<?php\n"
                "add_action('wp_enqueue_scripts', 'eg_enqueue');\n"
                "function eg_enqueue() { wp_localize_script('eg', 'Eg', ['nonce' => wp_create_nonce('eg_ajax')]); }\n"
                "function eg_ajax() { check_ajax_referer('eg_ajax'); }\n"
            )
        },
    )
    records = analyze_workspace(root)
    mint = _by_type(records, "nonce_mint")[0]
    assert mint["exposure_kind"] == "localized_script"
    assert mint["min_actor"] == "anonymous"
    assert _by_type(records, "nonce_pair")[0]["verdict"] == "exposed"


def test_dynamic_action_with_finite_suffix_list_pairs_correctly(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "main.php": (
                "<?php\n"
                "$types = ['one', 'two'];\n"
                "foreach ($types as $type) { wp_create_nonce('eg_' . $type); }\n"
                "wp_verify_nonce($_POST['n'], 'eg_one');\n"
                "wp_verify_nonce($_POST['n'], 'eg_two');\n"
            )
        },
    )
    records = analyze_workspace(root)
    mints = _by_type(records, "nonce_mint")
    pairs = _by_type(records, "nonce_pair")
    assert {a for m in mints for a in m["action_domain"]} == {"eg_one", "eg_two"}
    assert {p["action_match"][0] for p in pairs} == {"eg_one", "eg_two"}


def test_nonce_records_are_deterministic_and_validated(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "main.php": (
                "<?php\nadd_shortcode('s', 'sb');\nfunction sb() { wp_create_nonce('act'); }\n"
                "function vb() { wp_verify_nonce($_POST['n'], 'act'); }\n"
            )
        },
    )
    first = analyze_workspace(root)
    second = analyze_workspace(root)
    assert first == second
    for record in first:
        validate_nonce_record(record)
    try:
        validate_nonce_record({"record_type": "nonce_mint"})
    except ValueError as exc:
        assert "missing fields" in str(exc)
    else:
        raise AssertionError("malformed nonce record accepted")


def test_feature_flag_defaults_off(monkeypatch) -> None:
    from cog4_gates.nonce_exposure import FLAG_ENV

    monkeypatch.delenv(FLAG_ENV, raising=False)
    assert feature_enabled() is False
    monkeypatch.setenv(FLAG_ENV, "1")
    assert feature_enabled() is True
