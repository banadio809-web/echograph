"""Tests for Plan 04: actor-lattice registration solver."""

from __future__ import annotations

from pathlib import Path

from cog3_graph.actor_lattice import (
    ADMINISTRATOR,
    ANONYMOUS,
    SUBSCRIBER,
    analyze_plugin,
    validate_entrypoint_record,
)


def _write_plugin(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "plugin"
    root.mkdir()
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def test_ajax_nopriv_is_anonymous_and_ajax_is_authenticated(tmp_path: Path) -> None:
    plugin = _write_plugin(
        tmp_path,
        {
            "main.php": (
                "<?php\n"
                "/*\nPlugin Name: Actor Fixture\n*/\n"
                "add_action('wp_ajax_nopriv_public_action', 'public_cb');\n"
                "add_action('wp_ajax_member_action', 'member_cb');\n"
                "function public_cb() { update_option('x', 1); }\n"
                "function member_cb() { update_option('y', 1); }\n"
            )
        },
    )
    records, summary = analyze_plugin(plugin, slug="actor-fixture")
    by_hook = {r["hook_name"]: r for r in records}
    assert by_hook["wp_ajax_nopriv_public_action"]["min_actor"] == ANONYMOUS
    assert by_hook["wp_ajax_nopriv_public_action"]["unknown_reason"] is None
    assert by_hook["wp_ajax_member_action"]["min_actor"] == SUBSCRIBER
    assert by_hook["wp_ajax_member_action"]["unknown_reason"] is None
    assert by_hook["wp_ajax_nopriv_public_action"]["callback"] == "public_cb"
    assert by_hook["wp_ajax_nopriv_public_action"]["line"] == 5
    assert summary["entrypoints"] == 2
    assert summary["unknown_actor"] == 0
    for record in records:
        validate_entrypoint_record(record)


def test_rest_return_true_anonymous_and_missing_callback_flagged_distinctly(tmp_path: Path) -> None:
    plugin = _write_plugin(
        tmp_path,
        {
            "main.php": (
                "<?php\n"
                "/*\nPlugin Name: REST Fixture\n*/\n"
                "register_rest_route('demo/v1', '/open', array(\n"
                "  'methods' => 'GET',\n"
                "  'callback' => 'open_cb',\n"
                "  'permission_callback' => '__return_true',\n"
                "));\n"
                "register_rest_route('demo/v1', '/missing', array(\n"
                "  'methods' => 'GET',\n"
                "  'callback' => 'missing_cb',\n"
                "));\n"
                "register_rest_route('demo/v1', '/admin', array(\n"
                "  'methods' => 'POST',\n"
                "  'callback' => 'admin_cb',\n"
                "  'permission_callback' => function() { return current_user_can('manage_options'); },\n"
                "));\n"
            )
        },
    )
    records, _ = analyze_plugin(plugin, slug="rest-fixture")
    by_route = {r["hook_name"]: r for r in records}
    open_rec = by_route["demo/v1::/open"]
    assert open_rec["min_actor"] == ANONYMOUS
    assert open_rec["permission_callback"] == "__return_true"
    assert open_rec["unknown_reason"] is None

    # WP_REST_Server::dispatch only enforces permission_callback when it is
    # non-empty, so a route registered without one is public (not UNKNOWN).
    missing_rec = by_route["demo/v1::/missing"]
    assert missing_rec["min_actor"] == ANONYMOUS
    assert missing_rec["unknown_reason"] == "rest_permission_callback_missing"

    admin_rec = by_route["demo/v1::/admin"]
    assert admin_rec["min_actor"] == ADMINISTRATOR
    assert admin_rec["unknown_reason"] is None


def test_registration_inside_conditions_carries_condition_evidence(tmp_path: Path) -> None:
    plugin = _write_plugin(
        tmp_path,
        {
            "main.php": (
                "<?php\n"
                "/*\nPlugin Name: Condition Fixture\n*/\n"
                "if ( is_admin() ) {\n"
                "  add_action('wp_ajax_inside_admin', 'admin_cb');\n"
                "}\n"
                "if ( get_option('condition_feature_enabled') ) {\n"
                "  add_action('wp_ajax_inside_flag', 'flag_cb');\n"
                "}\n"
            )
        },
    )
    records, _ = analyze_plugin(plugin, slug="condition-fixture")
    by_hook = {r["hook_name"]: r for r in records}
    assert "is_admin()" in (by_hook["wp_ajax_inside_admin"]["condition"] or "")
    assert "condition_feature_enabled" in (by_hook["wp_ajax_inside_flag"]["condition"] or "")


def test_dynamic_hook_from_finite_action_list_resolves_each_concrete_hook(tmp_path: Path) -> None:
    plugin = _write_plugin(
        tmp_path,
        {
            "main.php": (
                "<?php\n"
                "/*\nPlugin Name: Dynamic Fixture\n*/\n"
                "$actions = ['wp_ajax_alpha', 'wp_ajax_beta'];\n"
                "foreach ($actions as $action) {\n"
                "  add_action($action, 'dynamic_handler');\n"
                "}\n"
            )
        },
    )
    records, _ = analyze_plugin(plugin, slug="dynamic-fixture")
    hooks = {r["hook_name"] for r in records}
    assert hooks == {"wp_ajax_alpha", "wp_ajax_beta"}
    assert all(r["min_actor"] == SUBSCRIBER for r in records)


def test_admin_menu_capability_maps_to_admin(tmp_path: Path) -> None:
    plugin = _write_plugin(
        tmp_path,
        {
            "main.php": (
                "<?php\n"
                "/*\nPlugin Name: Menu Fixture\n*/\n"
                "add_menu_page('Settings', 'Settings', 'manage_options', 'settings', 'settings_cb');\n"
            )
        },
    )
    records, _ = analyze_plugin(plugin, slug="menu-fixture")
    assert records[0]["kind"] == "admin_menu"
    assert records[0]["min_actor"] == ADMINISTRATOR


def test_actor_lattice_is_deterministic_and_validation_rejects_malformed(tmp_path: Path) -> None:
    plugin = _write_plugin(
        tmp_path,
        {"main.php": "<?php\n/*\nPlugin Name: Deterministic\n*/\nadd_action('wp_ajax_det', 'det_cb');\n"},
    )
    first, _ = analyze_plugin(plugin, slug="det")
    second, _ = analyze_plugin(plugin, slug="det")
    assert first == second
    try:
        validate_entrypoint_record({"schema_version": "1.0.0"})
    except ValueError as exc:
        assert "missing fields" in str(exc)
    else:
        raise AssertionError("malformed record was accepted")


def test_core_wordpress_hooks_get_default_actor_proofs(tmp_path: Path) -> None:
    plugin = _write_plugin(
        tmp_path,
        {
            "main.php": (
                "<?php\n/*\nPlugin Name: Core Hooks\n*/\n"
                "add_action('init', 'init_cb');\n"
                "add_action('admin_init', 'admin_init_cb');\n"
                "add_action('save_post', 'save_post_cb');\n"
            )
        },
    )
    records, _ = analyze_plugin(plugin, slug="core-hooks")
    by_hook = {r["hook_name"]: r for r in records}
    assert by_hook["init"]["min_actor"] == ANONYMOUS
    assert by_hook["admin_init"]["min_actor"] == SUBSCRIBER
    assert by_hook["save_post"]["min_actor"] == "contributor"
    assert all(r["unknown_reason"] is None for r in records)
