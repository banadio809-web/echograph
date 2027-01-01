"""Tests for Plan 09: hook-mediated interprocedural summaries."""

from __future__ import annotations

from pathlib import Path

from cog3_graph.summaries import (
    analyze_workspace,
    feature_enabled,
    validate_function_summary,
)


def _write(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "plugin"
    root.mkdir()
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


def test_ajax_handler_hook_action_edge_reaches_option_sink(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "main.php": (
                "<?php\n"
                "add_action('wp_ajax_nopriv_x', 'handler');\n"
                "function handler() { do_action('custom_event'); }\n"
                "add_action('custom_event', 'on_event');\n"
                "function on_event() { update_option('x', $_POST['v']); }\n"
            )
        },
    )
    summaries, hook_edges, call_edges = analyze_workspace(root)
    by_name = {s["name"]: s for s in summaries}
    assert any(s["kind"] == "OPTIONS_UPDATE" for s in by_name["on_event"]["sink_effects"])
    assert any(
        e["hook_name"] == "custom_event" and e["callback"] == "on_event" for e in hook_edges
    )
    assert any(
        e["hook_name"] == "custom_event" and e["callback"] is None for e in hook_edges
    )


def test_filter_default_safe_but_callback_return_tainted(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "widget.php": (
                "<?php\n"
                "function widget() { return apply_filters('eg_value', 'safe_default'); }\n"
                "add_filter('eg_value', 'override_cb');\n"
                "function override_cb($v) { return $_POST['v']; }\n"
            )
        },
    )
    summaries, _hooks, _calls = analyze_workspace(root)
    by_name = {s["name"]: s for s in summaries}
    assert by_name["override_cb"]["return_taint"]["tainted"] is True
    assert by_name["widget"]["return_taint"]["tainted"] is False


def test_trait_and_inherited_method_calls_resolve_to_sinks(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "classes.php": (
                "<?php\n"
                "trait SaverTrait { public function save() { update_option('trait_key', $_POST['v']); } }\n"
                "class Child { use SaverTrait; public function handle() { $this->save(); } }\n"
                "class ParentCls { public function inherited() { file_put_contents('/tmp/x', $_POST['x']); } }\n"
                "class Sub extends ParentCls { public function run() { $this->inherited(); } }\n"
            )
        },
    )
    summaries, _hooks, call_edges = analyze_workspace(root)
    by_name = {s["name"]: s for s in summaries}
    assert any(s["kind"] == "OPTIONS_UPDATE" for s in by_name["save"]["sink_effects"])
    assert any(s["kind"] == "FILE_WRITE" for s in by_name["inherited"]["sink_effects"])
    resolved = {(e["caller"], e["callee_name"]): e["resolved"] for e in call_edges}
    assert any(name == "save" and ok for (_, name), ok in resolved.items())
    assert any(name == "inherited" and ok for (_, name), ok in resolved.items())


def test_recursive_helper_widens_and_terminates(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "rec.php": (
                "<?php\n"
                "function rec($n) { if ($n > 0) { rec($n - 1); } update_option('r', $n); }\n"
            )
        },
    )
    summaries, _hooks, _calls = analyze_workspace(root)
    rec = next(s for s in summaries if s["name"] == "rec")
    assert rec["completeness"] == "widened_recursion"
    validate_function_summary(rec)


def test_summaries_are_deterministic_and_validation_rejects_malformed(tmp_path: Path) -> None:
    root = _write(tmp_path, {"a.php": "<?php\nfunction a() { update_option('x', 1); }\n"})
    first = analyze_workspace(root)
    second = analyze_workspace(root)
    assert first == second
    try:
        validate_function_summary({"schema_version": "1.0.0"})
    except ValueError as exc:
        assert "missing fields" in str(exc)
    else:
        raise AssertionError("malformed summary accepted")


def test_feature_flag_defaults_off(monkeypatch) -> None:
    from cog3_graph.summaries import FLAG_ENV

    monkeypatch.delenv(FLAG_ENV, raising=False)
    assert feature_enabled() is False
    monkeypatch.setenv(FLAG_ENV, "1")
    assert feature_enabled() is True
