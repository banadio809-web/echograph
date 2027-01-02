"""Tests for Plan 20: active-learning triage slice."""

from __future__ import annotations

from wp_audit_harness.triage import (
    FLAG_ENV,
    build_slice,
    capture_label,
    cluster_key,
    feature_enabled,
    select_active_slices,
    suggest_cluster_label,
    validate_human_label,
    validate_triage_slice,
)


SOURCE = "\n".join(
    [
        "<?php",
        "function handler() {",
        "  $a = 1;",
        "  $b = 2;",
        "  if ( ! current_user_can('manage_options') ) {",
        "    return;",
        "  }",
        "  $value = $_POST['value'];",
        "  update_option('triage_test_option', $value);",
        "}",
    ]
)


def _candidate(cid: str = "cand-1", line: int = 2) -> dict:
    return {
        "candidate_id": cid,
        "file_path": "handlers.php",
        "line_start": line,
        "sink_type": "update_option('triage_test_option', $value);",
        "vulnerability_type": "arbitrary_options_update",
        "auth_context": "unknown",
    }


def test_sink_line_matches_ast_line_deep_inside_function() -> None:
    record = build_slice(_candidate(line=2), source=SOURCE, source_file="handlers.php")
    validate_triage_slice(record)
    assert record["sink_evidence"]["line"] == 9
    assert record["sink_evidence"]["reported_line"] == 2
    assert record["sink_evidence"]["attribution"] == "source_match"
    assert record["sink_evidence"]["exact"] is False
    assert "update_option" in record["sink_evidence"]["snippet"]


def test_guarded_candidate_shows_dominating_guard_and_kill_decision() -> None:
    record = build_slice(_candidate(), source=SOURCE, source_file="handlers.php")
    assert record["guard_verdict"]["verdict"] == "dominating_guard"
    assert record["guard_verdict"]["decision"] == "kill"
    assert record["guard_verdict"]["dominating_guards"][0]["capability"] == "manage_options"


def test_nonce_exposed_candidate_shows_mint_and_verify_together() -> None:
    source = "\n".join(
        [
            "<?php",
            "function render_form() {",
            "  wp_nonce_field('triage_action', 'triage_nonce');",
            "}",
            "function handle() {",
            "  if ( ! wp_verify_nonce($_POST['triage_nonce'], 'triage_action') ) { return; }",
            "  update_option('triage_test_option', $_POST['value']);",
            "}",
        ]
    )
    record = build_slice(_candidate(), source=source, source_file="handlers.php")
    nonce = record["guard_verdict"]["nonce"]
    assert nonce["mints"] and nonce["mints"][0]["function"] == "wp_nonce_field"
    assert nonce["verifies"] and nonce["verifies"][0]["function"] == "wp_verify_nonce"
    assert nonce["mints"][0]["line"] == 3
    assert nonce["verifies"][0]["line"] == 6


def test_label_reason_propagates_as_suggestion_not_verdict_to_cluster() -> None:
    first = build_slice(_candidate("cand-a"), source=SOURCE, source_file="a.php")
    second = build_slice(_candidate("cand-b"), source=SOURCE, source_file="b.php")
    assert cluster_key(first) == cluster_key(second)
    label = capture_label(
        "cand-a", disposition="false_positive", reason="guard_dominates",
        human_minutes=1.5, labeller="reviewer",
    )
    validate_human_label(label)
    suggestion = suggest_cluster_label(second, [first, second], {"cand-a": label})
    assert suggestion is not None
    assert suggestion["propagation"] == "suggestion_only"
    assert suggestion["requires_human_confirmation"] is True
    assert suggestion["suggested_disposition"] == "false_positive"
    assert suggestion["source_candidate_id"] == "cand-a"


def test_active_selector_prefers_uncertain_candidates_and_skips_labelled() -> None:
    unsure = build_slice(_candidate("cand-unsure", line=2), source=SOURCE, source_file="a.php")
    sure = build_slice(
        {**_candidate("cand-sure", line=9), "auth_context": "anonymous",
         "payout_estimate": 100, "dedupe_verdict": "clear"},
        source=SOURCE, source_file="a.php",
    )
    selected = select_active_slices([sure, unsure], limit=5)
    assert selected[0]["candidate_id"] == "cand-unsure"
    after_label = select_active_slices([sure, unsure], labelled_ids={"cand-unsure"}, limit=5)
    assert after_label[0]["candidate_id"] == "cand-sure"


def test_slice_is_deterministic_and_validation_rejects_malformed() -> None:
    first = build_slice(_candidate(), source=SOURCE, source_file="handlers.php")
    second = build_slice(_candidate(), source=SOURCE, source_file="handlers.php")
    assert first == second
    try:
        validate_triage_slice({"schema_version": "1.0.0"})
    except ValueError as exc:
        assert "missing fields" in str(exc)
    else:
        raise AssertionError("malformed triage slice accepted")
    try:
        capture_label("c", disposition="nope", reason="x", human_minutes=1, labeller="r")
    except ValueError as exc:
        assert "invalid disposition" in str(exc)
    else:
        raise AssertionError("invalid disposition accepted")


def test_feature_flag_defaults_off(monkeypatch) -> None:
    monkeypatch.delenv(FLAG_ENV, raising=False)
    assert feature_enabled() is False
    monkeypatch.setenv(FLAG_ENV, "1")
    assert feature_enabled() is True


def test_internal_constant_paths_and_plugin_option_expressions_are_low_priority() -> None:
    source = (
        "<?php\n"
        "function f() {\n"
        "  $x = file_get_contents( ABSPATH . 'wp-config.php' );\n"
        "  update_option( $this->plugin_name . '_cache', 1 );\n"
        "}\n"
    )
    path_slice = build_slice(
        {"candidate_id": "c-path", "file_path": "x.php", "line_start": 3,
         "sink_type": "file_get_contents( ABSPATH . 'wp-config.php' )", "vulnerability_type": "FILE_READ"},
        source=source, source_file="x.php",
    )
    option_slice = build_slice(
        {"candidate_id": "c-opt", "file_path": "x.php", "line_start": 4,
         "sink_type": "update_option( $this->plugin_name . '_cache', 1 )", "vulnerability_type": "OPTIONS_UPDATE"},
        source=source, source_file="x.php",
    )
    assert "internal_constant_file_path" in path_slice["sink_evidence"]["validity_flags"]
    assert path_slice["sink_evidence"]["triage_priority"] == "low"
    assert "option_key_internal_expression" in option_slice["sink_evidence"]["validity_flags"]
    assert option_slice["sink_evidence"]["triage_priority"] == "low"
