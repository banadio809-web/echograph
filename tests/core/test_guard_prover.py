"""Tests for Plan 05: guard-dominance and ineffective-guard prover."""

from __future__ import annotations

from cog4_gates.guard_prover import (
    feature_enabled,
    prove_guard_dominance,
    validate_proof_record,
)


def _prove(source: str, sink_line: int, candidate_id: str = "cand-1") -> dict:
    return prove_guard_dominance(source, candidate_id=candidate_id, sink_line=sink_line, source_file="handler.php")


def test_negated_capability_terminator_dominates_sink() -> None:
    source = "\n".join(
        [
            "<?php",
            "function handler() {",
            "  if ( ! current_user_can('manage_options') ) {",
            "    return;",
            "  }",
            "  update_option('x', $_POST['v']);",
            "}",
        ]
    )
    proof = _prove(source, 6)
    validate_proof_record(proof)
    assert proof["verdict"] == "dominating_guard"
    assert proof["decision"] == "kill"
    assert proof["dominating_guards"][0]["capability"] == "manage_options"


def test_ignored_capability_return_does_not_dominate() -> None:
    source = "<?php\ncurrent_user_can('manage_options');\nupdate_option('x', $_POST['v']);"
    proof = _prove(source, 3)
    assert proof["verdict"] == "no_dominating_guard"
    assert proof["decision"] == "keep"
    assert "ignored_return" in proof["ineffective_guards"][0]["reason"]


def test_ignored_nonce_verify_does_not_kill_but_check_admin_referer_terminates() -> None:
    ignored = "<?php\nwp_verify_nonce($_POST['n'], 'a');\nupdate_option('x', $_POST['v']);"
    proof_ignored = _prove(ignored, 3)
    assert proof_ignored["verdict"] == "no_dominating_guard"

    terminating = "<?php\ncheck_admin_referer('a');\nupdate_option('x', $_POST['v']);"
    proof_terminating = _prove(terminating, 3)
    assert proof_terminating["verdict"] == "dominating_guard"


def test_conditional_nonce_call_does_not_dominate_sink() -> None:
    source = "\n".join([
        "<?php",
        "function handler() {",
        "  if ( isset($_POST['nonce']) ) {",
        "    check_ajax_referer('save', 'nonce');",
        "  }",
        "  update_option('x', $_POST['value']);",
        "}",
    ])
    proof = _prove(source, 6)
    assert proof["verdict"] == "no_dominating_guard"
    assert proof["ineffective_guards"][0]["reason"] == "conditional_nonce_check"


def test_conditional_nonce_call_dominates_sink_in_same_branch() -> None:
    source = "\n".join([
        "<?php",
        "function handler() {",
        "  if ( isset($_POST['nonce']) ) {",
        "    check_ajax_referer('save', 'nonce');",
        "    update_option('x', $_POST['value']);",
        "  }",
        "}",
    ])
    proof = _prove(source, 5)
    assert proof["verdict"] == "dominating_guard"


def test_guard_after_sink_and_dead_branch_do_not_kill() -> None:
    after = "<?php\nupdate_option('x', $_POST['v']);\nif (!current_user_can('manage_options')) { return; }"
    proof_after = _prove(after, 2)
    assert proof_after["verdict"] == "no_dominating_guard"
    assert proof_after["ineffective_guards"][0]["reason"] == "after_sink"

    dead = "\n".join(
        [
            "<?php",
            "if (false) {",
            "  if (!current_user_can('manage_options')) { return; }",
            "}",
            "update_option('x', $_POST['v']);",
        ]
    )
    proof_dead = _prove(dead, 5)
    assert proof_dead["verdict"] == "no_dominating_guard"
    assert proof_dead["ineffective_guards"][0]["reason"] == "dead_branch"


def test_compound_condition_solves_capability_correctly() -> None:
    guarded = "\n".join(
        [
            "<?php",
            "if ( empty($_POST['x']) || !current_user_can('manage_options') ) {",
            "  return;",
            "}",
            "update_option('x', $_POST['x']);",
        ]
    )
    assert _prove(guarded, 5)["verdict"] == "dominating_guard"

    wrong_polarity = "\n".join(
        [
            "<?php",
            "if ( current_user_can('manage_options') || empty($_POST['x']) ) {",
            "  return;",
            "}",
            "update_option('x', $_POST['x']);",
        ]
    )
    assert _prove(wrong_polarity, 5)["verdict"] == "no_dominating_guard"


def test_positive_guarded_branch_containing_sink_dominates() -> None:
    source = "\n".join(
        [
            "<?php",
            "if ( current_user_can('manage_options') ) {",
            "  update_option('x', $_POST['v']);",
            "}",
        ]
    )
    proof = _prove(source, 3)
    assert proof["verdict"] == "dominating_guard"


def test_prover_is_deterministic_and_validation_rejects_malformed() -> None:
    source = "<?php\nif (!current_user_can('manage_options')) { return; }\nupdate_option('x', 1);"
    first = _prove(source, 3)
    second = _prove(source, 3)
    assert first == second
    try:
        validate_proof_record({"schema_version": "1.0.0"})
    except ValueError as exc:
        assert "missing fields" in str(exc)
    else:
        raise AssertionError("malformed proof accepted")


def test_feature_flag_defaults_on(monkeypatch) -> None:
    # Default ON (kill-path prover); explicit opt-out via =0.
    from cog4_gates.guard_prover import FLAG_ENV

    monkeypatch.delenv(FLAG_ENV, raising=False)
    assert feature_enabled() is True
    monkeypatch.setenv(FLAG_ENV, "0")
    assert feature_enabled() is False
    monkeypatch.setenv(FLAG_ENV, "1")
    assert feature_enabled() is True


def test_guard_in_unrelated_earlier_function_does_not_dominate() -> None:
    source = "\n".join(
        [
            "<?php",
            "function other() {",
            "  if (!current_user_can('manage_options')) { return; }",
            "}",
            "function real_handler() {",
            "  update_option('x', $_POST['v']);",
            "}",
        ]
    )
    proof = _prove(source, 6)
    assert proof["verdict"] == "no_dominating_guard"


def test_multiline_compound_condition_dominates_sink_inside_branch() -> None:
    source = "\n".join(
        [
            "<?php",
            "function handler() {",
            "  if (",
            "    current_user_can('manage_options') &&",
            "    isset($_POST['x']) &&",
            "    wp_verify_nonce($_POST['n'], 'action')",
            "  ) {",
            "    update_option('x', $_POST['x']);",
            "  }",
            "}",
        ]
    )
    proof = _prove(source, 8)
    assert proof["verdict"] == "dominating_guard"
    assert proof["decision"] == "kill"
