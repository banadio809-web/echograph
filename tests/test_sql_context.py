"""Tests for Plan 13: SQL query-context solver."""

from __future__ import annotations

from cog4_gates.sql_context import (
    analyze_prepare,
    analyze_raw_query,
    feature_enabled,
    parse_template,
    validate_sql_context_record,
)


def _candidate(records: list[dict]) -> dict:
    return next(r for r in records if r["record_type"] == "sql_candidate")


def test_quoted_s_placeholder_misuse_is_flagged() -> None:
    records = analyze_prepare(
        "c1", query_template="SELECT * FROM wp_posts WHERE ID = '%s'", args=["1"]
    )
    candidate = _candidate(records)
    assert candidate["verdict"] == "candidate"
    assert candidate["reason_code"] == "quoted_placeholder_misuse"
    assert "quoted_value" in candidate["contexts"]


def test_i_identifier_placeholder_with_allowlist_kills_identifier_injection() -> None:
    records = analyze_prepare(
        "c2", query_template="SELECT * FROM %i WHERE id = %d",
        args=["wp_posts", "42"], allowlist=["wp_posts", "wp_users"],
    )
    candidate = _candidate(records)
    assert candidate["verdict"] == "killed"
    assert "identifier" in candidate["contexts"]


def test_order_by_from_request_without_allowlist_survives() -> None:
    records = analyze_raw_query(
        "c3", query_template="SELECT * FROM wp_posts ORDER BY $order",
        fragments=[{"source": "$_GET['order']", "context": "order_by"}],
    )
    candidate = _candidate(records)
    assert candidate["verdict"] == "candidate"
    assert "order_by" in candidate["contexts"]


def test_correct_prepare_with_d_and_used_return_kills() -> None:
    records = analyze_prepare(
        "c4", query_template="SELECT * FROM wp_posts WHERE id = %d", args=["42"], used_return=True
    )
    candidate = _candidate(records)
    assert candidate["verdict"] == "killed"
    assert candidate["prepare_evidence"]["used_return"] is True


def test_template_parser_detects_quoted_and_unquoted_placeholders() -> None:
    parts = parse_template("SELECT * FROM t WHERE id = '%s' AND n = %d AND %i = 1")
    assert [(p["placeholder_type"], p["quoted"], p["context"]) for p in parts] == [
        ("s", True, "quoted_value"),
        ("d", False, "numeric_value"),
        ("i", False, "identifier"),
    ]


def test_sql_context_records_are_deterministic_and_validated() -> None:
    first = analyze_prepare("c5", query_template="SELECT * FROM t WHERE id = %d", args=["1"])
    second = analyze_prepare("c5", query_template="SELECT * FROM t WHERE id = %d", args=["1"])
    assert first == second
    for record in first:
        validate_sql_context_record(record)
    try:
        validate_sql_context_record({"record_type": "sql_candidate"})
    except ValueError as exc:
        assert "missing fields" in str(exc)
    else:
        raise AssertionError("malformed SQL-context record accepted")


def test_feature_flag_defaults_off(monkeypatch) -> None:
    from cog4_gates.sql_context import FLAG_ENV

    monkeypatch.delenv(FLAG_ENV, raising=False)
    assert feature_enabled() is False
    monkeypatch.setenv(FLAG_ENV, "1")
    assert feature_enabled() is True
