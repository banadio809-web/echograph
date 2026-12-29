"""Tests for Plan 14: second-order state-flow and read-context mismatch."""

from __future__ import annotations

from cog3_graph.state_flow import (
    feature_enabled,
    find_state_flow_candidates,
    make_read,
    make_write,
    validate_state_flow_record,
)


def _candidate(candidates: list[dict]) -> dict:
    return candidates[0]


def test_subscriber_meta_write_rendered_unescaped_to_admin_is_stored_xss_candidate() -> None:
    write = make_write(
        container="user_meta", key="profile_bio", actor="subscriber",
        source="$_POST['bio']", sanitizers=[], file="profile.php", line=10,
    )
    read = make_read(
        container="user_meta", key="profile_bio", actor="administrator",
        context="html", escaping=None, file="admin-users.php", line=42,
    )
    cand = _candidate(find_state_flow_candidates([write], [read]))
    assert cand["boundary_crossing"] is True
    assert cand["verdict"] == "candidate"
    assert cand["impact_class"] == "stored_xss"


def test_store_escaped_on_read_kills_xss_but_survives_sql_context() -> None:
    write = make_write(container="user_meta", key="profile_bio", actor="subscriber")
    html_read = make_read(
        container="user_meta", key="profile_bio", actor="administrator",
        context="html", escaping="esc_html",
    )
    sql_read = make_read(
        container="user_meta", key="profile_bio", actor="administrator",
        context="sql", escaping="esc_html",
    )
    xss = _candidate(find_state_flow_candidates([write], [html_read]))
    sql = _candidate(find_state_flow_candidates([write], [sql_read]))
    assert xss["verdict"] == "killed"
    assert sql["verdict"] == "candidate"
    assert sql["impact_class"] == "stored_sqli"


def test_low_privilege_option_write_to_security_option_links_to_chain_candidate() -> None:
    write = make_write(container="option", key="users_can_register", actor="subscriber")
    read = make_read(
        container="option", key="users_can_register", actor="administrator",
        context="security_option",
    )
    cand = _candidate(find_state_flow_candidates([write], [read]))
    assert cand["verdict"] == "candidate"
    assert cand["impact_class"] == "privilege_escalation"
    assert cand["chain_eligible"] is True


def test_admin_writer_to_admin_reader_does_not_cross_boundary() -> None:
    write = make_write(container="option", key="siteurl", actor="administrator")
    read = make_read(
        container="option", key="siteurl", actor="administrator", context="security_option"
    )
    cand = _candidate(find_state_flow_candidates([write], [read]))
    assert cand["boundary_crossing"] is False
    assert cand["verdict"] == "no_boundary_crossing"


def test_state_flow_records_are_validated_and_deterministic() -> None:
    write = make_write(container="option", key="k", actor="subscriber")
    read = make_read(container="option", key="k", actor="administrator", context="html")
    first = find_state_flow_candidates([write], [read])
    second = find_state_flow_candidates([write], [read])
    assert first == second
    for record in [write, read, first[0]]:
        validate_state_flow_record(record)
    try:
        validate_state_flow_record({"record_type": "state_write"})
    except ValueError as exc:
        assert "missing fields" in str(exc)
    else:
        raise AssertionError("malformed state-flow record accepted")


def test_feature_flag_defaults_off(monkeypatch) -> None:
    from cog3_graph.state_flow import FLAG_ENV

    monkeypatch.delenv(FLAG_ENV, raising=False)
    assert feature_enabled() is False
    monkeypatch.setenv(FLAG_ENV, "1")
    assert feature_enabled() is True
