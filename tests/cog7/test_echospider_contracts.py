"""Contract parity: shipped JSON contracts must match the live Python enums.

The Python cog7_seven.echospider module is the source of truth; the JSON
contracts in tools/echospider/contracts/ are mirrors for the Go daemon and
TS worker. This test fails if they drift again.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from cog7_seven.echospider import CUSTOM_ROLE_RE, EVENT_TYPES, STANDARD_ROLES

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "tools" / "echospider" / "contracts" / "event.schema.json"
LABELS = ROOT / "tools" / "echospider" / "contracts" / "labels.json"


def _schema():
    return json.loads(SCHEMA.read_text(encoding="utf-8"))


def test_event_types_match_python_enum():
    schema_types = set(_schema()["properties"]["event_type"]["enum"])
    assert schema_types == set(EVENT_TYPES)


def test_roles_match_python_enum():
    role_schema = _schema()["properties"]["role"]["anyOf"]
    enum_roles = set(role_schema[0]["enum"])
    assert enum_roles == set(STANDARD_ROLES)
    pattern = role_schema[1]["pattern"]
    assert re.compile(pattern).pattern == CUSTOM_ROLE_RE.pattern


def test_required_fields_match_python():
    from cog7_seven.echospider import REQUIRED_FIELDS
    assert set(_schema()["required"]) == set(REQUIRED_FIELDS)


def test_labels_minimum_actor_matches_roles():
    labels = json.loads(LABELS.read_text(encoding="utf-8"))
    assert set(labels["minimum_actor"]) == set(STANDARD_ROLES)


def test_schema_validates_representative_events():
    import jsonschema
    from cog7_seven.echospider import validate_event

    schema = _schema()
    base = {
        "schema_version": "1.0.0",
        "event_id": "0123456789abcdef01234567",
        "event_type": "nonce.observed",
        "plugin_slug": "fixture",
        "plugin_version": "1.0.0",
        "role": "shop_manager",
        "observed_at": "2026-12-29T00:00:00Z",
        "provenance": {"source": "browser_worker"},
        "data": {"name": "nonce", "value": "x"},
    }
    jsonschema.validate(base, schema)
    assert validate_event(base) == []

    custom = dict(base, role="custom:loyalty_manager")
    jsonschema.validate(custom, schema)
    assert validate_event(custom) == []

    blocked = dict(base, event_type="egress.blocked")
    jsonschema.validate(blocked, schema)
    assert validate_event(blocked) == []
