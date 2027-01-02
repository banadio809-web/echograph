"""Strict JSON schemas and zero-dependency validator (auto-uses jsonschema if installed)."""

from __future__ import annotations

import re
from typing import Any

try:
    import jsonschema  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - fallback is exercised when optional dep absent
    jsonschema = None

VULN_CLASSES = (
    "sqli", "xss", "authz", "ssrf", "lfi", "obj_inj", "csrf",
    # Classes bridged from Cog 4 (normalized to lowercase by adapters):
    "file_upload", "file_read", "file_delete", "rce", "cmdi",
    "options_update", "missing_auth", "priv_esc", "idor", "auth_session", "unknown",
    "file_write", "stored_xss", "reflected_xss", "dom_xss", "info_disclosure",
    "session_fixation",
    # Cog-specific rule gaps (context-aware escaping, SQLi guards, auth bypass, template injection):
    "template_injection", "ssti", "auth_bypass", "path_traversal", "xxe",
    "deserialization", "open_redirect", "race_condition", "csv_injection",
    "weak_crypto", "phar_deserialization",
)
AUTH_CONTEXTS = (
    "anonymous", "nopriv", "unauth", "unauthenticated", "subscriber", "customer", "contributor",
    "author", "editor", "shop_manager", "admin", "administrator", "unknown",
)
PATH_STATUSES = ("OPEN", "SURVIVOR", "DISPROVED", "DEFERRED")
SYMBOL_ROLES = ("guard", "sanitizer", "sink", "nonce_only")

DISPROOF_CHECK_NAMES = (
    "upstream_hook_conditions",
    "strict_type_casts",
    "permission_callback_inheritance",
    "wp_invariants",
    "helper_stub_contract",
    "near_default_reachability",
)


class SchemaValidationError(ValueError):
    """Raised when a tool input or output payload violates its strict JSON schema."""


QUERY_SURFACE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["status", "limit", "offset"],
    "properties": {
        "vuln_class": {"type": "string", "enum": list(VULN_CLASSES)},
        "auth_context": {"type": "string", "enum": list(AUTH_CONTEXTS)},
        "status": {"type": "string", "enum": list(PATH_STATUSES)},
        "limit": {"type": "integer", "minimum": 1, "maximum": 50},
        "offset": {"type": "integer", "minimum": 0},
        "after_rank_score": {"type": "number"},
        "after_path_id": {"type": "string", "minLength": 1},
    },
}

SLICE_PATH_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["path_id", "context_lines"],
    "properties": {
        "path_id": {"type": "string", "pattern": r"^p_[a-f0-9]{4,}$"},
        "context_lines": {"type": "integer", "minimum": 2, "maximum": 40},
    },
}

EVIDENCE_LINE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["file", "line", "snippet"],
    "properties": {
        "file": {"type": "string", "minLength": 1},
        "line": {"type": "integer", "minimum": 1},
        "snippet": {"type": "string", "minLength": 1},
    },
}

REGISTER_SYMBOL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["fqname", "role", "evidence_line", "confidence"],
    "properties": {
        "fqname": {"type": "string", "minLength": 2},
        "role": {"type": "string", "enum": list(SYMBOL_ROLES)},
        "evidence_line": EVIDENCE_LINE_SCHEMA,
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
    },
}

CITATION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["file", "line", "verbatim"],
    "properties": {
        "file": {"type": "string", "minLength": 1},
        "line": {"type": "integer", "minimum": 1},
        "verbatim": {"type": "string", "minLength": 1},
    },
}

DISPROOF_CHECKS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": list(DISPROOF_CHECK_NAMES),
    "properties": {name: {"type": "string", "minLength": 2} for name in DISPROOF_CHECK_NAMES},
}

EMIT_FINDING_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "path_id",
        "verdict",
        "vuln_class",
        "auth_context",
        "confidence",
        "disproof_checks",
        "citations",
        "rationale",
    ],
    "properties": {
        "path_id": {"type": "string", "pattern": r"^p_[a-f0-9]{4,}$"},
        "verdict": {"type": "string", "enum": ["SURVIVOR"]},
        "vuln_class": {"type": "string", "enum": list(VULN_CLASSES)},
        "auth_context": {"type": "string", "enum": list(AUTH_CONTEXTS)},
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "disproof_checks": DISPROOF_CHECKS_SCHEMA,
        "hypothesis_id": {"type": "string"},
        "dynamic_verdict": {"type": "string", "enum": ["unknown", "confirmed", "refuted", "inconclusive"]},
        "lab_receipt": {},
        "poc_text": {"type": "string"},
        "poc_environment": {"type": "string"},
        "citations": {"type": "array", "minItems": 1, "items": CITATION_SCHEMA},
        "rationale": {"type": "string", "minLength": 10},
    },
}

EMIT_KILL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["path_id", "verdict", "disproof_check", "citation", "rationale"],
    "properties": {
        "path_id": {"type": "string", "pattern": r"^p_[a-f0-9]{4,}$"},
        "verdict": {"type": "string", "enum": ["DISPROVED"]},
        "disproof_check": {"type": "string", "enum": list(DISPROOF_CHECK_NAMES)},
        "citation": CITATION_SCHEMA,
        "rationale": {"type": "string", "minLength": 10},
    },
}

SURVIVOR_FINDING_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "plugin_slug",
        "plugin_version",
        "path_id",
        "source_hash",
        "entry_point",
        "sink_symbol",
        "vuln_class",
        "auth_context",
        "confidence",
        "disproof_checks",
        "verified_citations",
        "resolved_symbols",
        "rationale",
    ],
    "properties": {
        "schema_version": {"type": "string", "enum": ["1.0"]},
        "plugin_slug": {"type": "string", "minLength": 1},
        "plugin_version": {"type": "string", "minLength": 1},
        "path_id": {"type": "string", "pattern": r"^p_[a-f0-9]{4,}$"},
        "source_hash": {"type": "string", "minLength": 8},
        "entry_point": {"type": "string", "minLength": 1},
        "sink_symbol": {"type": "string", "minLength": 1},
        "vuln_class": {"type": "string", "enum": list(VULN_CLASSES)},
        "auth_context": {"type": "string", "enum": list(AUTH_CONTEXTS)},
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "disproof_checks": DISPROOF_CHECKS_SCHEMA,
        "hypothesis_id": {"type": "string"},
        "dynamic_verdict": {"type": "string", "enum": ["unknown", "confirmed", "refuted", "inconclusive"]},
        "lab_receipt": {},
        "poc_text": {"type": "string"},
        "poc_environment": {"type": "string"},
        "verified_citations": {"type": "array", "minItems": 1, "items": CITATION_SCHEMA},
        "resolved_symbols": {"type": "array", "items": {"type": "string"}},
        "rationale": {"type": "string", "minLength": 10},
    },
}


def _check_type(value: Any, expected: str, path: str) -> None:
    if expected == "object":
        if not isinstance(value, dict):
            raise SchemaValidationError(f"{path}: expected object, got {type(value).__name__}")
    elif expected == "array":
        if not isinstance(value, list):
            raise SchemaValidationError(f"{path}: expected array, got {type(value).__name__}")
    elif expected == "string":
        if not isinstance(value, str):
            raise SchemaValidationError(f"{path}: expected string, got {type(value).__name__}")
    elif expected == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise SchemaValidationError(f"{path}: expected integer, got {type(value).__name__}")
    elif expected == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise SchemaValidationError(f"{path}: expected number, got {type(value).__name__}")
    elif expected == "boolean":
        if not isinstance(value, bool):
            raise SchemaValidationError(f"{path}: expected boolean, got {type(value).__name__}")


def _validate_fallback(value: Any, schema: dict[str, Any], path: str = "$") -> None:
    expected_type = schema.get("type")
    if expected_type:
        _check_type(value, expected_type, path)

    if "enum" in schema and value not in schema["enum"]:
        raise SchemaValidationError(f"{path}: value {value!r} not in allowed enum {schema['enum']!r}")

    if expected_type == "string":
        if "minLength" in schema and len(value) < schema["minLength"]:
            raise SchemaValidationError(f"{path}: string length {len(value)} < minLength {schema['minLength']}")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            raise SchemaValidationError(f"{path}: string {value!r} does not match pattern {schema['pattern']!r}")

    if expected_type in ("integer", "number"):
        if "minimum" in schema and value < schema["minimum"]:
            raise SchemaValidationError(f"{path}: value {value} < minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            raise SchemaValidationError(f"{path}: value {value} > maximum {schema['maximum']}")

    if expected_type == "object":
        required = schema.get("required", [])
        for key in required:
            if key not in value:
                raise SchemaValidationError(f"{path}: missing required field '{key}'")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = set(value.keys()) - set(props.keys())
            if extra:
                raise SchemaValidationError(f"{path}: unexpected field(s): {sorted(extra)}")
        for key, sub_schema in props.items():
            if key in value:
                _validate_fallback(value[key], sub_schema, f"{path}.{key}")

    if expected_type == "array":
        if "minItems" in schema and len(value) < schema["minItems"]:
            raise SchemaValidationError(f"{path}: array length {len(value)} < minItems {schema['minItems']}")
        item_schema = schema.get("items")
        if item_schema is not None:
            for idx, item in enumerate(value):
                _validate_fallback(item, item_schema, f"{path}[{idx}]")


def validate_schema(data: Any, schema: dict[str, Any]) -> None:
    """Validate `data` against `schema` using `jsonschema` when installed, else stdlib fallback."""
    if jsonschema is not None:
        try:
            jsonschema.validate(instance=data, schema=schema)
            return
        except jsonschema.ValidationError as exc:
            raise SchemaValidationError(exc.message) from exc
    _validate_fallback(data, schema)
