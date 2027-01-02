"""WordPress-specific semantic evidence shared by gates and reporting."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from threading import Lock
from typing import Any
from policies.constants import ENHANCED_SANITIZERS_BY_CLASS as ENHANCED_SANITIZERS_BY_CLASS

BLOCKLIST_AS_KILLING = False
DANGEROUS_KEY_SUFFIXES = frozenset(
    {
        "_capabilities", "_user_level", "capabilities", "user_level",
        "_session_tokens", "session_tokens", "_user_activation_key", "user_activation_key",
    }
)
SAFE_OPTION_NAMES = frozenset(
    {
        "_site_transient_timeout", "_transient_timeout", "cron", "rewrite_rules",
        "active_plugins", "recently_edited", "auto_update_plugins", "sidebars_widgets",
        "widget_text", "widget_block", "widget_custom_html", "stylesheet",
        "template", "current_theme", "permalink_structure", "home", "siteurl",
        "blogname", "blogdescription", "date_format", "time_format", "timezone_string",
        "start_of_week", "WPLANG", "admin_email", "users_can_register", "default_role",
        "show_on_front", "page_on_front", "page_for_posts", "posts_per_page",
        "default_ping_status", "default_comment_status", "comment_moderation",
        "moderation_keys", "thumbnail_size_w", "thumbnail_size_h", "medium_size_w",
        "medium_size_h", "large_size_w", "large_size_h", "settings_to_save",
        "debloat_toggles",
    }
)
HIGH_RISK_KEY_PATTERNS = frozenset(
    {
        "role", "capabilities", "wp_capabilities", "user_level", "administrator", "editor",
        "session_tokens", "user_activation_key",
    }
)

SHORTCODE_SINK_CLASS = "shortcode_execution"
SHORTCODE_PATTERNS = (
    re.compile(r"\bdo_shortcode\s*\(", re.IGNORECASE),
    re.compile(r"\bapply_shortcodes\s*\(", re.IGNORECASE),
)
WP_REDIRECT_EVIDENCE = {
    "request_derived_wp_redirect": "candidate",
    "wp_safe_redirect_validated": "killed",
    "esc_url_alone": "insufficient",
}
EXTRACT_PATTERN = re.compile(r"\bextract\s*\(", re.IGNORECASE)
PARSE_STR_NO_ARRAY = re.compile(r"\bparse_str\s*\(\s*[^,()]+\s*\)", re.IGNORECASE)
PARSE_STR_TWO_ARG = re.compile(r"\bparse_str\s*\(\s*[^,()]+\s*,\s*\$[A-Za-z_]\w*\s*\)", re.IGNORECASE)
DANGEROUS_XML_FLAGS = frozenset(
    {"LIBXML_NOENT", "LIBXML_DTDLOAD", "LIBXML_DTDATTR", "LIBXML_DTDVALID"}
)
SAFE_XML_FLAGS = frozenset({"LIBXML_NONET", "LIBXML_COMPACT", "LIBXML_NOBLANKS"})

STORAGE_WRITERS = {
    "update_option": ("option_name", "option_value"),
    "update_site_option": ("option_name", "option_value"),
    "update_post_meta": ("meta_key", "meta_value"),
    "update_user_meta": ("meta_key", "meta_value"),
    "update_term_meta": ("meta_key", "meta_value"),
    "set_transient": ("transient_name", "transient_value"),
    "wp_insert_post": ("post_fields", "post_content"),
}
STORAGE_READERS = {
    "get_option": "option_name",
    "get_site_option": "option_name",
    "get_post_meta": "meta_key",
    "get_user_meta": "meta_key",
    "get_term_meta": "meta_key",
    "get_transient": "transient_name",
}
STORAGE_JOIN_KEYS = frozenset({"option_name", "meta_key", "term_key", "transient_name"})
PROVENANCE_TRACKING = {
    "entry_points": ("request", "rest", "ajax", "shortcode", "cron"),
    "capabilities": ("current_user_can", "permission_callback", "nonce"),
    "suspicious_patterns": ("request_to_storage_to_render", "request_to_storage_to_query"),
}
STORAGE_COMPLETE_WRITERS = {
    name: {"key": fields[0], "value": fields[1], "provenance": "request_or_internal"}
    for name, fields in STORAGE_WRITERS.items()
}
STORAGE_COMPLETE_READERS = {
    name: {"key": key, "provenance": "stored_value"}
    for name, key in STORAGE_READERS.items()
}
STORAGE_PROVENANCE_GRAPH = {
    "writers": STORAGE_COMPLETE_WRITERS,
    "readers": STORAGE_COMPLETE_READERS,
    "suspicious_patterns": PROVENANCE_TRACKING["suspicious_patterns"],
}

TYPE_EVIDENCE = {
    "definitely_int": "type is constrained to an integer",
    "getter_returns_object": "getter returns a typed object",
    "function_returns_false": "function has a false-only return contract",
    "argument_constrained": "argument is constrained by a declared type",
    "callback_known": "callback target is statically known",
}
# Single policy plane: evidence map lives in
# policies/echograph/pattern_policies.json (schema-validated at load).
SLASH_STATE_EVIDENCE = {
    "slashed": "request value is slashed by WordPress core",
    "unslashed_once": "plugin removed WordPress slashes once",
    "unslashed_by_storage_api": "WordPress storage API removed slashes",
    "unknown_slash_state": "slash state is unknown; treat as unslashed",
}
SLASH_STATE_TRACKING = {
    "request_received": "unknown_slash_state",
    "after_wordpress_slashing": "slashed",
    "after_plugin_optional_unslash": "unslashed_once",
    "after_storage_api": "unslashed_by_storage_api",
    "after_retrieval": "unknown_slash_state",
    "before_render": "unknown_slash_state",
}

WITNESS_CONFIDENCE_ADJUSTMENT = {
    "wpcs_agreement": 0.2,
    "wpcs_disagreement": -0.1,
    "wpcs_silence": 0.0,
    "plugin_check_agreement": 0.15,
    "plugin_check_disagreement": -0.05,
    "plugin_check_silence": 0.0,
}
SINK_CLASS_PROFILES = {
    "sql_injection": {"baseline_fp_rate": 0.15, "type_improvement": 0.05},
    "stored_xss": {"baseline_fp_rate": 0.20, "type_improvement": 0.08},
    "arbitrary_options_update": {"baseline_fp_rate": 0.25, "type_improvement": 0.12},
    "shortcode_execution": {"baseline_fp_rate": 0.10, "type_improvement": 0.05},
    # Default SSRF sink class (G10 / ssrf_gate): remote-fetch sinks are
    # high-FP -- most wp_remote_* calls use fixed/internal URLs or wp_safe_remote_*.
    "ssrf": {"baseline_fp_rate": 0.35, "type_improvement": 0.15},
    "blind_ssrf": {"baseline_fp_rate": 0.35, "type_improvement": 0.15},
}

# Default profile for sink classes with no explicit entry, so a new sink
# class never silently gets precision 0 / no FP prior.
DEFAULT_SINK_CLASS_PROFILE = {"baseline_fp_rate": 0.20, "type_improvement": 0.05}
AGENT_KILL_REQUIREMENTS = (
    "guard_cites_program_relation",
    "branch_makes_source_unreachable",
    "allowlist_lookup_constrains_key",
    "helper_returns_only_integer",
    "capability_check_applies_to_different_object",
    "sanitizer_clears_html_risk_not_shortcode",
    "cited_locations_exist",
    "claimed_relation_structurally_plausible",
)

_SINK_CLASS_STATS: dict[str, dict[str, float | int]] = {}
_STATS_LOCK = Lock()


def get_enhanced_evidence_type(sanitizer_name: str, vulnerability_type: str) -> str:
    """Return vulnerability-specific evidence without treating sanitization as universal."""
    sanitizer = sanitizer_name.lower().strip()
    vuln = vulnerability_type.lower().strip()
    direct = {
        "absint": {"sql": "absint_clears_sql", "numeric_id": "clears"},
        "sanitize_text_field": {"sql": "does_not_clear", "shortcode": "does_not_clear"},
        "esc_html": {"xss": "clears", "shortcode": "does_not_clear"},
        "esc_attr": {"xss": "clears", "shortcode": "does_not_clear"},
        "basename": {"path": "basename_partial_evidence"},
        "wp_safe_redirect": {"open_redirect_host": "clears"},
        "esc_url": {"open_redirect_host": "does_not_clear"},
        "sanitize_key": {"option_key": "option_key_evidence"},
    }
    return direct.get(sanitizer, {}).get(vuln, "unknown")


def get_type_evidence(evidence_type: str) -> str:
    return TYPE_EVIDENCE.get(evidence_type, "unknown")


def get_slash_state_evidence(state: str) -> str:
    return SLASH_STATE_EVIDENCE.get(state, SLASH_STATE_EVIDENCE["unknown_slash_state"])


def adjust_confidence(confidence: float, adjustment: float) -> float:
    if isinstance(adjustment, str):
        delta = WITNESS_CONFIDENCE_ADJUSTMENT.get(adjustment, 0.0)
    else:
        delta = float(adjustment)
    return max(0.0, min(1.0, float(confidence) + delta))


def adjust_confidence_with_witnesses(confidence: float, witnesses: list[str] | tuple[str, ...]) -> float:
    result = float(confidence)
    for witness in witnesses:
        result = adjust_confidence(result, WITNESS_CONFIDENCE_ADJUSTMENT.get(witness, 0.0))
    return result


def integrate_phpstan_evidence(confidence: float, evidence: str | Mapping[str, Any]) -> float:
    """Use PHPStan as corroboration, never as an authoritative verdict."""
    if isinstance(evidence, Mapping):
        status = str(evidence.get("status", "unknown")).lower()
    else:
        status = str(evidence).lower()
    if status in {"agreement", "agree", "corroborates"}:
        return adjust_confidence(confidence, 0.1)
    if status in {"disagreement", "disagrees", "contradicts"}:
        return adjust_confidence(confidence, -0.1)
    return adjust_confidence(confidence, 0.0)


def detect_second_order_flow(candidate_or_text: Any) -> bool:
    """Flag candidates containing both a storage write and later storage read."""
    if isinstance(candidate_or_text, str):
        text = candidate_or_text
    else:
        text = "\n".join(
            str(getattr(candidate_or_text, field, "") or "")
            for field in ("source_node", "sink_node", "snippet", "context")
        )
        text += "\n" + " ".join(str(v) for v in getattr(candidate_or_text, "intermediates", []))
    lower = text.lower()
    has_writer = any(re.search(rf"\b{re.escape(name)}\s*\(", lower) for name in STORAGE_WRITERS)
    has_reader = any(re.search(rf"\b{re.escape(name)}\s*\(", lower) for name in STORAGE_READERS)
    return has_writer and has_reader


def extract_state_flow_chains(text: str, file_path: str = "<memory>") -> list[dict[str, Any]]:
    """Return structured writer/reader pairs for stored-flow candidates."""
    from .state_flow import StateFlowIndex, extract_state_accesses

    index = StateFlowIndex(extract_state_accesses(file_path, text))
    return [flow.to_dict() for flow in index.flows()]


def update_sink_class_stats(
    sink_class: str,
    decision: str,
    *,
    is_false_positive: bool | None = None,
) -> dict[str, float | int]:
    """Record an outcome for precision tracking and return a defensive copy."""
    label = decision.lower()
    fp = is_false_positive if is_false_positive is not None else label in {"fp", "false_positive"}
    tp = label in {"tp", "true_positive"} or (is_false_positive is False)
    with _STATS_LOCK:
        stats = _SINK_CLASS_STATS.setdefault(
            sink_class,
            {"total_checks": 0, "fp_decisions": 0, "tp_decisions": 0, "fp_rate": 0.0},
        )
        stats["total_checks"] = int(stats["total_checks"]) + 1
        stats["fp_decisions"] = int(stats["fp_decisions"]) + int(bool(fp))
        stats["tp_decisions"] = int(stats["tp_decisions"]) + int(bool(tp))
        stats["fp_rate"] = int(stats["fp_decisions"]) / int(stats["total_checks"])
        return dict(stats)


def get_sink_class_precision(sink_class: str) -> dict[str, float | int]:
    with _STATS_LOCK:
        if sink_class in _SINK_CLASS_STATS:
            return dict(_SINK_CLASS_STATS[sink_class])
        # No observed stats yet: fall back to the sink-class profile prior
        # (explicit profile if present, else the default sink class) instead
        # of a misleading fp_rate=0.0 with no baseline.
        profile = SINK_CLASS_PROFILES.get(sink_class, DEFAULT_SINK_CLASS_PROFILE)
        return {"total_checks": 0, "fp_decisions": 0, "tp_decisions": 0,
                "fp_rate": float(profile.get("baseline_fp_rate", 0.0)),
                "baseline_fp_rate": float(profile.get("baseline_fp_rate", 0.0)),
                "type_improvement": float(profile.get("type_improvement", 0.0)),
                "profile_source": "sink_class_profile" if sink_class in SINK_CLASS_PROFILES else "default_sink_class"}


def fingerprint_evidence_summary(candidate: Any) -> dict[str, str]:
    """Extract stable guard/sanitizer evidence while omitting source locations."""
    if isinstance(candidate, Mapping):
        get = candidate.get
    else:
        def get(key, default=None):
            return getattr(candidate, key, default)
    metadata = get("metadata", {}) or {}
    if not isinstance(metadata, Mapping):
        metadata = {}
    return {
        "guard": str(metadata.get("guard_summary", get("guard_summary", "")) or ""),
        "sanitizer": str(metadata.get("sanitizer_summary", get("sanitizer_summary", "")) or ""),
        "missing_control": str(get("missing_control", "") or ""),
    }


def _strip_absolute_paths(text: str) -> str:
    text = re.sub(r"(?i)\b[A-Z]:\\(?:[^\\\s:'\"]+\\)*[^\\\s:'\"]+", "<path>", text)
    text = re.sub(r"(?<![\w.])/(?:[^/\s:'\"]+/)+[^/\s:'\"]+", "<path>", text)
    text = re.sub(r"(?i)(?:<path>|[^\s:]+\.(?:php|inc)):\d+", "<path>", text)
    return " ".join(text.split())


def semantic_fingerprint(
    rule_id_or_finding: Any = None,
    stripped_content: str | None = None,
    evidence_summary: Mapping[str, Any] | None = None,
    sink_class: str | None = None,
    *,
    rule_id: str | None = None,
) -> str:
    """Create a line- and absolute-path-independent semantic fingerprint."""
    if rule_id is not None:
        rule_id_or_finding = rule_id
    if rule_id_or_finding is None:
        raise TypeError("semantic_fingerprint requires a rule id or finding")
    if isinstance(rule_id_or_finding, str):
        rule_id = rule_id_or_finding
        content = stripped_content or ""
        evidence = dict(evidence_summary or {})
        sink = sink_class or ""
    else:
        finding = rule_id_or_finding
        rule_id = str(getattr(finding, "rule_id", "") or "")
        if not rule_id:
            cwe = getattr(finding, "cwe_candidate", "")
            rule_id = f"COG6/{cwe}" if cwe else "COG6/unknown"
        content = stripped_content if stripped_content is not None else str(getattr(finding, "code_slice", ""))
        evidence = dict(evidence_summary or fingerprint_evidence_summary(finding))
        sink = sink_class or str(getattr(finding, "sink_type", ""))
    payload = {
        "rule_id": rule_id,
        "content": _strip_absolute_paths(content),
        "evidence": evidence,
        "sink_class": sink,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def generate_sarif_finding(finding: Any, rule_id: str | None = None) -> dict[str, Any]:
    """Return the stable SARIF identity fields for a finding."""
    resolved_rule_id = rule_id or f"COG6/{getattr(finding, 'cwe_candidate', 'unknown')}"
    return {
        "ruleId": resolved_rule_id,
        "partialFingerprints": {
            "semantic/v1": semantic_fingerprint(
                resolved_rule_id,
                getattr(finding, "code_slice", ""),
                fingerprint_evidence_summary(finding),
                getattr(finding, "sink_type", ""),
            )
        },
    }


def detect_wordpress_sink_patterns(text: str) -> dict[str, bool]:
    """Detect defensive-review sink shapes that require context-sensitive gates."""
    return {
        SHORTCODE_SINK_CLASS: any(pattern.search(text) for pattern in SHORTCODE_PATTERNS),
        "wp_redirect": bool(re.search(r"\bwp_redirect\s*\(", text, re.IGNORECASE)),
        "wp_safe_redirect": bool(re.search(r"\bwp_safe_redirect\s*\(", text, re.IGNORECASE)),
        "extract": bool(EXTRACT_PATTERN.search(text)),
        "parse_str_legacy": bool(PARSE_STR_NO_ARRAY.search(text)),
        "parse_str_two_argument": bool(PARSE_STR_TWO_ARG.search(text)),
        "dangerous_xml_flags": any(re.search(rf"\b{flag}\b", text) for flag in DANGEROUS_XML_FLAGS),
        "safe_xml_flags": any(re.search(rf"\b{flag}\b", text) for flag in SAFE_XML_FLAGS),
    }


def validate_agent_kill_recommendation(
    recommendation: Mapping[str, Any],
    source_files: Mapping[str, str],
) -> bool:
    """Accept a kill only when all named program-relation citations are verifiable."""
    citations = recommendation.get("citations")
    if not isinstance(citations, Mapping):
        return False
    for requirement in AGENT_KILL_REQUIREMENTS:
        citation = citations.get(requirement)
        if not isinstance(citation, Mapping):
            return False
        file_name = str(citation.get("file", ""))
        line = citation.get("line")
        snippet = str(citation.get("snippet", citation.get("verbatim", "")))
        if not file_name or type(line) is not int or line < 1 or not snippet.strip():
            return False
        source = source_files.get(file_name)
        if source is None:
            return False
        lines = source.splitlines()
        if line > len(lines) or snippet.strip() not in lines[line - 1]:
            return False
        relation = str(citation.get("relation", ""))
        if not relation or not re.search(
            r"\b(?:if|unless|return|throw|allowlist|integer|capability|sanitize|source|guard|branch|helper)\b",
            relation,
            re.IGNORECASE,
        ):
            return False
    return True