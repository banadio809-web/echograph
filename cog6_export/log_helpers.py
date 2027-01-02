"""Cog 6 & npm_leg helpers implementing wp-audit-harness Improvement Log items #84-86, #88, #91, #101.

Pure Python 3.11+ stdlib; strictly defensive export and prioritization utilities.
"""

from __future__ import annotations

import math
import re
from typing import Any

_CLASS_PRIORITY_WEIGHTS: dict[str, float] = {
    "rce": 10.0,
    "exec": 9.5,
    "command_injection": 9.5,
    "privilege_escalation": 9.5,
    "priv_esc": 9.5,
    "arbitrary_file_upload": 9.2,
    "arbitrary_file_deletion": 9.0,
    "arbitrary_file_read": 8.8,
    "auth_bypass": 9.4,
    "arbitrary_options_update": 8.6,
    "unserialize": 8.5,
    "sql_injection": 8.4,
    "sqli": 8.4,
    "local_file_inclusion": 8.0,
    "lfi": 8.0,
    "ssrf": 7.6,
    "idor": 7.4,
    "stored_xss": 6.8,
    "reflected_xss": 6.2,
    "xss": 6.2,
    "csrf": 5.5,
    "info_disclosure": 5.0,
}

_ROLE_MULTIPLIERS: dict[str, float] = {
    "unauthenticated": 1.0,
    "unauth": 1.0,
    "subscriber": 0.9,
    "customer": 0.9,
    "contributor": 0.75,
    "author": 0.6,
    "editor": 0.45,
    "administrator": 0.2,
    "admin": 0.2,
}


def compute_composite_priority(
    class_id: str,
    *,
    role: str = "unauthenticated",
    active_installs: int = 0,
    cvss: float | None = None,
) -> float:
    """Compute Patchstack-style composite priority score (0-100) alongside raw CVSS (Item #88)."""
    base = float(cvss) if cvss is not None else _CLASS_PRIORITY_WEIGHTS.get(class_id.lower(), 5.0)
    role_mult = _ROLE_MULTIPLIERS.get(role.lower().strip(), 0.7)
    install_factor = min(1.0, math.log10(max(10, active_installs)) / 6.0)
    score = (base * 10.0) * role_mult * (0.5 + 0.5 * install_factor)
    return round(min(100.0, max(0.0, score)), 2)


def enrich_sarif_result_rank(result: dict[str, Any], *, security_severity: float) -> dict[str, Any]:
    """Attach SARIF 2.1.0 `rank` and `properties.security-severity` fields (Items #84, #101)."""
    out = dict(result)
    clamped = round(min(10.0, max(0.0, float(security_severity))), 1)
    out["rank"] = round(clamped * 10.0, 1)
    props = dict(out.get("properties") or {})
    props["security-severity"] = f"{clamped:.1f}"
    out["properties"] = props
    return out


def consolidate_duplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate findings by (plugin_slug, vuln_class, root_cause_fn) keeping highest score (Item #85)."""
    by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for f in findings:
        key = (
            str(f.get("plugin_slug") or "").lower(),
            str(f.get("vuln_class") or f.get("class_id") or "").lower(),
            str(f.get("root_cause_fn") or f.get("file_path") or "").lower(),
        )
        prev = by_key.get(key)
        if prev is None or float(f.get("priority_score", 0.0)) > float(prev.get("priority_score", 0.0)):
            by_key[key] = f
    return sorted(by_key.values(), key=lambda x: (-float(x.get("priority_score", 0.0)), str(x.get("plugin_slug", ""))))


def _packet_to_flat(packet: dict[str, Any]) -> dict[str, Any]:
    """Adapt a disclosure packet dict to the flat gate schema."""
    fields = packet.get("form_fields") if isinstance(packet.get("form_fields"), dict) else {}
    return {
        "plugin_slug": packet.get("software_slug") or fields.get("software_slug"),
        "version": packet.get("affected_version") or fields.get("affected_versions"),
        "vuln_class": packet.get("vulnerability_type") or fields.get("vulnerability_type") or packet.get("vuln_class") or (packet.get("fields") or {}).get("vuln_class") if isinstance(packet.get("fields"), dict) else (packet.get("vulnerability_type") or fields.get("vulnerability_type")),
        "file_path": (packet.get("code_references") or [None])[0] if packet.get("code_references") else (fields.get("code_reference") or packet.get("file_path") or ""),
        "remediation": fields.get("remediation") or packet.get("remediation") or "",
        "dedupe_status": packet.get("dedupe_verdict"),
    }


def check_packet_quality_gate(packet: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verify minimum required fields before disclosure-packet export (Item #86).

    Accepts both the flat finding schema (plugin_slug/vuln_class/
    file_path/remediation/dedupe_status) and the disclosure-packet schema
    (software_slug/software_version/form_fields...), adapting packet keys.
    """
    is_packet = bool(packet.get("program") and ("form_fields" in packet or packet.get("vulnerability_description") or packet.get("software_slug")))
    if is_packet:
        packet = _packet_to_flat(packet)
    required = ("plugin_slug", "version", "vuln_class", "file_path", "remediation")
    missing = [k for k in required if not str(packet.get(k) or "").strip()]
    if not str(packet.get("dedupe_status") or "").strip():
        missing.append("dedupe_status")
    # A disclosure packet is never quality-ready on slug/version alone: the
    # packet gate (lab confirmation + human PoC/URLs, see packets.packet_ready)
    # is a hard precondition, and fabricated placeholder text does not count.
    return (len(missing) == 0, missing)


def submission_ready(packet: dict[str, Any]) -> bool:
    """Single source of truth for submission readiness.

    Requires the shallow quality gate AND packets' ``packet_ready`` (lab
    confirmation + human-supplied PoC and required answers present) AND a
    non-mock triage mode. The quality gate alone must never claim readiness.
    """
    _ok, _missing = check_packet_quality_gate(packet)
    if not _ok:
        return False
    if packet.get("packet_ready") is not True:
        return False
    return str(packet.get("triage_mode", "") or "").lower() != "mock"


_JS_FETCH_RE = re.compile(r"""(?:wp-json/[^'"`\s]+|admin-ajax\.php[^'"`\s]*|action['"]?\s*[:=]\s*['"]([a-zA-Z0-9_-]+)['"])""")


def cross_link_js_to_php_endpoints(
    js_sources: dict[str, str],
    php_endpoints: set[str],
) -> list[dict[str, str]]:
    """Cross-link npm_leg JS calls to PHP REST/AJAX endpoints (Item #91)."""
    links: list[dict[str, str]] = []
    norm_eps = {ep.lower().strip("/") for ep in php_endpoints}
    for js_file, content in js_sources.items():
        for m in _JS_FETCH_RE.finditer(content):
            token = (m.group(1) or m.group(0)).lower().strip("/")
            for ep in sorted(norm_eps):
                if ep and (ep in token or token in ep):
                    links.append({"js_file": js_file, "js_ref": m.group(0), "php_endpoint": ep})
                    break
    return links


__all__ = [
    "check_packet_quality_gate",
    "submission_ready",
    "compute_composite_priority",
    "consolidate_duplicate_findings",
    "cross_link_js_to_php_endpoints",
    "enrich_sarif_result_rank",
]
