"""Advisory dual-program scope routing for Cog 6 packet drafts.

Wires the canonical ``cog6_export.scope_engine`` (Wordfence / Patchstack evaluation,
exclusivity router, submission ledger) into Cog 6 without changing packet
generation defaults: both drafts are still written when Cog 2 marks both
programs eligible, and the routing decision is recorded in the summary so a
human submits to exactly one program. When a ledger path is supplied, a
fingerprint locked to one program blocks packaging for the other.

Evidence discipline: fields Cog 6 does not actually know are passed as
unknown, never inherited from the scope models' optimistic defaults.
Explicit evidence can be supplied as a ``scope_evidence`` object in the
eligibility or manifest JSON, e.g.::

    {"scope_evidence": {
        "plugin": {"active_installs": 5000, "patchstack_mvdp": "no",
                   "last_updated_at": "2026-11-01"},
        "finding": {"cvss_score": 6.1, "xss_auto_execute": true,
                    "known_duplicate": "no"}}}
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

_ACTOR_MAP = {
    "unauthenticated": "unauthenticated",
    "subscriber": "subscriber",
    "customer": "customer",
    "contributor": "contributor",
    "author": "author",
    "editor": "editor",
    "administrator": "admin",
    "admin": "admin",
}

_VULN_CLASS_ALIASES = {
    "sql_injection": "sqli",
    "cross_site_scripting_reflected": "reflected_xss",
    "cross_site_scripting_stored": "stored_xss",
    "cross_site_scripting_dom": "dom_xss",
    "cross_site_request_forgery": "csrf",
    "insecure_direct_object_reference": "idor",
    "remote_code_execution": "rce",
    "authentication_bypass_to_admin": "auth_bypass_admin",
    "auth_bypass": "auth_bypass_admin",
    "privilege_escalation_to_admin": "privilege_escalation_admin",
    "priv_esc": "privilege_escalation_admin",
    "arbitrary_file_uploads": "arbitrary_file_upload",
    "priv_esc": "privilege_escalation",
    "auth_session": "auth_bypass_admin",
    "authentication_bypass": "auth_bypass_admin",
    "php_object_injection": "php_object_injection",
    "server_side_request_forgery": "ssrf",
    "local_file_inclusion": "lfi",
    "remote_file_inclusion": "rfi",
    "template_injection": "template_injection",
    "ssti": "ssti",
    "auth_bypass": "auth_bypass",
    "path_traversal": "path_traversal",
    "xxe": "xxe",
    "deserialization": "deserialization",
    "open_redirect": "open_redirect",
    "race_condition": "race_condition",
    "csv_injection": "csv_injection",
    "weak_crypto": "weak_crypto",
    "phar_deserialization": "phar_deserialization",
}

_XSS_KIND = {"reflected_xss": "reflected", "dom_xss": "dom", "stored_xss": "stored"}


def _actor(auth_context: str) -> str:
    return _ACTOR_MAP.get(str(auth_context).strip().lower(), "unknown")


def _vuln_class(finding: Any) -> str:
    raw = str(getattr(finding, "vulnerability_type", "") or "").strip().lower()
    normalized = raw.replace(" ", "_").replace("-", "_")
    return _VULN_CLASS_ALIASES.get(normalized, normalized or "unknown")


def _evidence(manifest: Any, eligibility: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    plugin_ev: dict[str, Any] = {}
    finding_ev: dict[str, Any] = {}
    for source in (manifest, eligibility):
        raw = getattr(source, "raw", None)
        if not isinstance(raw, dict):
            continue
        evidence = raw.get("scope_evidence")
        if isinstance(evidence, dict):
            if isinstance(evidence.get("plugin"), dict):
                plugin_ev.update(evidence["plugin"])
            if isinstance(evidence.get("finding"), dict):
                finding_ev.update(evidence["finding"])
    return plugin_ev, finding_ev


def evaluate_scope_routing(
    finding: Any,
    manifest: Any,
    eligibility: Any,
    *,
    wordfence_tier: str = "standard",
    wordfence_pending: int = 0,
    ledger_path: Path | str | None = None,
    wordfence_slowdown: bool | None = None,
    as_of: date | None = None,
) -> dict[str, Any]:
    """Evaluate Wordfence/Patchstack scope and route one survivor finding.

    Returns a JSON-serializable dict. ``blocked_programs`` is non-empty only
    when ``ledger_path`` is supplied and the finding fingerprint is locked
    to a different program.
    """
    try:
        from cog6_export.scope_engine import (
            Finding as ScopeFinding,
            Ledger,
            Plugin,
            Policy,
            Researcher,
            evaluate_patchstack,
            evaluate_wordfence,
            fingerprint,
            route,
        )
    except Exception as exc:  # scope engine not importable alongside cog6
        return {
            "status": "unavailable",
            "reason": f"scope engine not importable: {exc}",
            "blocked_programs": [],
        }

    plugin_ev, finding_ev = _evidence(manifest, eligibility)
    manifest_raw = getattr(manifest, "raw", {}) or {}

    plugin_dict: dict[str, Any] = {
        "slug": finding.plugin_slug,
        "active_installs": manifest_raw.get(
            "active_installs_live", manifest_raw.get("active_installs")
        ),
        "last_updated_at": manifest_raw.get("last_updated_at"),
    }
    plugin_dict.update(plugin_ev)
    plugin = Plugin.from_dict(plugin_dict)

    vuln_class = _vuln_class(finding)
    finding_dict: dict[str, Any] = {
        "vuln_class": vuln_class,
        "actor": _actor(finding.auth_context),
        "xss_kind": _XSS_KIND.get(vuln_class),
        # Unknown evidence stays unknown; do not inherit optimistic defaults.
        "default_config": None,
        "identifier_guessable": None,
        "demonstrated_impact": None,
        "working_exploit": None,
        "file_path_control": "unknown",
        "file_extension_control": "unknown",
        "known_duplicate": "unknown",
    }
    finding_dict.update(finding_ev)
    scope_finding = ScopeFinding.from_dict(finding_dict)

    if wordfence_slowdown is None:
        evaluation_date = as_of or datetime.now(timezone.utc).date()
        wordfence_slowdown = (
            date(2026, 12, 15) <= evaluation_date <= date(2027, 1, 15)
        )
    researcher = Researcher(
        wordfence_tier=wordfence_tier,
        wordfence_pending=wordfence_pending,
        wordfence_slowdown=wordfence_slowdown,
    )
    wf = evaluate_wordfence(scope_finding, plugin, researcher)
    ps = evaluate_patchstack(scope_finding, plugin)

    fp = fingerprint(
        finding.plugin_slug,
        finding.missing_control,
        finding.auth_context,
        finding.sink_type,
        finding.cwe_candidate,
    )
    ledger = Ledger(ledger_path) if ledger_path else None
    decision = route(
        wf,
        ps,
        plugin,
        scope_finding,
        Policy(wordfence_tier=wordfence_tier, wordfence_pending=wordfence_pending),
        ledger=ledger,
        fingerprint=fp,
    )

    blocked: list[str] = []
    if ledger is not None:
        for program in ("wordfence", "patchstack"):
            try:
                ledger.assert_can_package(fp, program)
            except ValueError:
                blocked.append(program)

    return {
        "status": "evaluated",
        "wordfence_window": (
            "slowdown" if wordfence_slowdown else "standard"
        ),
        "fingerprint": fp,
        "wordfence": wf.to_dict(),
        "patchstack": ps.to_dict(),
        "decision": decision.to_dict(),
        "blocked_programs": blocked,
    }
