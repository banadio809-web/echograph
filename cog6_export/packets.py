"""Coordinated-disclosure packet builders (Wordfence & Patchstack).

Form fields follow the scope doc
(``work/scope-wordfence-patchstack-2026-12-19.md``) exactly:

Wordfence (form checked 2026-12-06, field list from 2026-12-11):
Type of Software / Software Name / Software Slug / Affected
Version(s) with ``<=`` / Description of Vulnerability / Vulnerability
Type (dropdown) / Impact Statement (one sentence, <=200 chars) /
Common Weakness (CWE) Type (searchable dropdown) / Authentication
Level Required / References to Affected Code (URLs only) / References
(URLs only) / Contributing Researchers / Proof of Concept (dropdown
php|python|javascript|url|html|other, then "show the poc" + "show
environment that it was exploited in") / Other Details
(CVE-from-another-CNA, reported-to-another-vendor, agreement
checkbox).  A video PoC is a researcher requirement recorded after a
lab CONFIRMED verdict; the form paste showed no Video Demonstration
or AI-use field, so both are carried as explicit placeholders in case
they appear later in the flow.

Patchstack (npm form exact fields 2026-12-19; WP form shares the
shape): vulnerability description, then Demonstrated security impact /
Documented usage and configuration / How to reproduce (complete PoC
in the textarea, markdown, <=50,000 chars; attachments alone not
accepted) / Additional information (optional, markdown, <=50,000
chars), OWASP 2021 vulnerability class dropdown A01-A10, evidence
attachments = one zip OR up to 5 separate files.

Packets are drafts for a human: ``auto_submit`` is always False,
``packet_ready`` is False until lab confirmation + human-filled PoC /
URLs / other-details are present, and internal notes render below a
DO-NOT-PASTE marker.  No exploit payload is generated here; PoC text
is a human-supplied field with a placeholder until lab confirmation.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from cog6_export.dedupe import DedupeResult, DedupeVerdict
from cog6_export.models import SurvivorFinding, WorkspaceManifest
from cog6_export.sarif_export import synthesize_remediation

WORDFENCE_IMPACT_MAX_CHARS = 200
PATCHSTACK_REPRO_MAX_CHARS = 50_000
PATCHSTACK_ADDITIONAL_MAX_CHARS = 50_000
EVIDENCE_ZIP_MAX_FILES = 5
DO_NOT_PASTE_MARKER = "----- DO-NOT-PASTE: internal notes below this line -----"

WORDFENCE_SOFTWARE_TYPES = ("WordPress Core", "WordPress Plugin", "WordPress Theme")
WORDFENCE_POC_TYPES = ("php", "python", "javascript", "url", "html", "other")
OWASP_2021_CLASSES = (
    "A01:2021 - Broken Access Control",
    "A02:2021 - Cryptographic Failures",
    "A03:2021 - Injection",
    "A04:2021 - Insecure Design",
    "A05:2021 - Security Misconfiguration",
    "A06:2021 - Vulnerable and Outdated Components",
    "A07:2021 - Identification and Authentication Failures",
    "A08:2021 - Software and Data Integrity Failures",
    "A09:2021 - Security Logging and Monitoring Failures",
    "A10:2021 - Server-Side Request Forgery (SSRF)",
)

OWASP_2021_MAP: dict[str, str] = {
    "CWE-89": "A03:2021 - Injection",
    "CWE-79": "A03:2021 - Injection",
    "CWE-862": "A01:2021 - Broken Access Control",
    "CWE-287": "A07:2021 - Identification and Authentication Failures",
    "CWE-352": "A01:2021 - Broken Access Control",
    "CWE-434": "A08:2021 - Software and Data Integrity Failures",
    "CWE-20": "A04:2021 - Insecure Design",
    "CWE-306": "A07:2021 - Identification and Authentication Failures",
    "CWE-22": "A01:2021 - Broken Access Control",
    "CWE-94": "A03:2021 - Injection",
    "CWE-78": "A03:2021 - Injection",
    "CWE-73": "A01:2021 - Broken Access Control",
    "CWE-611": "A05:2021 - Security Misconfiguration",
    "CWE-400": "A04:2021 - Insecure Design",
    "CWE-502": "A08:2021 - Software and Data Integrity Failures",
    "CWE-918": "A10:2021 - Server-Side Request Forgery (SSRF)",
    "CWE-601": "A01:2021 - Broken Access Control",
    "CWE-338": "A02:2021 - Cryptographic Failures",
    "CWE-621": "A07:2021 - Identification and Authentication Failures",
    "CWE-1236": "A03:2021 - Injection",
    "CWE-93": "A03:2021 - Injection",
    "CWE-532": "A09:2021 - Security Logging and Monitoring Failures",
    "CWE-327": "A02:2021 - Cryptographic Failures",
    "CWE-798": "A07:2021 - Identification and Authentication Failures",
    "CWE-778": "A09:2021 - Security Logging and Monitoring Failures",
    "CWE-98": "A03:2021 - Injection",
    "CWE-362": "A04:2021 - Insecure Design",
    "CWE-200": "A01:2021 - Broken Access Control",
    "CWE-522": "A07:2021 - Identification and Authentication Failures",
    "CWE-732": "A01:2021 - Broken Access Control",
}

PATCHSTACK_EVIDENCE_CHECKLIST: tuple[str, ...] = (
    "evidence-<slug>.zip (single evidence archive) OR up to 5 separate attachments",
    "01-remediation.diff (defensive patch diff for maintainer context)",
    "02-code-context.txt (exact file/line slices referenced in packet)",
    "03-local-lab-notes.md (isolated local WordPress/PHP versions and configuration)",
    "04-dedupe-log.json (timestamped read-only dedupe results and gap flags)",
    "05-verification-recording.mp4 (local lab confirmation recording, if recorded)",
)

_AUTH_LEVEL_LABELS = {
    "unknown": "Unknown (not stated in source record)",
    "unauth": "Unauthenticated",
    "unauthenticated": "Unauthenticated",
    "subscriber": "Subscriber",
    "customer": "Customer",
    "contributor": "Contributor",
    "author": "Author",
    "editor": "Editor",
    "shop_manager": "Shop Manager",
    "admin": "Administrator",
    "administrator": "Administrator",
}


class PacketValidationError(ValueError):
    """Raised when a coordinated-disclosure packet violates required field limits."""


def map_owasp_2021(cwe: str, fallback_sink: str = "") -> str:
    """Map a CWE identifier (or sink hint) to an OWASP 2021 A01-A10 category."""
    normalized = cwe.strip().upper()
    if normalized in OWASP_2021_MAP:
        return OWASP_2021_MAP[normalized]
    sink = fallback_sink.lower()
    if "ssrf" in sink:
        return "A10:2021 - Server-Side Request Forgery (SSRF)"
    if "sql" in sink or "xss" in sink or "inject" in sink:
        return "A03:2021 - Injection"
    if "crypto" in sink or "secret" in sink or "hash" in sink:
        return "A02:2021 - Cryptographic Failures"
    if "deserial" in sink or "upload" in sink:
        return "A08:2021 - Software and Data Integrity Failures"
    if "log" in sink:
        return "A09:2021 - Security Logging and Monitoring Failures"
    return "unmapped"


def auth_level_label(auth_context: str) -> str:
    return _AUTH_LEVEL_LABELS.get(str(auth_context).strip().lower(), str(auth_context).strip() or "Unknown (not stated in source record)")


def _auth_unknown(finding: SurvivorFinding) -> bool:
    return str(getattr(finding, "auth_context", "") or "").strip().lower() in {"", "unknown"}


def _cwe_unknown(finding: SurvivorFinding) -> bool:
    return str(getattr(finding, "cwe_candidate", "") or "").strip().lower() in {"", "unknown", "unmapped", "none"}


def _reachable_by_clause(finding: SurvivorFinding) -> str:
    """Reachability wording that never upgrades missing evidence to unauthenticated."""
    if _auth_unknown(finding):
        return "reachable by an attacker whose authentication level is unknown (auth context not stated in the source record)"
    if str(getattr(finding, "verdict", "unknown") or "unknown").strip().lower() not in {"confirmed", "high_risk"}:
        return f"potentially reachable by {auth_level_label(finding.auth_context)} callers (reachability not confirmed in the source record)"
    return f"reachable by {auth_level_label(finding.auth_context)} attackers"


def _default_impact_statement(finding: SurvivorFinding) -> str:
    if finding.impact_summary.strip():
        return finding.impact_summary.strip()
    return (
        f"Missing {finding.missing_control} allows {auth_level_label(finding.auth_context)} "
        f"callers to reach {finding.sink_type} in {finding.display_name} <= {finding.version}."
    )  # honest only when auth known; callers add an unknown-auth missing entry separately


def _ensure_single_sentence_limit(text: str, max_chars: int, field_name: str) -> str:
    cleaned = " ".join(text.split())
    if len(cleaned) > max_chars:
        raise PacketValidationError(
            f"{field_name} exceeds {max_chars} chars ({len(cleaned)} chars): shorten before export."
        )
    if not cleaned:
        raise PacketValidationError(f"{field_name} must not be empty.")
    return cleaned


def _is_http_url(value: str) -> bool:
    return bool(re.match(r"^https?://[^\s/]+", str(value).strip()))


def _require_dedupe_clear(finding: SurvivorFinding, dedupe: DedupeResult, program: str) -> None:
    if dedupe.verdict != DedupeVerdict.CLEAR or dedupe.stamp == "DO-NOT-SUBMIT":
        raise PacketValidationError(
            f"Cannot build {program} packet for {finding.finding_id}: "
            f"dedupe verdict is {dedupe.verdict.value} (stamp={dedupe.stamp or 'none'}). "
            "UNKNOWN/duplicate dedupe never produces a packet (fail-closed)."
        )


def _code_reference_urls(
    finding: SurvivorFinding, manifest: WorkspaceManifest,
    extra: list[str] | None,
) -> tuple[list[str], list[str]]:
    """(url_refs, missing) -- form requires URLs; local:// never passes."""
    refs: list[str] = []
    candidate = manifest.permalink_for(finding.file_path, finding.line_start, finding.line_end)
    if _is_http_url(candidate):
        refs.append(candidate)
    for url in extra or []:
        if not _is_http_url(url):
            raise PacketValidationError(f"code reference is not a URL: {url!r}")
        if url not in refs:
            refs.append(url)
    missing = [] if refs else [
        "references_to_affected_code: no http(s) URL available "
        "(manifest has no repo_url); supply the affected-code URL before filing"
    ]
    return refs, missing


class WordfencePacketBuilder:
    """Builds exact-form-field Wordfence JSON + Markdown drafts."""

    def build(
        self,
        finding: SurvivorFinding,
        manifest: WorkspaceManifest,
        dedupe: DedupeResult,
        *,
        impact_statement: str | None = None,
        local_lab_verified: bool = False,
        software_type: str = "WordPress Plugin",
        description: str | None = None,
        code_reference_urls: list[str] | None = None,
        references: list[str] | None = None,
        contributing_researchers: list[str] | None = None,
        poc_type: str = "other",
        poc_text: str | None = None,
        poc_environment: str | None = None,
        cve_from_another_cna: bool | None = None,
        reported_to_another_vendor: bool | None = None,
        agreement_accepted: bool = False,
        video_poc_recorded: bool = False,
    ) -> dict[str, Any]:
        _require_dedupe_clear(finding, dedupe, "Wordfence")
        if software_type not in WORDFENCE_SOFTWARE_TYPES:
            raise PacketValidationError(
                f"type_of_software must be one of {WORDFENCE_SOFTWARE_TYPES}, got {software_type!r}")
        if poc_type not in WORDFENCE_POC_TYPES:
            raise PacketValidationError(
                f"proof_of_concept type must be one of {WORDFENCE_POC_TYPES}, got {poc_type!r}")
        for url in references or []:
            if not _is_http_url(url):
                raise PacketValidationError(f"reference is not a URL: {url!r}")

        raw_impact = impact_statement if impact_statement is not None else _default_impact_statement(finding)
        impact = _ensure_single_sentence_limit(raw_impact, WORDFENCE_IMPACT_MAX_CHARS, "impact_statement")
        affected_version = finding.version if finding.version.startswith("<=") else f"<= {finding.version}"
        code_refs, missing = _code_reference_urls(finding, manifest, code_reference_urls)
        desc = description or (
            f"{finding.display_name} <= {finding.version} is missing "
            f"{finding.missing_control} on the {finding.sink_type} path "
            f"({finding.file_path}:{finding.line_start}-{finding.line_end}), "
            f"{_reachable_by_clause(finding)}. "
            f"{finding.reachability_rationale}".strip()
        )
        if _auth_unknown(finding):
            missing.append("authentication_level_required: auth context unknown (not stated in source record); do not file as Unauthenticated")
        if _cwe_unknown(finding):
            missing.append("common_weakness_cwe_type: CWE unknown (not stated in source record)")
        if not local_lab_verified:
            missing.append("local lab confirmation (CONFIRMED verdict) before filing")
        if not poc_text:
            missing.append("proof_of_concept.show_the_poc (human-supplied after lab confirmation)")
        if not poc_environment:
            missing.append("proof_of_concept.show_environment (lab WP/PHP/plugin versions)")
        if cve_from_another_cna is None:
            missing.append("other_details.cve_from_another_cna (answer required)")
        if reported_to_another_vendor is None:
            missing.append("other_details.reported_to_another_vendor (answer required)")
        if not agreement_accepted:
            missing.append("other_details.agreement_checkbox (researcher must accept)")
        if not video_poc_recorded:
            missing.append("video PoC recorded after lab CONFIRMED (researcher requirement)")

        form_fields: dict[str, Any] = {
            "type_of_software": software_type,
            "software_name": finding.display_name,
            "software_slug": finding.plugin_slug,
            "affected_versions": affected_version,
            "description_of_vulnerability": desc,
            "vulnerability_type": finding.vulnerability_type or finding.sink_type,
            "impact_statement": impact,
            "common_weakness_cwe_type": finding.cwe_candidate,
            "authentication_level_required": auth_level_label(finding.auth_context),
            "references_to_affected_code": code_refs,
            "references": list(references or []),
            "contributing_researchers": list(contributing_researchers or []),
            "proof_of_concept": {
                "type": poc_type,
                "show_the_poc": poc_text or "[TODO after local lab CONFIRMED: human-supplied PoC]",
                "show_environment": poc_environment or "[TODO: lab WordPress/PHP/plugin versions and setup]",
            },
            "other_details": {
                "cve_from_another_cna": cve_from_another_cna,
                "reported_to_another_vendor": reported_to_another_vendor,
                "agreement_checkbox": agreement_accepted,
            },
            # Not in the 2026-12-11 form paste; carried in case they
            # appear later in the flow (2026-12-06 live verification).
            "video_demonstration": {
                "required_by_researcher": True,
                "recorded": video_poc_recorded,
                "status": "RECORDED" if video_poc_recorded else (
                    "READY_TO_RECORD" if local_lab_verified else "GATED_ON_LOCAL_LAB_CONFIRM"),
                "note": "Record ONLY after isolated local lab CONFIRMED verdict; never against live sites.",
            },
            "ai_use_disclosure": "[TODO if asked: disclose AI assistance honestly]",
        }
        return {
            "program": "wordfence",
            "finding_id": finding.finding_id,
            "form_fields": form_fields,
            # Backward-compatible flat keys:
            "software_name": finding.display_name,
            "software_slug": finding.plugin_slug,
            "affected_version": affected_version,
            "vulnerability_type": form_fields["vulnerability_type"],
            "impact_statement": impact,
            "cwe": finding.cwe_candidate,
            "auth_level": form_fields["authentication_level_required"],
            "code_references": code_refs,
            "local_lab_verified": local_lab_verified,
            "video_poc_checklist": {
                "required": True,
                "status": form_fields["video_demonstration"]["status"],
                "note": form_fields["video_demonstration"]["note"],
            },
            "packet_ready": not missing,
            "missing_fields": missing,
            "auto_submit": False,
            "dedupe_verdict": dedupe.verdict.value,
            "remediation": str(getattr(finding, "remediation", "") or ""),
            "unknown_fields": list(getattr(finding, "unknown_fields", ()) or ()),
            "triage_mode": str(getattr(finding, "triage_mode", "unknown") or "unknown"),
            "warnings": (["MOCK_TRIAGE: packet derived from mock triage; not a real security conclusion"] if str(getattr(finding, "triage_mode", "") or "").lower() == "mock" else []),
        }

    def render_markdown(self, packet: dict[str, Any]) -> str:
        f = packet["form_fields"]
        refs = "\n".join(f"- {url}" for url in f["references_to_affected_code"]) or "- [TODO URL]"
        other_refs = "\n".join(f"- {url}" for url in f["references"]) or "- (none)"
        missing = "\n".join(f"- [ ] {m}" for m in packet["missing_fields"]) or "- (none; packet ready for human review)"
        poc = f["proof_of_concept"]
        od = f["other_details"]
        return (
            f"# Wordfence Submission Draft: {f['software_name']} ({packet['finding_id']})\n\n"
            f"## Type of Software\n{f['type_of_software']}\n\n"
            f"## Software Name\n{f['software_name']}\n\n"
            f"## Software Slug\n{f['software_slug']}\n\n"
            f"## Affected Version(s)\n{f['affected_versions']}\n\n"
            f"## Description of Vulnerability\n{f['description_of_vulnerability']}\n\n"
            f"## Vulnerability Type\n{f['vulnerability_type']}\n\n"
            f"## Impact Statement ({len(f['impact_statement'])}/200 chars)\n{f['impact_statement']}\n\n"
            f"## Common Weakness (CWE) Type\n{f['common_weakness_cwe_type']}\n\n"
            f"## Authentication Level Required\n{f['authentication_level_required']}\n\n"
            f"## References to Affected Code\n{refs}\n\n"
            f"## References\n{other_refs}\n\n"
            f"## Contributing Researchers\n{', '.join(f['contributing_researchers']) or '(none)'}\n\n"
            f"## Proof of Concept ({poc['type']})\n### Show the PoC\n{poc['show_the_poc']}\n\n"
            f"### Show environment that it was exploited in\n{poc['show_environment']}\n\n"
            f"## Other Details\n"
            f"- CVE from another CNA: {od['cve_from_another_cna']}\n"
            f"- Reported to another vendor: {od['reported_to_another_vendor']}\n"
            f"- Agreement checkbox: {od['agreement_checkbox']}\n\n"
            f"{DO_NOT_PASTE_MARKER}\n\n"
            f"- Dedupe verdict: `{packet['dedupe_verdict']}`\n"
            f"- Local lab verified: `{packet['local_lab_verified']}`\n"
            f"- Video PoC: `{f['video_demonstration']['status']}` "
            f"(record only after lab CONFIRMED; never live sites)\n"
            f"- AI-use disclosure placeholder: {f['ai_use_disclosure']}\n"
            f"- Packet ready: `{packet['packet_ready']}`; auto-submit: `false` "
            f"(manual human submission only, after approval)\n\n"
            f"### Missing before filing\n{missing}\n"
        )

    def write(self, packet: dict[str, Any], out_dir: Path | str) -> tuple[Path, Path]:
        target = Path(out_dir) / "wordfence"
        target.mkdir(parents=True, exist_ok=True)
        fid = packet["finding_id"]
        json_path = target / f"{fid}.wordfence.json"
        md_path = target / f"{fid}.wordfence.md"
        json_path.write_text(json.dumps(packet, indent=2) + "\n", encoding="utf-8")
        md_path.write_text(self.render_markdown(packet), encoding="utf-8")
        return json_path, md_path


class PatchstackPacketBuilder:
    """Builds exact-form-field Patchstack JSON + Markdown drafts (WP and npm)."""

    def build(
        self,
        finding: SurvivorFinding,
        manifest: WorkspaceManifest,
        dedupe: DedupeResult,
        *,
        how_to_reproduce: str | None = None,
        local_lab_verified: bool = False,
        variant: str = "wordpress",  # wordpress | npm
        description: str | None = None,
        demonstrated_security_impact: str | None = None,
        documented_usage_and_configuration: str | None = None,
        additional_information: str | None = None,
        owasp_2021: str | None = None,
    ) -> dict[str, Any]:
        _require_dedupe_clear(finding, dedupe, "Patchstack")
        if variant not in ("wordpress", "npm"):
            raise PacketValidationError(f"variant must be 'wordpress' or 'npm', got {variant!r}")
        owasp = owasp_2021 or map_owasp_2021(finding.cwe_candidate, finding.sink_type)
        if owasp not in OWASP_2021_CLASSES and not _cwe_unknown(finding):
            raise PacketValidationError(
                f"owasp_2021 must be an A01-A10 dropdown value {OWASP_2021_CLASSES}, got {owasp!r}")
        rem = synthesize_remediation(finding)
        code_refs, missing = _code_reference_urls(finding, manifest, None)
        code_ref = code_refs[0] if code_refs else f"{finding.file_path}:{finding.line_start}-{finding.line_end}"
        desc = description or (
            f"{finding.display_name} <= {finding.version}: missing {finding.missing_control} "
            f"on the {finding.sink_type} path ({finding.file_path}:"
            f"{finding.line_start}-{finding.line_end}), "
            f"{_reachable_by_clause(finding)}. "
            f"{finding.reachability_rationale}".strip()
        )
        if _auth_unknown(finding):
            missing.append("authentication context unknown (not stated in source record); do not file as Unauthenticated")
        if _cwe_unknown(finding):
            missing.append("CWE unknown (not stated in source record)")
        repro_text = how_to_reproduce if how_to_reproduce is not None else (
            "[HUMAN-VERIFIED LOCAL LAB PLACEHOLDER â€” complete PoC goes in this textarea; "
            "attachments alone are not accepted]\n"
            f"1. Install {finding.display_name} version {finding.version} in an isolated local lab.\n"
            f"2. Configure the component referencing {finding.file_path}:{finding.line_start}-{finding.line_end} "
            "with documented/default settings.\n"
            f"3. Verify whether {auth_level_label(finding.auth_context)} context reaches "
            f"{finding.sink_type} without {finding.missing_control}.\n"
            "4. Replace this placeholder with the complete lab-confirmed steps and exact "
            "requests/trigger code before filing."
        )
        if len(repro_text) > PATCHSTACK_REPRO_MAX_CHARS:
            raise PacketValidationError(
                f"how_to_reproduce exceeds {PATCHSTACK_REPRO_MAX_CHARS} chars ({len(repro_text)} chars).")
        additional = additional_information if additional_information is not None else (
            f"Code reference: {code_ref}\n"
            f"Dedupe verdict: {dedupe.verdict.value}\n"
            f"Recommended defensive controls: {', '.join(rem['defensive_controls'])}\n"
            f"Connector gaps: {', '.join(dedupe.connector_gaps) if dedupe.connector_gaps else 'none'}"
        )
        if len(additional) > PATCHSTACK_ADDITIONAL_MAX_CHARS:
            raise PacketValidationError(
                f"additional_information exceeds {PATCHSTACK_ADDITIONAL_MAX_CHARS} chars "
                f"({len(additional)} chars).")
        if not local_lab_verified:
            missing.append("local lab confirmation before filing (static-only leads are not filed)")
        if how_to_reproduce is None:
            missing.append("how_to_reproduce: replace placeholder with complete lab-confirmed PoC text")
        if not (documented_usage_and_configuration or getattr(finding, "documented_usage_and_configuration", "")):
            missing.append("documented_usage_and_configuration: not supplied by source record; quote the plugin documented usage/configuration before filing")
        fields = {
            "demonstrated_security_impact": demonstrated_security_impact or _default_impact_statement(finding),
            "documented_usage_and_configuration": documented_usage_and_configuration or getattr(finding, "documented_usage_and_configuration", "") or "[TODO: documented usage/configuration not supplied in source record — describe the plugin documented/default setup from its own docs/readme before filing]",
            "how_to_reproduce": repro_text,
            "additional_information": additional,
        }
        return {
            "program": "patchstack",
            "variant": variant,
            "finding_id": finding.finding_id,
            "software_slug": finding.plugin_slug,
            "affected_version": finding.version if finding.version.startswith("<=") else f"<= {finding.version}",
            "cwe": finding.cwe_candidate,
            "owasp_2021": owasp,
            "vulnerability_description": desc,
            "fields": fields,
            "evidence_attachments": {
                "mode": "one_zip_or_up_to_5_files",
                "max_files": EVIDENCE_ZIP_MAX_FILES,
                "note": "Attachments supplement, never replace, the How-to-reproduce text.",
                "items": list(PATCHSTACK_EVIDENCE_CHECKLIST),
            },
            # Backward-compatible alias:
            "evidence_zip_checklist": {
                "max_files": EVIDENCE_ZIP_MAX_FILES,
                "items": list(PATCHSTACK_EVIDENCE_CHECKLIST),
            },
            "local_lab_verified": local_lab_verified,
            "packet_ready": not missing,
            "missing_fields": missing,
            "auto_submit": False,
            "remediation": str(getattr(finding, "remediation", "") or ""),
            "unknown_fields": list(getattr(finding, "unknown_fields", ()) or ()),
            "dedupe_verdict": dedupe.verdict.value,
            "triage_mode": str(getattr(finding, "triage_mode", "unknown") or "unknown"),
            "warnings": (["MOCK_TRIAGE: packet derived from mock triage; not a real security conclusion"] if str(getattr(finding, "triage_mode", "") or "").lower() == "mock" else []),
        }

    def render_markdown(self, packet: dict[str, Any]) -> str:
        fields = packet["fields"]
        checklist = "\n".join(f"- [ ] {item}" for item in packet["evidence_attachments"]["items"])
        missing = "\n".join(f"- [ ] {m}" for m in packet["missing_fields"]) or "- (none; packet ready for human review)"
        return (
            f"# Patchstack Submission Draft ({packet['variant']}): "
            f"{packet['software_slug']} ({packet['finding_id']})\n\n"
            f"- **Affected Version:** `{packet['affected_version']}`\n"
            f"- **CWE:** `{packet['cwe']}`\n"
            f"- **OWASP 2021 vulnerability class:** {packet['owasp_2021']}\n\n"
            f"## Vulnerability description\n{packet['vulnerability_description']}\n\n"
            f"## Demonstrated security impact\n{fields['demonstrated_security_impact']}\n\n"
            f"## Documented usage and configuration\n{fields['documented_usage_and_configuration']}\n\n"
            f"## How to reproduce ({len(fields['how_to_reproduce'])}/50,000 chars, markdown)\n"
            f"{fields['how_to_reproduce']}\n\n"
            f"## Additional information ({len(fields['additional_information'])}/50,000 chars, markdown, optional)\n"
            f"{fields['additional_information']}\n\n"
            f"## Evidence attachments (one zip OR up to {packet['evidence_attachments']['max_files']} files)\n"
            f"{checklist}\n\n"
            f"{DO_NOT_PASTE_MARKER}\n\n"
            f"- Dedupe verdict: `{packet['dedupe_verdict']}`\n"
            f"- Local lab verified: `{packet['local_lab_verified']}`\n"
            f"- Packet ready: `{packet['packet_ready']}`; auto-submit: `false` "
            f"(manual human submission only, after approval)\n\n"
            f"### Missing before filing\n{missing}\n"
        )

    def write(self, packet: dict[str, Any], out_dir: Path | str) -> tuple[Path, Path]:
        target = Path(out_dir) / "patchstack"
        target.mkdir(parents=True, exist_ok=True)
        fid = packet["finding_id"]
        json_path = target / f"{fid}.patchstack.json"
        md_path = target / f"{fid}.patchstack.md"
        json_path.write_text(json.dumps(packet, indent=2) + "\n", encoding="utf-8")
        md_path.write_text(self.render_markdown(packet), encoding="utf-8")
        return json_path, md_path

