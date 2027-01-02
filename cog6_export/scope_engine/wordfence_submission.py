"""Wordfence vulnerability submission form template + validator.

Builds a Wordfence submission payload from an EchoGraph candidate/join record
and validates the required fields: software metadata, vulnerability details,
CWE/vulnerability-type dropdown values, references/code URLs, PoC type/content,
mandatory video demonstration, environment details, attestations, and the
bottom yes/no questions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

SOFTWARE_TYPES = {"WordPress Core", "WordPress Plugin", "WordPress Theme"}
POC_TYPES = {"PHP", "Python", "JavaScript", "HTML", "URL", "Other"}
AUTH_LEVELS = {"Unauthenticated", "Subscriber", "Customer", "Contributor", "Author", "Editor", "Administrator", "Other"}

VULN_TYPE_MAP = {
    "sql_injection": "SQL Injection",
    "sqli": "SQL Injection",
    "stored_xss": "Stored Cross-Site Scripting (XSS)",
    "reflected_xss": "Reflected Cross-Site Scripting (XSS)",
    "xss": "Cross-Site Scripting (XSS)",
    "csrf": "Cross-Site Request Forgery (CSRF)",
    "rce": "Remote Code Execution (RCE)",
    "remote_code_execution": "Remote Code Execution (RCE)",
    "arbitrary_file_upload": "Arbitrary File Upload",
    "arbitrary_file_read": "Arbitrary File Read",
    "arbitrary_file_deletion": "Arbitrary File Deletion",
    "arbitrary_options_update": "Arbitrary Options Update",
    "arbitrary_options_deletion": "Arbitrary Options Deletion",
    "privilege_escalation": "Privilege Escalation",
    "authentication_bypass": "Authentication Bypass",
    "lfi": "Local File Inclusion (LFI)",
    "local_file_inclusion": "Local File Inclusion (LFI)",
    "ssrf": "Server-Side Request Forgery (SSRF)",
    "idor": "Insecure Direct Object Reference (IDOR)",
    "php_object_injection": "PHP Object Injection",
    "missing_authorization": "Missing Authorization",
    "sensitive_information_disclosure": "Sensitive Information Disclosure",
    "open_redirect": "Open Redirect",
    "dos": "Denial of Service (DoS)",
}

CWE_MAP = {
    "sql_injection": "CWE-89: Improper Neutralization of Special Elements used in an SQL Command",
    "sqli": "CWE-89: Improper Neutralization of Special Elements used in an SQL Command",
    "stored_xss": "CWE-79: Improper Neutralization of Input During Web Page Generation",
    "reflected_xss": "CWE-79: Improper Neutralization of Input During Web Page Generation",
    "xss": "CWE-79: Improper Neutralization of Input During Web Page Generation",
    "csrf": "CWE-352: Cross-Site Request Forgery (CSRF)",
    "rce": "CWE-94: Improper Control of Generation of Code",
    "remote_code_execution": "CWE-94: Improper Control of Generation of Code",
    "arbitrary_file_upload": "CWE-434: Unrestricted Upload of File with Dangerous Type",
    "arbitrary_file_read": "CWE-22: Improper Limitation of a Pathname to a Restricted Directory",
    "arbitrary_file_deletion": "CWE-22: Improper Limitation of a Pathname to a Restricted Directory",
    "arbitrary_options_update": "CWE-269: Improper Privilege Management",
    "privilege_escalation": "CWE-269: Improper Privilege Management",
    "authentication_bypass": "CWE-287: Improper Authentication",
    "lfi": "CWE-98: Improper Control of Filename for Include/Require Statement",
    "local_file_inclusion": "CWE-98: Improper Control of Filename for Include/Require Statement",
    "ssrf": "CWE-918: Server-Side Request Forgery (SSRF)",
    "idor": "CWE-639: Authorization Bypass Through User-Controlled Key",
    "php_object_injection": "CWE-502: Deserialization of Untrusted Data",
    "missing_authorization": "CWE-862: Missing Authorization",
    "open_redirect": "CWE-601: URL Redirection to Untrusted Site",
    "sensitive_information_disclosure": "CWE-200: Exposure of Sensitive Information",
}

AUTH_MAP = {
    "anonymous": "Unauthenticated",
    "unauthenticated": "Unauthenticated",
    "unauth": "Unauthenticated",
    "subscriber": "Subscriber",
    "customer": "Customer",
    "contributor": "Contributor",
    "author": "Author",
    "editor": "Editor",
    "administrator": "Administrator",
}


def _norm(value: Any) -> str:
    return str(value or "").strip().lower().replace(" ", "_").replace("-", "_")


def _is_url(value: Any) -> bool:
    s = str(value or "").strip()
    return s.startswith("http://") or s.startswith("https://")


@dataclass
class WordfenceSubmission:
    software_type: str
    software_name: str
    software_slug: str
    affected_versions: str
    description: str
    vulnerability_type: str
    impact_statement: str
    cwe: str
    authentication_level: str
    code_references: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    contributing_researchers: list[str] = field(default_factory=list)
    poc_type: str = "PHP"
    poc: str = ""
    video_demo: str = ""
    environment: str = ""
    tested_step_by_step: bool = False
    ai_used: bool = False
    ai_used_disclosed: bool = True
    requested_cve_other_cna: bool = False
    reported_other_vendor: bool = False
    agree_release: bool = False

    def validate(self) -> list[str]:
        errors: list[str] = []
        if self.software_type not in SOFTWARE_TYPES:
            errors.append("software_type must be WordPress Core/Plugin/Theme")
        for name, value in (
            ("software_name", self.software_name),
            ("software_slug", self.software_slug),
            ("affected_versions", self.affected_versions),
            ("description", self.description),
            ("vulnerability_type", self.vulnerability_type),
            ("impact_statement", self.impact_statement),
            ("cwe", self.cwe),
            ("authentication_level", self.authentication_level),
            ("environment", self.environment),
        ):
            if not str(value or "").strip():
                errors.append(f"missing required field: {name}")
        if self.impact_statement and len(self.impact_statement) > 200:
            errors.append("impact_statement must be <= 200 characters")
        if self.authentication_level not in AUTH_LEVELS:
            errors.append("authentication_level must be a valid option")
        if self.poc_type not in POC_TYPES:
            errors.append("poc_type must be one of PHP/Python/JavaScript/HTML/URL/Other")
        if not str(self.poc or "").strip():
            errors.append("proof of concept is required")
        if not str(self.video_demo or "").strip():
            errors.append("video demonstration is required")
        if not self.tested_step_by_step:
            errors.append("must certify tested step-by-step PoC")
        if self.ai_used and not self.ai_used_disclosed:
            errors.append("AI use must be disclosed")
        for url in list(self.code_references) + list(self.references):
            if not _is_url(url):
                errors.append(f"reference must be a URL: {url!r}")
        if not self.agree_release:
            errors.append("must agree to the Wordfence Submission Release/Terms")
        return errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "program": "wordfence",
            "software_type": self.software_type,
            "software_name": self.software_name,
            "software_slug": self.software_slug,
            "affected_versions": self.affected_versions,
            "description": self.description,
            "vulnerability_type": self.vulnerability_type,
            "impact_statement": self.impact_statement,
            "cwe": self.cwe,
            "authentication_level": self.authentication_level,
            "code_references": list(self.code_references),
            "references": list(self.references),
            "contributing_researchers": list(self.contributing_researchers),
            "poc_type": self.poc_type,
            "poc": self.poc,
            "video_demo": self.video_demo,
            "environment": self.environment,
            "tested_step_by_step": self.tested_step_by_step,
            "ai_used": self.ai_used,
            "ai_used_disclosed": self.ai_used_disclosed,
            "requested_cve_other_cna": self.requested_cve_other_cna,
            "reported_other_vendor": self.reported_other_vendor,
            "agree_release": self.agree_release,
            "validation_errors": self.validate(),
        }


def build_wordfence_submission(candidate: Mapping[str, Any]) -> WordfenceSubmission:
    """Build a submission payload from an EchoGraph candidate/join record."""
    vuln = _norm(candidate.get("vuln_class") or candidate.get("vulnerability_class"))
    actor = _norm(candidate.get("actor") or candidate.get("auth_context") or "unknown")
    version = str(candidate.get("plugin_version") or candidate.get("affected_version") or "")
    software_type = str(candidate.get("software_type") or "WordPress Plugin")
    plugin_name = str(candidate.get("plugin_name") or candidate.get("software_name") or candidate.get("plugin_slug") or "")
    slug = str(candidate.get("plugin_slug") or "")
    description = str(candidate.get("description") or "")
    if not description:
        description = (
            f"{vuln.replace('_', ' ')} in {plugin_name or slug} version {version}: "
            f"a low-privilege ({actor}) user can reach the vulnerable handler."
        )
    impact = str(candidate.get("impact_statement") or "")
    if not impact:
        impact = str(candidate.get("impact") or "")
    if not impact:
        impact = f"{actor} user can trigger the confirmed {vuln.replace('_', ' ')} behavior."

    references = [str(u) for u in candidate.get("references") or []]
    code_refs = [str(u) for u in candidate.get("code_references") or []]
    if not code_refs and candidate.get("code_url"):
        code_refs = [str(candidate["code_url"])]

    return WordfenceSubmission(
        software_type=software_type,
        software_name=plugin_name,
        software_slug=slug,
        affected_versions=str(candidate.get("affected_versions") or (f"<= {version}" if version else "")),
        description=description,
        vulnerability_type=str(candidate.get("vulnerability_type") or VULN_TYPE_MAP.get(vuln, "")),
        impact_statement=impact,
        cwe=str(candidate.get("cwe") or CWE_MAP.get(vuln, "")),
        authentication_level=str(candidate.get("authentication_level") or AUTH_MAP.get(actor, "")),
        code_references=code_refs,
        references=references,
        contributing_researchers=[str(r) for r in candidate.get("contributing_researchers") or []],
        poc_type=str(candidate.get("poc_type") or "PHP"),
        poc=str(candidate.get("poc") or ""),
        video_demo=str(candidate.get("video_demo") or candidate.get("video_path") or ""),
        environment=str(candidate.get("environment") or ""),
        tested_step_by_step=bool(candidate.get("tested_step_by_step")),
        ai_used=bool(candidate.get("ai_used")),
        ai_used_disclosed=bool(candidate.get("ai_used_disclosed", True)),
        requested_cve_other_cna=bool(candidate.get("requested_cve_other_cna")),
        reported_other_vendor=bool(candidate.get("reported_other_vendor")),
        agree_release=bool(candidate.get("agree_release")),
    )
