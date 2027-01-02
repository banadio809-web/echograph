"""Patchstack submission form template, validator, and evidence ZIP helper.

Builds the Patchstack report payload from an EchoGraph candidate/join record,
validates the form constraints (pre-requisite role, OWASP 2021 dropdowns,
textarea limits, attachments), and can package PoC evidence files into a ZIP.
"""

from __future__ import annotations

import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

COMPONENT_TYPES = {"WordPress plugin", "WordPress theme", "WordPress core"}
PREREQUISITES = {"Unauthenticated", "Subscriber", "Customer"}

OWASP_CLASSES = {
    "A1: Broken Access Control",
    "A2: Cryptographic Failures",
    "A3: Injection",
    "A4: Insecure Design",
    "A5: Security Misconfiguration",
    "A6: Vulnerable and Outdated Components",
    "A7: Identification and Authentication Failures",
    "A8: Software and Data Integrity Failures",
    "A9: Security Logging and Monitoring Failures",
    "A10: Server-Side Request Forgery (SSRF)",
}

OWASP_TYPES = {
    "Cross Site Scripting (XSS)",
    "SQL Injection",
    "Improper Access Control",
    "Code Injection",
    "Command Injection",
    "Path Traversal",
    "File Upload",
    "Server-Side Request Forgery (SSRF)",
    "PHP Object Injection",
    "Privilege Escalation",
    "Authentication Bypass",
    "Cross-Site Request Forgery (CSRF)",
    "Remote Code Execution",
    "Local File Inclusion",
    "Information Disclosure",
    "Open Redirect",
    "Other",
}

CLASS_MAP = {
    "broken_access_control": ("A1: Broken Access Control", "Improper Access Control"),
    "bac": ("A1: Broken Access Control", "Improper Access Control"),
    "xss": ("A3: Injection", "Cross Site Scripting (XSS)"),
    "stored_xss": ("A3: Injection", "Cross Site Scripting (XSS)"),
    "reflected_xss": ("A3: Injection", "Cross Site Scripting (XSS)"),
    "sql_injection": ("A3: Injection", "SQL Injection"),
    "sqli": ("A3: Injection", "SQL Injection"),
    "rce": ("A3: Injection", "Remote Code Execution"),
    "remote_code_execution": ("A3: Injection", "Remote Code Execution"),
    "command_injection": ("A3: Injection", "Command Injection"),
    "code_injection": ("A3: Injection", "Code Injection"),
    "path_traversal": ("A1: Broken Access Control", "Path Traversal"),
    "file_upload": ("A1: Broken Access Control", "File Upload"),
    "file_deletion": ("A1: Broken Access Control", "Path Traversal"),
    "lfi": ("A1: Broken Access Control", "Local File Inclusion"),
    "local_file_inclusion": ("A1: Broken Access Control", "Local File Inclusion"),
    "php_object_injection": ("A8: Software and Data Integrity Failures", "PHP Object Injection"),
    "ssrf": ("A10: Server-Side Request Forgery (SSRF)", "Server-Side Request Forgery (SSRF)"),
    "open_redirect": ("A1: Broken Access Control", "Open Redirect"),
    "csrf": ("A1: Broken Access Control", "Cross-Site Request Forgery (CSRF)"),
    "auth_bypass": ("A7: Identification and Authentication Failures", "Authentication Bypass"),
    "authentication_bypass": ("A7: Identification and Authentication Failures", "Authentication Bypass"),
    "privilege_escalation": ("A1: Broken Access Control", "Privilege Escalation"),
    "idor": ("A1: Broken Access Control", "Improper Access Control"),
    "missing_authorization": ("A1: Broken Access Control", "Improper Access Control"),
    "information_disclosure": ("A1: Broken Access Control", "Information Disclosure"),
    "sensitive_information_disclosure": ("A1: Broken Access Control", "Information Disclosure"),
    "arbitrary_options_update": ("A1: Broken Access Control", "Improper Access Control"),
}

AUTH_MAP = {
    "anonymous": "Unauthenticated",
    "unauthenticated": "Unauthenticated",
    "unauth": "Unauthenticated",
    "subscriber": "Subscriber",
    "customer": "Customer",
}

ALLOWED_EXTENSIONS = {".txt", ".png", ".jpg", ".jpeg", ".mp4", ".pdf", ".md", ".zip", ".gz"}
MAX_ATTACHMENTS = 5
MAX_ATTACHMENT_BYTES = 100 * 1024 * 1024


def _norm(value: Any) -> str:
    return str(value or "").strip().lower().replace(" ", "_").replace("-", "_")


@dataclass
class PatchstackSubmission:
    component_type: str = "WordPress plugin"
    component_name: str = ""
    component_slug: str = ""
    component_link: str = ""
    affected_versions: str = ""
    prerequisite: str = "unknown"
    owasp_class: str = ""
    owasp_type: str = ""
    description: str = ""
    how_to_reproduce: str = ""
    additional_information: str = ""
    attachments: list[dict[str, Any]] = field(default_factory=list)

    def validate(self) -> list[str]:
        errors: list[str] = []
        if self.component_type not in COMPONENT_TYPES:
            errors.append("component_type must be WordPress plugin/theme/core")
        for name in ("component_name", "component_slug", "affected_versions"):
            if not str(getattr(self, name) or "").strip():
                errors.append(f"missing required field: {name}")
        if self.component_link and not str(self.component_link).startswith(("http://", "https://")):
            errors.append("component_link must be a URL")
        if self.prerequisite not in PREREQUISITES:
            errors.append("pre-requisite must be Unauthenticated, Subscriber, or Customer")
        if self.owasp_class not in OWASP_CLASSES:
            errors.append("owasp_class must be a valid OWASP 2021 class")
        if self.owasp_type not in OWASP_TYPES:
            errors.append("owasp_type must be a valid OWASP 2021 type")
        if not self.description.strip():
            errors.append("vulnerability description required")
        if len(self.description) > 10000:
            errors.append("description exceeds 10,000 characters")
        if not self.how_to_reproduce.strip():
            errors.append("how_to_reproduce is required")
        if len(self.how_to_reproduce) > 50000:
            errors.append("how_to_reproduce exceeds 50,000 characters")
        if len(self.additional_information) > 50000:
            errors.append("additional_information exceeds 50,000 characters")
        if len(self.attachments) > MAX_ATTACHMENTS:
            errors.append("no more than 5 attachments allowed")
        total = 0
        for att in self.attachments:
            name = str(att.get("name") or att.get("path") or "")
            size = int(att.get("size") if att.get("size") is not None else 0)
            total += size
            suffix = Path(name).suffix.lower()
            if suffix and suffix not in ALLOWED_EXTENSIONS:
                errors.append(f"attachment extension not allowed: {suffix}")
        if total > MAX_ATTACHMENT_BYTES:
            errors.append("attachments exceed 100 MB combined")
        return errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "program": "patchstack",
            "component_type": self.component_type,
            "component_name": self.component_name,
            "component_slug": self.component_slug,
            "component_link": self.component_link,
            "affected_versions": self.affected_versions,
            "prerequisite": self.prerequisite,
            "owasp_class": self.owasp_class,
            "owasp_type": self.owasp_type,
            "description": self.description,
            "how_to_reproduce": self.how_to_reproduce,
            "additional_information": self.additional_information,
            "attachments": list(self.attachments),
            "validation_errors": self.validate(),
        }


def build_patchstack_submission(candidate: Mapping[str, Any]) -> PatchstackSubmission:
    vuln = _norm(candidate.get("vuln_class") or candidate.get("vulnerability_class"))
    actor = _norm(candidate.get("actor") or candidate.get("auth_context") or candidate.get("prerequisite") or "unknown")
    cls, typ = CLASS_MAP.get(vuln, ("", ""))
    version = str(candidate.get("plugin_version") or candidate.get("affected_version") or "")
    description = str(candidate.get("description") or "")
    if not description:
        description = (
            f"The {vuln.replace('_', ' ')} in {candidate.get('plugin_slug', '')} "
            f"{version} is reachable by a {actor} user."
        )
    return PatchstackSubmission(
        component_type=str(candidate.get("component_type") or "WordPress plugin"),
        component_name=str(candidate.get("plugin_name") or candidate.get("component_name") or ""),
        component_slug=str(candidate.get("plugin_slug") or ""),
        component_link=str(candidate.get("component_link") or candidate.get("plugin_link") or ""),
        affected_versions=str(candidate.get("affected_versions") or (f"<= {version}" if version else "")),
        prerequisite=str(candidate.get("prerequisite") or AUTH_MAP.get(actor, "unknown")),
        owasp_class=str(candidate.get("owasp_class") or cls),
        owasp_type=str(candidate.get("owasp_type") or typ),
        description=description,
        how_to_reproduce=str(candidate.get("how_to_reproduce") or candidate.get("poc") or ""),
        additional_information=str(candidate.get("additional_information") or ""),
        attachments=[dict(a) for a in candidate.get("attachments") or []],
    )


def make_evidence_zip(out_path: Path, files: Mapping[str, bytes | str]) -> Path:
    """Package PoC evidence files (scripts, callbacks, requests, notes) into a ZIP."""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            data = content.encode("utf-8") if isinstance(content, str) else content
            zf.writestr(str(name), data)
    return out_path
