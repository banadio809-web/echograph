"""Maintainer remediation exporter: SARIF 2.1.0 and compact JSONL."""

from __future__ import annotations

import json
import hashlib
import posixpath
from pathlib import Path
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any

from cog4_gates.semantic_evidence import generate_sarif_finding
from cog6_export.dedupe import DedupeResult
from cog6_export.models import SurvivorFinding, WorkspaceManifest

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_SOURCE_ROOT_ID = "%SRCROOT%"


def _relative_artifact_uri(file_path: str, manifest: WorkspaceManifest) -> str:
    raw = str(file_path).replace("\\", "/")
    if PurePosixPath(raw).is_absolute() or PureWindowsPath(file_path).is_absolute():
        normalized_index = [str(path).replace("\\", "/").lstrip("./") for path in manifest.file_index]
        matches = [
            path for path in normalized_index
            if raw.lower() == path.lower() or raw.lower().endswith("/" + path.lower())
        ]
        matches = sorted(set(matches))
        if len(matches) != 1:
            raise ValueError(f"Finding path cannot be safely normalized to a workspace-relative URI: {file_path!r}")
        raw = matches[0]
    parts = PurePosixPath(raw).parts
    if not raw or any(part in {"..", ""} for part in parts):
        raise ValueError(f"Finding path is not a safe relative URI: {file_path!r}")
    normalized = posixpath.normpath(raw).lstrip("./")
    if normalized in {"", "."} or normalized.startswith("../"):
        raise ValueError(f"Finding path is not a safe relative URI: {file_path!r}")
    return normalized


def _normalized_code_slice(code_slice: str) -> str:
    return str(code_slice).replace("\r\n", "\n").replace("\r", "\n")


def _primary_line_hash(code_slice: str) -> str:
    normalized = _normalized_code_slice(code_slice)
    primary_line = normalized.split("\n", 1)[0]
    return hashlib.sha256(primary_line.encode("utf-8")).hexdigest()


def _finding_sort_key(finding: SurvivorFinding, manifest: WorkspaceManifest) -> tuple[str, int, str, str]:
    return (
        _relative_artifact_uri(finding.file_path, manifest),
        int(finding.line_start),
        str(finding.finding_id),
        str(finding.cwe_candidate),
    )

_WP_CONTROLS: dict[str, tuple[str, str]] = {
    "permission_callback": (
        "permission_callback",
        "// Add an explicit capability check on REST route registration:\n"
        "'permission_callback' => static function (): bool {\n"
        "    return current_user_can( 'manage_options' );\n"
        "},",
    ),
    "current_user_can": (
        "current_user_can",
        "// Gate privileged action behind explicit capability check:\n"
        "if ( ! current_user_can( 'manage_options' ) ) {\n"
        "    wp_die( esc_html__( 'Forbidden.', 'text-domain' ), 403 );\n"
        "}",
    ),
    "wp_verify_nonce": (
        "wp_verify_nonce",
        "// Validate CSRF nonce before state change:\n"
        "$nonce = isset( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : '';\n"
        "if ( ! wp_verify_nonce( $nonce, 'plugin_action_nonce' ) ) {\n"
        "    wp_die( esc_html__( 'Invalid request nonce.', 'text-domain' ), 403 );\n"
        "}",
    ),
    "prepare": (
        "$wpdb->prepare",
        "// Parameterize SQL query with $wpdb->prepare():\n"
        "$sql = $wpdb->prepare( 'SELECT * FROM %i WHERE id = %d', $table_name, $item_id );\n"
        "$row = $wpdb->get_row( $sql );",
    ),
    "esc_html": (
        "esc_html",
        "// Escape untrusted string before rendering HTML output:\n"
        "echo esc_html( $value );",
    ),
    "esc_attr": (
        "esc_attr",
        "// Escape untrusted string before rendering HTML attribute:\n"
        "echo esc_attr( $value );",
    ),
    "esc_url": (
        "esc_url",
        "// Escape untrusted string before rendering URL:\n"
        "echo esc_url( $value );",
    ),
    "esc_js": (
        "esc_js",
        "// Escape untrusted string before rendering JS context:\n"
        "echo esc_js( $value );",
    ),
    "wp_kses": (
        "wp_kses",
        "// Sanitize untrusted HTML with allowed elements:\n"
        "echo wp_kses( $value, $allowed_html );",
    ),
    "template_escape": (
        "htmlspecialchars",
        "// Escape template output:\n"
        "echo htmlspecialchars( $value, ENT_QUOTES, 'UTF-8' );",
    ),
    "validate_path": (
        "basename",
        "// Constrain file path to basename to prevent traversal:\n"
        "$file = basename( $file );",
    ),
    "csv_escape": (
        "fputcsv",
        "// Use fputcsv for CSV output to prevent formula injection.",
    ),
    "validate_redirect": (
        "wp_safe_redirect",
        "// Use wp_safe_redirect() for validated redirects.",
    ),
}

_CWE_TO_OWASP: dict[str, str] = {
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


def validate_cwe_candidate(cwe: str) -> str:
    """Return OWASP category for a CWE candidate, or 'unknown' if unmapped."""
    return _CWE_TO_OWASP.get(cwe.upper(), "unknown")


def synthesize_remediation(finding: SurvivorFinding) -> dict[str, Any]:
    """Build a <30-second human-reviewable WordPress-idiomatic defensive patch hint."""
    missing = finding.missing_control.lower()
    sink = finding.sink_type.lower()
    selected_controls: list[str] = []
    patch_snippets: list[str] = []

    if "permission_callback" in missing or "rest" in sink:
        ctrl, snip = _WP_CONTROLS["permission_callback"]
        selected_controls.append(ctrl)
        patch_snippets.append(snip)
    if "current_user_can" in missing or "auth" in missing or "cap" in missing:
        ctrl, snip = _WP_CONTROLS["current_user_can"]
        selected_controls.append(ctrl)
        patch_snippets.append(snip)
    if "nonce" in missing or "csrf" in missing or "csrf" in sink:
        ctrl, snip = _WP_CONTROLS["wp_verify_nonce"]
        selected_controls.append(ctrl)
        patch_snippets.append(snip)
    if "prepare" in missing or "sql" in sink or "wpdb" in missing:
        ctrl, snip = _WP_CONTROLS["prepare"]
        selected_controls.append(ctrl)
        patch_snippets.append(snip)
    if "esc_" in missing or "xss" in sink or "escape" in missing:
        ctrl, snip = _WP_CONTROLS["esc_html"]
        selected_controls.append(ctrl)
        patch_snippets.append(snip)
    if "attr" in missing or "attribute" in sink:
        ctrl, snip = _WP_CONTROLS["esc_attr"]
        selected_controls.append(ctrl)
        patch_snippets.append(snip)
    if "url" in missing or "url" in sink:
        ctrl, snip = _WP_CONTROLS["esc_url"]
        selected_controls.append(ctrl)
        patch_snippets.append(snip)
    if "js" in missing or "javascript" in sink:
        ctrl, snip = _WP_CONTROLS["esc_js"]
        selected_controls.append(ctrl)
        patch_snippets.append(snip)
    if "template" in missing or "ssti" in sink:
        ctrl, snip = _WP_CONTROLS["template_escape"]
        selected_controls.append(ctrl)
        patch_snippets.append(snip)
    if "path" in missing or "traversal" in sink:
        ctrl, snip = _WP_CONTROLS["validate_path"]
        selected_controls.append(ctrl)
        patch_snippets.append(snip)
    if "redirect" in missing:
        ctrl, snip = _WP_CONTROLS["validate_redirect"]
        selected_controls.append(ctrl)
        patch_snippets.append(snip)
    if "csv" in missing:
        ctrl, snip = _WP_CONTROLS["csv_escape"]
        selected_controls.append(ctrl)
        patch_snippets.append(snip)
    if "template_injection" in missing:
        ctrl, snip = _WP_CONTROLS["wp_kses"]
        selected_controls.append(ctrl)
        patch_snippets.append(snip)

    if not selected_controls:
        selected_controls = ["current_user_can", "wp_verify_nonce"]
        patch_snippets = [_WP_CONTROLS["current_user_can"][1], _WP_CONTROLS["wp_verify_nonce"][1]]

    rationale = (
        finding.reachability_rationale
        or (
            f"Static sink '{finding.sink_type}' lacks "
            f"'{finding.missing_control}' under '{finding.auth_context}' context."
        )
    )
    return {
        "defensive_controls": selected_controls,
        "patch_recommendation": "\n\n".join(patch_snippets),
        "rationale": rationale,
        "review_target_seconds": 30,
    }


def _build_remediation_record(
    finding: SurvivorFinding,
    manifest: WorkspaceManifest,
    dedupe: DedupeResult | None = None,
) -> dict[str, Any]:
    rem = synthesize_remediation(finding)
    code_slice = _normalized_code_slice(finding.code_slice)
    return {
        "finding_id": finding.finding_id,
        "plugin_slug": finding.plugin_slug,
        "version": finding.version,
        "file": _relative_artifact_uri(finding.file_path, manifest),
        "lines": [finding.line_start, finding.line_end],
        "code_slice": code_slice,
        "cwe": finding.cwe_candidate,
        "auth_context": finding.auth_context,
        "missing_control": finding.missing_control,
        "reachability_rationale": rem["rationale"],
        "defensive_controls": rem["defensive_controls"],
        "remediation_patch": rem["patch_recommendation"],
        "code_reference": manifest.permalink_for(finding.file_path, finding.line_start, finding.line_end),
        "dedupe_verdict": dedupe.verdict.value if dedupe else "NOT_RUN",
        "submission_stamp": dedupe.stamp if dedupe else "",
        "re_audit_watch": dedupe.re_audit_watch if dedupe else "",
        "review_target_seconds": rem["review_target_seconds"],
    }


def export_remediation_jsonl(
    findings: list[SurvivorFinding],
    manifest: WorkspaceManifest,
    out_path: Path | str,
    dedupe_map: dict[str, DedupeResult] | None = None,
) -> Path:
    """Write compact defensive remediation JSONL (one record per survivor)."""
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    for finding in sorted(findings, key=lambda item: _finding_sort_key(item, manifest)):
        dedupe = dedupe_map.get(finding.finding_id) if dedupe_map else None
        record = _build_remediation_record(finding, manifest, dedupe)
        lines.append(json.dumps(record, separators=(",", ":"), sort_keys=False))
    target.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return target


# Static-candidate severity priors by CWE (triage ordering only -- every
# finding here is still an unconfirmed static candidate; severity never
# implies verification). FILE_READ/OPTIONS_UPDATE/FILE_UPLOAD/FILE_DELETE
# dominate the batch and sort to error by default.
_CWE_SARIF_LEVELS = {
    "CWE-22": "error",    # path traversal / file read-delete
    "CWE-73": "error",    # external control of file name
    "CWE-434": "error",   # unrestricted upload
    "CWE-862": "error",   # missing authorization
    "CWE-352": "error",   # CSRF
    "CWE-89": "error",    # SQL injection
    "CWE-79": "error",    # XSS
    "CWE-287": "warning", # authentication issues
    "CWE-918": "warning", # SSRF
    "CWE-601": "note",    # open redirect
    "CWE-200": "note",    # info exposure
    "CWE-502": "error",   # deserialization
}


def sarif_level_for_cwe(cwe_candidate: str) -> str:
    return _CWE_SARIF_LEVELS.get(str(cwe_candidate or "").upper(), "warning")


def build_sarif_document(
    findings: list[SurvivorFinding],
    manifest: WorkspaceManifest,
    dedupe_map: dict[str, DedupeResult] | None = None,
) -> dict[str, Any]:
    """Build a valid SARIF 2.1.0 document for maintainer triage."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in sorted(findings, key=lambda item: _finding_sort_key(item, manifest)):
        rule_id = f"COG6/{finding.cwe_candidate}"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": f"MissingControl_{finding.cwe_candidate.replace('-', '_')}",
                "shortDescription": {"text": f"Missing WordPress security control ({finding.cwe_candidate})"},
                "fullDescription": {
                    "text": "Defensive static review finding recommending idiomatic WordPress security controls."
                },
                "defaultConfiguration": {"level": sarif_level_for_cwe(finding.cwe_candidate)},
                "helpUri": (
                    "https://cwe.mitre.org/data/definitions/"
                    + finding.cwe_candidate.replace("CWE-", "")
                    + ".html"
                ),
                "properties": {"owasp": validate_cwe_candidate(finding.cwe_candidate)},
            }
        dedupe = dedupe_map.get(finding.finding_id) if dedupe_map else None
        rem = synthesize_remediation(finding)
        artifact_uri = _relative_artifact_uri(finding.file_path, manifest)
        code_slice = _normalized_code_slice(finding.code_slice)
        semantic_identity = generate_sarif_finding(finding, rule_id)
        partial_fingerprints = dict(semantic_identity["partialFingerprints"])
        partial_fingerprints["primaryLocationLineHash"] = _primary_line_hash(code_slice)
        results.append(
            {
                "ruleId": rule_id,
                "partialFingerprints": partial_fingerprints,
                "level": sarif_level_for_cwe(finding.cwe_candidate),
                "message": {
                    "text": (
                        f"[{finding.finding_id}] Missing {finding.missing_control} at "
                        f"{artifact_uri}:{finding.line_start}. {rem['rationale']}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri, "uriBaseId": SARIF_SOURCE_ROOT_ID},
                            "region": {
                                "startLine": finding.line_start,
                                "endLine": finding.line_end,
                                "snippet": {"text": code_slice},
                            },
                        }
                    }
                ],
                "fixes": [
                    {
                        "description": {
                            "text": (
                                "Apply WordPress-idiomatic defensive controls: "
                                + ", ".join(rem["defensive_controls"])
                            )
                        },
                        "artifactChanges": [
                            {
                                "artifactLocation": {"uri": artifact_uri, "uriBaseId": SARIF_SOURCE_ROOT_ID},
                                "replacements": [
                                    {
                                        "deletedRegion": {
                                            "startLine": finding.line_start,
                                            "endLine": finding.line_end,
                                        },
                                        "insertedContent": {"text": rem["patch_recommendation"]},
                                    }
                                ],
                            }
                        ],
                    }
                ],
                "properties": {
                    "finding_id": finding.finding_id,
                    "plugin_slug": finding.plugin_slug,
                    "version": finding.version,
                    "auth_context": finding.auth_context,
                    "dedupe_verdict": dedupe.verdict.value if dedupe else "NOT_RUN",
                    "submission_stamp": dedupe.stamp if dedupe else "",
                    "re_audit_watch": dedupe.re_audit_watch if dedupe else "",
                    "review_target_seconds": 30,
                    # Typed metadata from CandidatePath (for Cog 4 gate transparency)
                    "attack_roles": getattr(finding, "attack_roles", []),
                    "taint_in": getattr(finding, "taint_in", []),
                    "taint_out": getattr(finding, "taint_out", []),
                    "contexts_removed": getattr(finding, "contexts_removed", []),
                    "contexts_preserved": getattr(finding, "contexts_preserved", []),
                    "halting": getattr(finding, "halting", "not_applicable"),
                    "dominance_required": getattr(finding, "dominance_required", "not_applicable"),
                    "object_binding_required": getattr(finding, "object_binding_required", []),
                    "preconditions": getattr(finding, "preconditions", []),
                    "kill_evidence": getattr(finding, "kill_evidence", []),
                    "park_conditions": getattr(finding, "park_conditions", []),
                    "false_positive_traps": getattr(finding, "false_positive_traps", []),
                    "false_negative_traps": getattr(finding, "false_negative_traps", []),
                    "fixture_shapes": getattr(finding, "fixture_shapes", []),
                },
            }
        )

    doc: dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cog6-export",
                        "version": "0.1.0",
                        "informationUri": "https://example.invalid/cog6-export",
                        "rules": [rules_by_id[key] for key in sorted(rules_by_id)],
                    }
                },
                "properties": {
                    "workspace_id": manifest.workspace_id,
                    "archive_sha256": manifest.archive_sha256,
                },
                "originalUriBaseIds": {SARIF_SOURCE_ROOT_ID: {"uri": "./"}},
                "results": results,
            }
        ],
    }
    _maybe_validate_sarif(doc)
    return doc


def _maybe_validate_sarif(doc: dict[str, Any]) -> None:
    """Validate minimal SARIF 2.1.0 contract (uses jsonschema if installed)."""
    minimal_schema: dict[str, Any] = {
        "type": "object",
        "required": ["version", "runs"],
        "properties": {
            "version": {"const": "2.1.0"},
            "runs": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["tool", "results"],
                    "properties": {
                        "tool": {"type": "object", "required": ["driver"]},
                        "results": {"type": "array"},
                    },
                },
            },
        },
    }
    try:
        import jsonschema  # type: ignore[import-untyped]
    except ImportError:
        return
    jsonschema.validate(instance=doc, schema=minimal_schema)


def export_sarif(
    findings: list[SurvivorFinding],
    manifest: WorkspaceManifest,
    out_path: Path | str,
    dedupe_map: dict[str, DedupeResult] | None = None,
) -> Path:
    """Write SARIF 2.1.0 findings file (`findings.sarif`)."""
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    doc = build_sarif_document(findings, manifest, dedupe_map)
    target.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target
