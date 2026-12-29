"""Upload-executability and path-normalization model (Plan 12 foundation).

Classifies upload/file/archive candidates by filename extension, MIME source,
validation enforcement, destination accessibility, and path containment.

Feature flag: ``upload_executability_path_model`` (env
``WP_AUDIT_UPLOAD_EXECUTABILITY_PATH_MODEL=1``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "upload_executability_path_model"
FLAG_ENV = "WP_AUDIT_UPLOAD_EXECUTABILITY_PATH_MODEL"

PHP_EXTENSIONS = frozenset({"php", "php3", "php4", "php5", "php7", "phtml", "phar", "pht"})
SENSITIVE_FILES = frozenset({"wp-config.php", ".htaccess", "web.config", "index.php", ".user.ini"})


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _receipt(record: dict[str, Any]) -> str:
    return _sha256(json.dumps({k: v for k, v in record.items() if k != "receipt"}, sort_keys=True, separators=(",", ":")))


def _extension(filename: str) -> str:
    name = filename.replace("\\", "/").rsplit("/", 1)[-1]
    if "." not in name:
        return ""
    return name.rsplit(".", 1)[-1].lower()


def classify_upload(
    candidate_id: str,
    *,
    filename: str,
    filename_domain: str = "attacker",
    mime_source: str = "attacker",
    validation: str | None = None,
    enforced: bool = False,
    allowed_extensions: list[str] | None = None,
    destination: str = "/wp-content/uploads/",
    web_accessible: bool = True,
) -> list[dict[str, Any]]:
    """Return upload-related validation and file-candidate records."""
    records: list[dict[str, Any]] = []
    ext = _extension(filename)
    extensions = [ext] if ext else []
    validation_record: dict[str, Any] | None = None
    bypass_class: str | None = None
    verdict = "php_upload" if ext in PHP_EXTENSIONS else "limited_upload"

    if validation is not None:
        strictness = "enforced" if enforced else "return_ignored"
        allowed = [str(e).lower().lstrip(".") for e in (allowed_extensions or [])]
        if validation == "wp_check_filetype" and enforced and allowed and ext not in allowed:
            verdict = "killed"
            bypass_class = None
        elif validation in {"wp_check_filetype", "extension_allowlist"} and not enforced:
            verdict = "php_upload" if ext in PHP_EXTENSIONS else "limited_upload"
            bypass_class = "validation_return_ignored"
        elif validation == "attacker_mime" and ext in PHP_EXTENSIONS:
            verdict = "php_upload"
            bypass_class = "attacker_supplied_mime"
        else:
            verdict = "php_upload" if ext in PHP_EXTENSIONS else "limited_upload"
        validation_record = {
            "schema_version": SCHEMA_VERSION,
            "record_type": "upload_validation",
            "candidate_id": candidate_id,
            "check_kind": validation,
            "strictness": strictness,
            "return_used": enforced,
            "bypass_class": bypass_class,
        }
        validation_record["receipt"] = _receipt(validation_record)
        records.append(validation_record)

    if verdict == "php_upload" and not web_accessible:
        verdict = "unknown"
        unknown_reason = "destination_not_web_accessible"
    elif verdict == "php_upload":
        unknown_reason = None
    elif verdict == "limited_upload":
        unknown_reason = None
    else:
        unknown_reason = None

    candidate = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "file_candidate",
        "candidate_id": candidate_id,
        "actor": "unknown",
        "operation": "upload",
        "filename_domain": filename_domain,
        "extension_domain": extensions,
        "mime_source": mime_source,
        "destination": destination,
        "predictable_url": filename_domain == "attacker",
        "verdict": verdict,
        "unknown_reason": unknown_reason,
    }
    candidate["receipt"] = _receipt(candidate)
    records.append(candidate)
    return records


def classify_path(
    candidate_id: str,
    *,
    prefix: str,
    attacker_segments: list[str],
    normalization: str = "none",
    containment_checked: bool = False,
    sensitive_directory: bool = False,
) -> dict[str, Any]:
    """Classify path traversal/containment for a read, delete, or include."""
    segments = [str(s) for s in attacker_segments]
    has_traversal = any(seg in {"..", "."} or "/" in seg or "\\" in seg for seg in segments)
    filename = segments[-1] if segments else ""
    traversal_killed = False
    containment_proof = False
    verdict = "path_traversal" if has_traversal else "file_access"

    if normalization == "realpath" and containment_checked:
        traversal_killed = True
        containment_proof = True
        verdict = "killed"
    elif normalization == "basename":
        traversal_killed = True
        if sensitive_directory and filename in SENSITIVE_FILES:
            verdict = "arbitrary_sensitive_filename"
        elif has_traversal:
            verdict = "traversal_killed"
        else:
            verdict = "arbitrary_filename"
    elif has_traversal:
        verdict = "path_traversal"

    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "path_domain",
        "candidate_id": candidate_id,
        "prefix": prefix,
        "attacker_segments": segments,
        "normalization": normalization,
        "containment_proof": containment_proof,
        "traversal_killed": traversal_killed,
        "verdict": verdict,
    }
    record["receipt"] = _receipt(record)
    return record


def classify_zip_entry(
    candidate_id: str,
    *,
    entry_name: str,
    extraction_checks_entries: bool = True,
) -> dict[str, Any]:
    """Classify a ZIP entry for zip-slip traversal."""
    normalized = entry_name.replace("\\", "/")
    segments = [s for s in normalized.split("/") if s]
    is_traversal = ".." in segments or normalized.startswith("/") or (len(normalized) > 1 and normalized[1] == ":")
    if is_traversal and extraction_checks_entries:
        verdict = "killed"
    elif is_traversal:
        verdict = "zip_slip"
    else:
        verdict = "safe_entry"
    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "file_candidate",
        "candidate_id": candidate_id,
        "actor": "unknown",
        "operation": "archive_extract",
        "filename_domain": "attacker",
        "extension_domain": [_extension(entry_name)],
        "mime_source": "server_inspection",
        "destination": "archive_root",
        "predictable_url": False,
        "verdict": verdict,
        "unknown_reason": None,
    }
    record["receipt"] = _receipt(record)
    return record


def validate_file_model_record(record: dict[str, Any]) -> None:
    record_type = record.get("record_type")
    required_by_type = {
        "file_candidate": {
            "candidate_id", "actor", "operation", "filename_domain", "extension_domain",
            "mime_source", "destination", "predictable_url", "verdict",
        },
        "path_domain": {
            "candidate_id", "prefix", "attacker_segments", "normalization", "containment_proof",
        },
        "upload_validation": {
            "candidate_id", "check_kind", "strictness", "return_used", "bypass_class",
        },
    }
    if record_type not in required_by_type:
        raise ValueError("unknown file-model record_type")
    missing = sorted(required_by_type[record_type] - set(record))
    if missing:
        raise ValueError(f"file-model {record_type} missing fields: {', '.join(missing)}")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported file-model schema_version")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="kind", required=True)
    up = sub.add_parser("upload")
    up.add_argument("--candidate-id", default="candidate")
    up.add_argument("--filename", required=True)
    up.add_argument("--mime-source", default="attacker")
    up.add_argument("--validation", default=None)
    up.add_argument("--enforced", action="store_true")
    up.add_argument("--allowed-extension", action="append", default=[])
    up.add_argument("--out", type=Path, default=None)
    path_p = sub.add_parser("path")
    path_p.add_argument("--candidate-id", default="candidate")
    path_p.add_argument("--prefix", required=True)
    path_p.add_argument("--segment", action="append", default=[])
    path_p.add_argument("--normalization", default="none")
    path_p.add_argument("--containment-checked", action="store_true")
    path_p.add_argument("--sensitive-directory", action="store_true")
    path_p.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    if args.kind == "upload":
        records = classify_upload(
            args.candidate_id, filename=args.filename, mime_source=args.mime_source,
            validation=args.validation, enforced=args.enforced,
            allowed_extensions=args.allowed_extension,
        )
    else:
        records = [classify_path(
            args.candidate_id, prefix=args.prefix, attacker_segments=args.segment,
            normalization=args.normalization, containment_checked=args.containment_checked,
            sensitive_directory=args.sensitive_directory,
        )]
    lines = []
    for record in records:
        validate_file_model_record(record)
        lines.append(json.dumps(record, sort_keys=True))
    text = "\n".join(lines) + "\n"
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    print(text.rstrip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
