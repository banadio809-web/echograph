"""Immutable, schema-validated workspace_manifest.json builder and atomic writer."""

from __future__ import annotations

import json
import os
import re
import uuid
from pathlib import Path
from typing import Any

from .canonicalizer import FORBIDDEN_SLUGS
from .errors import ManifestValidationError

SCHEMA_VERSION = "1.0.0"
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_ALLOWED_EXCLUSION_REASONS = frozenset(
    {"vendor", "sdk", "test", "non_php", "dotdir", "node_modules", "build"}
)
_REQUIRED_KEYS = (
    "schema_version",
    "slug",
    "version",
    "zip_sha256",
    "main_plugin_file",
    "plugin_name",
    "active_installs_live",
    "last_updated",
    "wp_org_listed",
    "workspace_path",
    "included_php_files",
    "excluded_paths",
    "vendor_hashes",
    "warnings",
)

# Optional keys: build_manifest always emits them, but legacy manifests
# predate the latest-version check and the JSON schema does not require
# the field, so validation must accept its absence.
_OPTIONAL_KEYS = (
    "latest_version_check",
)


def _schema_path() -> Path:
    return Path(__file__).resolve().parent.parent / "schema" / "workspace_manifest.schema.json"


def build_manifest(
    *,
    slug: str,
    version: str,
    zip_sha256: str | None,
    main_plugin_file: str,
    plugin_name: str,
    active_installs_live: int | None,
    last_updated: str | None,
    wp_org_listed: bool,
    workspace_path: str,
    included_php_files: list[dict[str, Any]],
    excluded_paths: list[dict[str, str]],
    vendor_hashes: list[dict[str, str | None]],
    warnings: list[str],
    latest_version_check: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct a deterministically sorted workspace manifest dict."""
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "slug": slug,
        "version": version,
        "zip_sha256": zip_sha256,
        "main_plugin_file": main_plugin_file,
        "plugin_name": plugin_name,
        "active_installs_live": active_installs_live,
        "last_updated": last_updated,
        "wp_org_listed": wp_org_listed,
        "workspace_path": workspace_path,
        "included_php_files": sorted(included_php_files, key=lambda r: str(r["path"])),
        "excluded_paths": sorted(excluded_paths, key=lambda r: (r["path"], r["reason"])),
        "vendor_hashes": sorted(
            vendor_hashes, key=lambda r: (str(r["library"]), str(r["source"]))
        ),
        "warnings": list(warnings),
        "latest_version_check": latest_version_check or {
            "status": "unknown",
            "reason": "not_checked",
            "scanned_version": version,
            "latest_version": None,
            "source": None,
            "checked_at": None,
        },
    }
    validate_manifest(manifest)
    return manifest


def _builtin_validate(manifest: dict[str, Any]) -> None:
    if not isinstance(manifest, dict):
        raise ManifestValidationError("Manifest must be a JSON object")

    missing = [k for k in _REQUIRED_KEYS if k not in manifest]
    if missing:
        raise ManifestValidationError(f"Manifest missing required keys: {missing}")

    extra = sorted(set(manifest.keys()) - set(_REQUIRED_KEYS) - set(_OPTIONAL_KEYS))
    if extra:
        raise ManifestValidationError(f"Manifest contains unexpected keys: {extra}")

    if manifest["schema_version"] != SCHEMA_VERSION:
        raise ManifestValidationError(f"Unsupported schema_version: {manifest['schema_version']!r}")

    slug = manifest["slug"]
    if not isinstance(slug, str) or not _SLUG_RE.match(slug) or slug in FORBIDDEN_SLUGS:
        raise ManifestValidationError(f"Invalid manifest slug: {slug!r}")

    if manifest["zip_sha256"] is not None:
        if not isinstance(manifest["zip_sha256"], str) or not _SHA256_RE.match(manifest["zip_sha256"]):
            raise ManifestValidationError(f"Invalid zip_sha256: {manifest['zip_sha256']!r}")

    for item in manifest["included_php_files"]:
        if not isinstance(item, dict) or set(item.keys()) != {"path", "size_bytes", "sha256"}:
            raise ManifestValidationError(f"Invalid included_php_files entry: {item!r}")
        if not isinstance(item["sha256"], str) or not _SHA256_RE.match(item["sha256"]):
            raise ManifestValidationError(f"Invalid file sha256: {item!r}")

    for item in manifest["excluded_paths"]:
        if not isinstance(item, dict) or set(item.keys()) != {"path", "reason"}:
            raise ManifestValidationError(f"Invalid excluded_paths entry: {item!r}")
        if item["reason"] not in _ALLOWED_EXCLUSION_REASONS:
            raise ManifestValidationError(f"Invalid exclusion reason: {item['reason']!r}")

    for item in manifest["vendor_hashes"]:
        if not isinstance(item, dict) or set(item.keys()) != {"library", "version", "source", "sha256"}:
            raise ManifestValidationError(f"Invalid vendor_hashes entry: {item!r}")
        if not isinstance(item["sha256"], str) or not _SHA256_RE.match(item["sha256"]):
            raise ManifestValidationError(f"Invalid vendor sha256: {item!r}")

    check = manifest.get("latest_version_check")
    if check is None:
        # Legacy manifests predate the latest-version check; the JSON
        # schema also treats the field as optional. Missing = not checked.
        return
    if not isinstance(check, dict) or set(check.keys()) != {
        "status", "reason", "scanned_version", "latest_version", "source", "checked_at"
    }:
        raise ManifestValidationError(f"Invalid latest_version_check entry: {check!r}")
    if check["status"] not in {"current", "outdated", "ahead", "unknown"}:
        raise ManifestValidationError(f"Invalid latest_version_check status: {check['status']!r}")


def validate_manifest(manifest: dict[str, Any]) -> None:
    """Validate manifest: built-in structural checks + plane schema check (S8)."""
    _builtin_validate(manifest)
    sp = _schema_path()
    if not sp.is_file():
        raise ManifestValidationError(f"Manifest schema missing: {sp}")
    from policies.loader import PolicyLoadError, PolicyValidationError, validate_document

    try:
        validate_document(manifest, sp, label="workspace manifest")
    except PolicyValidationError as exc:
        raise ManifestValidationError(f"Manifest schema validation failed: {exc}") from exc
    except PolicyLoadError as exc:
        raise ManifestValidationError(str(exc)) from exc


def write_manifest_immutable(manifest: dict[str, Any], out_path: Path) -> Path:
    """Atomically write workspace_manifest.json with deterministic formatting and mode 0444."""
    validate_manifest(manifest)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists():
        raise ManifestValidationError(f"Refusing to overwrite immutable manifest: {out_path}")
    tmp_path = out_path.with_name(f".{out_path.name}.{uuid.uuid4().hex}.tmp")
    encoded = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    try:
        with tmp_path.open("xb") as handle:
            handle.write(encoded.encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o444)
        try:
            os.link(tmp_path, out_path)
        except FileExistsError as exc:
            raise ManifestValidationError(
                f"Refusing to overwrite immutable manifest: {out_path}"
            ) from exc
        os.chmod(tmp_path, 0o644)
        tmp_path.unlink()
        os.chmod(out_path, 0o444)
    finally:
        tmp_path.unlink(missing_ok=True)
    return out_path
