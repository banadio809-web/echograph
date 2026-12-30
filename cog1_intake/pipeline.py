"""End-to-end orchestration pipeline for Cog 1."""

from __future__ import annotations

import shutil
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .artifact_ledger import append_intake_event, tree_sha256
from .canonicalizer import (
    compare_versions,
    directory_slug_hint,
    normalize_version,
    resolve_canonical_plugin,
)
from .errors import Cog1Error, FetchError
from .fetcher import (
    PluginMetadata,
    compute_sha256,
    download_zip,
    enforce_readonly,
    fetch_plugin_metadata,
    safe_extract_zip,
    temp_workspace,
)
from .manifest import build_manifest, write_manifest_immutable
from .noise_filter import filter_workspace

if TYPE_CHECKING:
    from wp_audit_harness.storage_ports import StorageContext


@dataclass(frozen=True)
class IntakeRequest:
    out_dir: Path
    slug: str | None = None
    zip_path: Path | None = None
    source_dir: Path | None = None
    expected_version: str | None = None
    offline: bool = False
    timeout: int = 30
    wpharness_home: Path | None = None
    storage_context: StorageContext | None = None
    # Latest-version checker: None derives from offline (check when online).
    # A callable receives (slug, timeout) and returns a version string or None.
    check_latest_version: bool | None = None
    latest_version_fetcher: Any | None = None
    latest_version_timeout: int = 15
    # Injected WP.org slug->version metadata (batch/driver supplied). When
    # present it takes precedence over the live fetch and records source
    # "metadata_override", so offline batch runs still get a verdict.
    latest_version_override: str | None = None


@dataclass(frozen=True)
class IntakeResult:
    slug: str
    version: str
    workspace_path: Path
    manifest_path: Path
    manifest: dict[str, object]
    run_id: str
    disposition: str
    artifact_id: bytes | None = None
    artifact_sha256: str | None = None
    artifact_size_bytes: int = 0
    artifact_blob_sha256: str | None = None
    latest_version_check: dict[str, object] = field(default_factory=dict)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _default_latest_version_fetcher(slug: str, timeout: int) -> str | None:
    metadata = fetch_plugin_metadata(slug, timeout=timeout)
    return metadata.version or None


def check_latest_version(
    slug: str,
    scanned_version: str,
    *,
    fetcher: Any | None = None,
    timeout: int = 15,
    override_version: str | None = None,
) -> dict[str, Any]:
    """Compare the scanned version with the latest published WP.org version.

    Fail-closed: any lookup/parsing failure yields status=unknown (never
    current), so a stale ZIP can never look verified when unconfirmed.
    Precedence: explicit override -> injected fetcher -> WP.org API.
    """
    base: dict[str, Any] = {
        "status": "unknown",
        "reason": "not_checked",
        "scanned_version": normalize_version(scanned_version),
        "latest_version": None,
        "source": None,
        "checked_at": None,
    }
    latest: str | None = None
    source: str | None = None
    if override_version:
        latest = normalize_version(str(override_version))
        source = "metadata_override"
    else:
        fn = fetcher or _default_latest_version_fetcher
        try:
            raw = fn(slug, timeout)
        except Exception as exc:  # lookup failure is unknown, not current
            base["reason"] = f"lookup_failed:{type(exc).__name__}"
            base["checked_at"] = _utc_now()
            return base
        if not raw:
            base["reason"] = "not_found_on_wp_org"
            base["checked_at"] = _utc_now()
            return base
        latest = normalize_version(str(raw))
        source = "wp_org" if fetcher is None else "injected_fetcher"
    if not latest:
        base["reason"] = "empty_latest_version"
        base["checked_at"] = _utc_now()
        return base
    cmp = compare_versions(base["scanned_version"], latest)
    if cmp is None:
        return {
            **base,
            "reason": "unparseable_version",
            "latest_version": latest,
            "source": source,
            "checked_at": _utc_now(),
        }
    status = "current" if cmp == 0 else "outdated" if cmp < 0 else "ahead"
    reason = {
        "current": "scanned_version_matches_latest",
        "outdated": "scanned_version_older_than_latest",
        "ahead": "scanned_version_newer_than_latest",
    }[status]
    return {
        **base,
        "status": status,
        "reason": reason,
        "latest_version": latest,
        "source": source,
        "checked_at": _utc_now(),
    }


def _copy_source_dir_safely(src: Path, dst: Path) -> None:
    """Copy a local directory fixture without following symlinks."""
    dst.mkdir(parents=True, exist_ok=True)
    for item in src.iterdir():
        if item.is_symlink():
            raise Cog1Error(
                f"Symlink rejected in local directory fixture: {item}",
                code="ERR_UNSAFE_ARCHIVE",
            )
        target = dst / item.name
        if item.is_dir():
            _copy_source_dir_safely(item, target)
        elif item.is_file():
            shutil.copy2(item, target)


def run_intake(req: IntakeRequest) -> IntakeResult:
    """Execute Cog 1 fail-closed: fetch/ingest -> extract -> canonicalize -> filter -> lock RO."""
    sources_given = sum(x is not None for x in (req.zip_path, req.source_dir))
    if sources_given > 1:
        raise Cog1Error("Provide at most one of zip_path or source_dir", code="ERR_INVALID_INPUT")
    if sources_given == 0 and not req.slug:
        raise Cog1Error("Must provide slug, zip_path, or source_dir", code="ERR_INVALID_INPUT")
    if req.offline and sources_given == 0:
        raise Cog1Error("Offline mode requires --zip or --dir", code="ERR_INVALID_INPUT")

    metadata: PluginMetadata | None = None
    zip_sha256: str | None = None
    warnings: list[str] = []
    source_url: str | None = None
    source_kind = "directory"

    with temp_workspace(prefix="cog1_stage_") as staging_dir:
        staged_zip: Path | None = None

        if req.slug and not req.offline:
            metadata = fetch_plugin_metadata(req.slug, timeout=req.timeout)
            expected_version = req.expected_version or metadata.version
        else:
            expected_version = req.expected_version

        if req.zip_path is not None:
            if not req.zip_path.is_file():
                raise FetchError(f"Local zip not found: {req.zip_path}")
            zip_sha256 = compute_sha256(req.zip_path)
            source_url = None
            source_kind = "zip"
            staged_zip = req.zip_path
            extracted_root = safe_extract_zip(staged_zip, staging_dir / "extract")
        elif req.source_dir is not None:
            if not req.source_dir.is_dir():
                raise FetchError(f"Local directory not found: {req.source_dir}")
            # Preserve the source directory name as the package segment so
            # the directory-slug hint survives (mirrors ZIP top-folder).
            src_name = req.source_dir.resolve().name
            extracted_root = staging_dir / "extract" / src_name if src_name else staging_dir / "extract"
            _copy_source_dir_safely(req.source_dir, extracted_root)
        else:
            assert metadata is not None
            if not metadata.download_link:
                raise FetchError(f"WP.org API response missing download_link for {metadata.slug!r}")
            staged_zip = staging_dir / f"{metadata.slug}.zip"
            zip_sha256 = download_zip(metadata.download_link, staged_zip, timeout=req.timeout)
            source_url = metadata.download_link
            source_kind = "zip"
            extracted_root = safe_extract_zip(staged_zip, staging_dir / "extract")

        content_sha256 = zip_sha256 or tree_sha256(extracted_root)

        # Resolve canonical slug & main plugin header with strict version-lock.
        canonical_slug, chosen, canon_warnings = resolve_canonical_plugin(
            extracted_root,
            requested_slug=metadata.slug if metadata else req.slug,
            expected_version=expected_version,
        )

        # Online ZIP/directory intake: fetch WP.org metadata by canonical
        # slug so active_installs/last_updated/wp_org_listed reach the
        # manifest (Cog 2 eligibility). Fail-closed: fetch failure leaves
        # metadata None (installs unknown = 0 downstream, never invented).
        if metadata is None and not req.offline:
            try:
                metadata = fetch_plugin_metadata(canonical_slug, timeout=req.timeout)
            except Exception:
                metadata = None
        warnings.extend(canon_warnings)

        resolved_version = normalize_version(chosen.header.version or expected_version or "")

        # Run deterministic noise/vendor/SDK/test exclusion filter.
        filt = filter_workspace(extracted_root)
        warnings.extend(filt.warnings)

        # Materialize a content-addressed, read-only workspace under out_dir/workspaces/.
        out_root = req.out_dir.resolve()
        out_root.mkdir(parents=True, exist_ok=True)
        run_id = str(uuid.uuid4())
        final_workspace = out_root / "workspaces" / (
            f"{canonical_slug}-{resolved_version}-{content_sha256[:16]}"
        )
        final_manifest_path = out_root / "manifests" / f"{run_id}.json"

        if final_workspace.exists():
            if tree_sha256(final_workspace) != tree_sha256(extracted_root):
                raise Cog1Error(
                    f"Existing artifact workspace failed integrity verification: {final_workspace}",
                    code="ERR_ARTIFACT_INTEGRITY",
                )
            enforce_readonly(final_workspace)
        else:
            final_workspace.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(extracted_root, final_workspace, symlinks=False)
            enforce_readonly(final_workspace)

        event = append_intake_event(
            out_root / "intake_ledger.jsonl",
            run_id=run_id,
            slug=canonical_slug,
            version=resolved_version,
            last_updated=metadata.last_updated if metadata else None,
            source_url=source_url,
            zip_sha256=zip_sha256,
            content_sha256=content_sha256,
            source_kind=source_kind,
        )
        if event["disposition"] == "same_version_reupload":
            warnings.append("Same-version content change detected; preserve and re-analyze this artifact.")

        # Latest-version checker: confirm the ZIP is the current WP.org
        # release. Offline runs use the injected override when supplied.
        do_check = (
            req.check_latest_version
            if req.check_latest_version is not None
            else (req.latest_version_override is not None or not req.offline)
        )
        if metadata is not None and metadata.version and req.latest_version_override is None:
            # Slug-resolved intake already fetched authoritative metadata.
            latest_check = check_latest_version(
                canonical_slug,
                resolved_version,
                override_version=metadata.version,
            )
            latest_check["source"] = "wp_org"
        elif do_check:
            latest_check = check_latest_version(
                canonical_slug,
                resolved_version,
                fetcher=req.latest_version_fetcher,
                timeout=req.latest_version_timeout,
                override_version=req.latest_version_override,
            )
        else:
            latest_check = {
                "status": "unknown",
                "reason": "offline_not_checked",
                "scanned_version": resolved_version,
                "latest_version": None,
                "source": None,
                "checked_at": None,
            }
        if latest_check["status"] == "outdated":
            warnings.append(
                f"Scanned version {resolved_version} is outdated; "
                f"latest WP.org version is {latest_check['latest_version']}."
            )
        elif latest_check["status"] == "ahead":
            warnings.append(
                f"Scanned version {resolved_version} is ahead of latest WP.org "
                f"version {latest_check['latest_version']}."
            )
        elif latest_check["status"] == "unknown":
            warnings.append(
                f"Latest-version check unknown for {canonical_slug}: {latest_check['reason']}."
            )

        manifest = build_manifest(
            slug=canonical_slug,
            version=resolved_version,
            zip_sha256=zip_sha256,
            main_plugin_file=chosen.rel_path,
            plugin_name=chosen.header.plugin_name,
            active_installs_live=metadata.active_installs if metadata else None,
            last_updated=metadata.last_updated if metadata else None,
            wp_org_listed=bool(metadata.wp_org_listed) if metadata else False,
            workspace_path=str(final_workspace),
            included_php_files=filt.included_php_files,
            excluded_paths=filt.excluded_paths,
            vendor_hashes=filt.vendor_hashes,
            warnings=warnings,
            latest_version_check=latest_check,
        )
        write_manifest_immutable(manifest, final_manifest_path)

    storage_context = req.storage_context
    owns_storage_context = False
    if storage_context is None and req.wpharness_home is not None:
        from wp_audit_harness.storage_ports import StorageContext

        storage_context = StorageContext.open(req.wpharness_home)
        owns_storage_context = True

    artifact_id: bytes | None = None
    artifact_size_bytes = 0
    artifact_blob_sha256: str | None = None
    try:
        if storage_context is not None:
            source_to_store = req.zip_path or req.source_dir or staged_zip
            if source_to_store is not None and storage_context.artifact_id is None:
                storage_context.store_source(source_to_store)
            storage_context.record_intake(
                slug=canonical_slug,
                version=resolved_version,
                sha256_hex=content_sha256,
                source="wp_org" if source_url else "local",
                upstream_last_updated=metadata.last_updated if metadata else None,
            )
            artifact_id = storage_context.artifact_id
            artifact_size_bytes = int(storage_context.artifact_size_bytes or 0)
            artifact_blob_sha256 = storage_context.source_blob_sha256
        else:
            from wp_audit_harness.storage_adr import derive_artifact_id

            artifact_id = derive_artifact_id(content_sha256)
            source_root = req.source_dir if req.source_dir is not None else staged_zip
            if source_root is not None and source_root.is_file():
                artifact_size_bytes = source_root.stat().st_size
            else:
                tree_root = req.source_dir if req.source_dir is not None else extracted_root
                artifact_size_bytes = sum(item.stat().st_size for item in tree_root.rglob("*") if item.is_file())
    finally:
        if owns_storage_context and storage_context is not None:
            storage_context.close()

    return IntakeResult(
        slug=canonical_slug,
        version=resolved_version,
        workspace_path=final_workspace,
        manifest_path=final_manifest_path,
        manifest=manifest,
        run_id=run_id,
        disposition=str(event["disposition"]),
        artifact_id=artifact_id,
        artifact_sha256=content_sha256,
        artifact_size_bytes=artifact_size_bytes,
        artifact_blob_sha256=artifact_blob_sha256,
        latest_version_check=dict(manifest.get("latest_version_check") or {}),
    )
