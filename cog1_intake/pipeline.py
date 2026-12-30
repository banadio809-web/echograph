"""End-to-end orchestration pipeline for Cog 1."""

from __future__ import annotations

import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .artifact_ledger import append_intake_event, scan_tree, tree_sha256, tree_sha256_and_size
from .canonicalizer import normalize_version, resolve_canonical_plugin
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
            extracted_root = staging_dir / "extract"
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

        extracted_size_bytes = 0
        extracted_tree_sha: str | None = None
        # One scan: tree digest + size, per-file manifest hashes, header heads.
        _scan = scan_tree(extracted_root)
        extracted_tree_sha = _scan.tree_sha256
        extracted_size_bytes = _scan.total_size
        if zip_sha256:
            content_sha256 = zip_sha256
        else:
            content_sha256 = _scan.tree_sha256

        # Resolve canonical slug & main plugin header with strict version-lock.
        canonical_slug, chosen, canon_warnings = resolve_canonical_plugin(
            extracted_root,
            requested_slug=metadata.slug if metadata else req.slug,
            expected_version=expected_version,
            scan=_scan,
        )
        warnings.extend(canon_warnings)

        resolved_version = normalize_version(chosen.header.version or expected_version or "")

        # Run deterministic noise/vendor/SDK/test exclusion filter.
        filt = filter_workspace(extracted_root, scan=_scan)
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
            # Reuse the extracted-tree hash computed above for directory
            # sources; zip sources were not tree-hashed yet (content id is
            # the zip hash), so hash extracted_root only in that case, and
            # always verify the on-disk final workspace once.
            if tree_sha256(final_workspace) != extracted_tree_sha:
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
                if extracted_tree_sha is not None:
                    artifact_size_bytes = extracted_size_bytes
                else:
                    tree_root = req.source_dir if req.source_dir is not None else extracted_root
                    _h, artifact_size_bytes = tree_sha256_and_size(tree_root)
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
    )
