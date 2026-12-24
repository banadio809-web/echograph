"""Cog 1: Intake, Canonicalizer & Noise Filter."""

from __future__ import annotations

from .canonicalizer import (
    FORBIDDEN_SLUGS,
    PluginCandidate,
    PluginHeader,
    normalize_version,
    parse_plugin_header,
    resolve_canonical_plugin,
    validate_slug,
)
from .errors import (
    Cog1Error,
    FetchError,
    HeaderNotFoundError,
    InvalidSlugError,
    ManifestValidationError,
    MultiPluginError,
    UnsafeArchiveError,
    VersionMismatchError,
)
from .fetcher import (
    PluginMetadata,
    compute_sha256,
    download_zip,
    enforce_readonly,
    evict_cached_zip,
    is_valid_zip_archive,
    fetch_plugin_metadata,
    make_writable_tree,
    safe_extract_zip,
    temp_workspace,
    validate_zip_archive,
)
from .manifest import (
    SCHEMA_VERSION,
    build_manifest,
    validate_manifest,
    write_manifest_immutable,
)
from .noise_filter import FilterResult, filter_workspace
from .pipeline import IntakeRequest, IntakeResult, run_intake

__all__ = [
    "FORBIDDEN_SLUGS",
    "SCHEMA_VERSION",
    "Cog1Error",
    "FetchError",
    "FilterResult",
    "HeaderNotFoundError",
    "IntakeRequest",
    "IntakeResult",
    "InvalidSlugError",
    "ManifestValidationError",
    "MultiPluginError",
    "PluginCandidate",
    "PluginHeader",
    "PluginMetadata",
    "UnsafeArchiveError",
    "VersionMismatchError",
    "build_manifest",
    "compute_sha256",
    "download_zip",
    "evict_cached_zip",
    "is_valid_zip_archive",
    "validate_zip_archive",
    "enforce_readonly",
    "fetch_plugin_metadata",
    "filter_workspace",
    "make_writable_tree",
    "normalize_version",
    "parse_plugin_header",
    "resolve_canonical_plugin",
    "run_intake",
    "safe_extract_zip",
    "temp_workspace",
    "validate_manifest",
    "validate_slug",
    "write_manifest_immutable",
]
