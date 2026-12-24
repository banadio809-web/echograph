"""Structured fail-closed exceptions for Cog 1."""

from __future__ import annotations


class Cog1Error(Exception):
    """Base error with a stable machine-readable error code."""

    code: str = "ERR_COG1"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code


class FetchError(Cog1Error):
    code = "ERR_FETCH_FAILED"


class UnsafeArchiveError(Cog1Error):
    code = "ERR_UNSAFE_ARCHIVE"


class InvalidSlugError(Cog1Error):
    code = "ERR_INVALID_SLUG"


class HeaderNotFoundError(Cog1Error):
    code = "ERR_HEADER_NOT_FOUND"


class MultiPluginError(Cog1Error):
    code = "ERR_MULTI_PLUGIN"


class VersionMismatchError(Cog1Error):
    code = "ERR_VERSION_MISMATCH"


class ManifestValidationError(Cog1Error):
    code = "ERR_MANIFEST_INVALID"
