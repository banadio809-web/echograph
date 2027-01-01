"""WP.org Plugin Info API fetcher, SHA-256 integrity verifier, and safe zip extractor."""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import os
import posixpath
import shutil
import stat
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .canonicalizer import normalize_version
from .errors import FetchError, InvalidSlugError, UnsafeArchiveError

WP_ORG_API_URL = "https://api.wordpress.org/plugins/info/1.2/"
DEFAULT_TIMEOUT_SECONDS = 30
DEFAULT_MAX_ZIP_BYTES = 100 * 1024 * 1024  # 100 MiB
DEFAULT_MAX_EXTRACTED_BYTES = 512 * 1024 * 1024  # 512 MiB
DEFAULT_MAX_ARCHIVE_ENTRIES = 25_000
SYMLINK_MODE_MASK = 0o170000
SYMLINK_MODE_TYPE = 0o120000
USER_AGENT = "cog1-intake/1.0 (+defensive-static-analysis)"


@dataclass(frozen=True)
class PluginMetadata:
    slug: str
    name: str
    version: str
    active_installs: int | None
    last_updated: str | None
    download_link: str | None
    wp_org_listed: bool = True


def compute_sha256(path: Path) -> str:
    """Stream-compute SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compute_bytes_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_api_slug(slug: str) -> str:
    normalized = slug.strip().lower()
    if not normalized or "/" in normalized or "\\" in normalized or ".." in normalized:
        raise InvalidSlugError(f"Invalid slug for WP.org API lookup: {slug!r}")
    return normalized


_VERSION_PARTS_RE = re.compile(r"^\d+(?:\.\d+){0,5}$")


def _numeric_version_key(value: str) -> tuple[int, ...] | None:
    cleaned = normalize_version(value)
    if not _VERSION_PARTS_RE.fullmatch(cleaned):
        return None
    return tuple(int(part) for part in cleaned.split("."))


def _same_numeric_version(left: str, right: str) -> bool:
    left_key = _numeric_version_key(left)
    right_key = _numeric_version_key(right)
    if left_key is None or right_key is None:
        return False
    width = max(len(left_key), len(right_key))
    left_key += (0,) * (width - len(left_key))
    right_key += (0,) * (width - len(right_key))
    return left_key == right_key


def _lookup_available_version(
    versions: dict[str, str], requested: str
) -> str | None:
    """Find the WP.org version key for a requested version.

    Accepts the exact key, a normalized key, and numerically equivalent
    spellings (e.g. "1.6" vs "1.6.0"). Returns the canonical WP.org key so
    the download link and header lock use the version actually published.
    """
    if requested in versions:
        return requested
    normalized = normalize_version(requested)
    if normalized in versions:
        return normalized
    for key in versions:
        if _same_numeric_version(key, requested):
            return key
    return None


def fetch_plugin_metadata(
    slug: str,
    *,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    api_url: str = WP_ORG_API_URL,
    version: str | None = None,
) -> PluginMetadata:
    """Fetch official plugin metadata from WordPress.org Plugin Info 1.2 API.

    When ``version`` is given, the API's ``versions`` map is requested and the
    download link for that exact published version is returned. The response's
    top-level ``version`` is always the latest version; it is not used when a
    specific version is pinned.
    """
    clean_slug = _validate_api_slug(slug)
    fields = {
        "active_installs": "1",
        "last_updated": "1",
        "download_link": "1",
        "sections": "0",
        "reviews": "0",
        "contributors": "0",
        "banners": "0",
        "icons": "0",
    }
    if version is not None:
        fields["versions"] = "1"
    params = urllib.parse.urlencode(
        {
            "action": "plugin_information",
            "request[slug]": clean_slug,
            **{f"request[fields][{key}]": value for key, value in fields.items()},
        }
    )
    url = f"{api_url}?{params}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                raise FetchError(f"WP.org API returned HTTP {status} for slug {clean_slug!r}")
            raw = resp.read(2 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        raise FetchError(f"WP.org API HTTP {exc.code} for slug {clean_slug!r}: {exc.reason}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise FetchError(f"WP.org API request failed for slug {clean_slug!r}: {exc}") from exc

    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FetchError(f"WP.org API returned invalid JSON for slug {clean_slug!r}: {exc}") from exc

    if not isinstance(payload, dict) or payload.get("error"):
        err_msg = payload.get("error") if isinstance(payload, dict) else "unexpected payload"
        raise FetchError(f"Plugin {clean_slug!r} not available on WP.org: {err_msg}")

    latest_version = str(payload.get("version") or "").strip()
    if not latest_version:
        raise FetchError(f"WP.org API response missing version for slug {clean_slug!r}")

    if version is None:
        pinned_version = latest_version
        download_link = payload.get("download_link")
    else:
        versions = payload.get("versions")
        if not isinstance(versions, dict) or not versions:
            raise FetchError(
                f"WP.org API did not return available versions for slug {clean_slug!r}"
            )
        pinned_version = _lookup_available_version(versions, version)
        if pinned_version is None:
            preview = ", ".join(sorted(versions)[:10])
            more = "" if len(versions) <= 10 else f", ... ({len(versions)} total)"
            raise FetchError(
                f"Version {version!r} for plugin {clean_slug!r} is not available on WP.org "
                f"(available examples: {preview}{more})"
            )
        download_link = versions.get(pinned_version)

    if not download_link:
        suffix = f" version {pinned_version!r}" if version is not None else ""
        raise FetchError(
            f"WP.org API response missing download_link for plugin {clean_slug!r}{suffix}"
        )

    raw_installs = payload.get("active_installs")
    active_installs: int | None = int(raw_installs) if isinstance(raw_installs, (int, float)) else None
    last_updated = payload.get("last_updated")

    return PluginMetadata(
        slug=str(payload.get("slug") or clean_slug).strip().lower(),
        name=str(payload.get("name") or clean_slug).strip(),
        version=pinned_version,
        active_installs=active_installs,
        last_updated=str(last_updated).strip() if last_updated else None,
        download_link=str(download_link).strip(),
        wp_org_listed=True,
    )


DEFAULT_RANGE_CHUNK_BYTES = 128 * 1024  # shadow-3: proxy truncates large zips
DEFAULT_DOWNLOAD_RETRIES = 5
_CONTENT_RANGE_RE = re.compile(r"bytes\s+(\d+)-(\d+)/(\d+|\*)", re.IGNORECASE)


def validate_zip_archive(
    zip_path: Path,
    *,
    max_entries: int = DEFAULT_MAX_ARCHIVE_ENTRIES,
    max_bytes: int = DEFAULT_MAX_ZIP_BYTES,
) -> None:
    """Raise UnsafeArchiveError unless zip_path is a complete, readable zip.

    Opens the central directory and CRC-checks every member (testzip), so a
    truncated download that merely starts with PK\\x03\\x04 is rejected.
    """
    if not zip_path.is_file():
        raise UnsafeArchiveError(f"Archive not found or not a file: {zip_path}")
    size = zip_path.stat().st_size
    if size == 0 or size > max_bytes:
        raise UnsafeArchiveError(f"Archive size {size} outside (0, {max_bytes}]: {zip_path}")
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if not infos:
                raise UnsafeArchiveError(f"Archive has no entries: {zip_path}")
            if len(infos) > max_entries:
                raise UnsafeArchiveError(
                    f"Archive entry count ({len(infos)}) exceeds limit ({max_entries})"
                )
            bad = zf.testzip()
            if bad is not None:
                raise UnsafeArchiveError(f"Archive CRC check failed for entry {bad!r}: {zip_path}")
    except UnsafeArchiveError:
        raise
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        raise UnsafeArchiveError(f"Invalid or unreadable zip archive {zip_path}: {exc}") from exc


def is_valid_zip_archive(zip_path: Path, **kwargs: int) -> bool:
    try:
        validate_zip_archive(zip_path, **kwargs)
    except UnsafeArchiveError:
        return False
    return True


def evict_cached_zip(zip_path: Path) -> bool:
    """Remove a (presumed poisoned) cached zip; True if a file was removed.

    The ``.part`` resume file is kept: it may hold a valid prefix. Callers
    that know the prefix is bad pass the .part path explicitly.
    """
    try:
        zip_path.unlink()
        return True
    except FileNotFoundError:
        return False


def _parse_content_range(value: str | None) -> tuple[int, int, int | None] | None:
    if not value:
        return None
    m = _CONTENT_RANGE_RE.match(value.strip())
    if not m:
        return None
    total = None if m.group(3) == "*" else int(m.group(3))
    return int(m.group(1)), int(m.group(2)), total


def download_zip(
    download_url: str,
    dest_path: Path,
    *,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = DEFAULT_MAX_ZIP_BYTES,
    chunk_bytes: int = DEFAULT_RANGE_CHUNK_BYTES,
    max_retries: int = DEFAULT_DOWNLOAD_RETRIES,
) -> str:
    """Download a plugin zip with HTTP range-resume; return its SHA-256.

    Shadow-3 finding: through this VM's proxy large zips arrive truncated
    and were cached poisoned. Behaviour now:

    - Bytes land in ``<dest>.part`` and are only renamed to ``dest_path``
      after full zip validation (central directory + per-member CRC).
    - Each request asks for one ``Range: bytes=start-end`` chunk
      (128 KiB default); a truncated/reset chunk resumes from the bytes
      already on disk, up to ``max_retries`` consecutive failures.
    - A server ignoring Range (HTTP 200 on a resume) restarts the file
      from that response body instead of appending a duplicate prefix.
    - HTTP 416 with a complete .part validates+renames; with an
      over-long/invalid .part it evicts the .part and restarts.
    - An existing valid ``dest_path`` is a cache hit (no network); an
      existing invalid one is evicted before downloading.
    - On final failure the .part is kept for a later resume, except when
      the completed bytes fail zip validation or exceed ``max_bytes``,
      in which case both dest and .part are evicted (poisoned cache).
    """
    parsed = urllib.parse.urlparse(download_url)
    if parsed.scheme not in {"https"}:
        raise FetchError(f"Refusing non-HTTPS download URL: {download_url!r}")
    if chunk_bytes <= 0:
        raise FetchError(f"chunk_bytes must be positive: {chunk_bytes}")

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    if dest_path.is_file():
        if is_valid_zip_archive(dest_path, max_bytes=max_bytes):
            return compute_sha256(dest_path)
        evict_cached_zip(dest_path)  # poisoned cache entry

    part_path = dest_path.with_name(dest_path.name + ".part")
    total: int | None = None
    failures = 0
    restarted_after_416 = False

    while True:
        have = part_path.stat().st_size if part_path.is_file() else 0
        if have > max_bytes:
            evict_cached_zip(part_path)
            raise FetchError(f"Archive download exceeded max size of {max_bytes} bytes")
        if total is not None and have >= total:
            break
        end = have + chunk_bytes - 1
        if total is not None:
            end = min(end, total - 1)
        resumed_from = 0
        req = urllib.request.Request(
            download_url,
            headers={"User-Agent": USER_AGENT, "Range": f"bytes={have}-{end}"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                headers = resp.headers
                if status == 416:
                    cr = _parse_content_range(headers.get("Content-Range"))
                    if cr is not None and cr[2] is not None:
                        total = cr[2]
                    if total is not None and have == total and have > 0:
                        break
                    if restarted_after_416:
                        raise FetchError(
                            f"Download range not satisfiable for {download_url!r} "
                            f"(have={have}, total={total})"
                        )
                    restarted_after_416 = True
                    evict_cached_zip(part_path)
                    total = None
                    continue
                if status not in (200, 206):
                    raise FetchError(f"Download returned HTTP {status} for {download_url!r}")
                if status == 206:
                    cr = _parse_content_range(headers.get("Content-Range"))
                    if cr is None or cr[0] != have:
                        # Misaligned range body would corrupt the prefix.
                        failures += 1
                        if failures > max_retries:
                            raise FetchError(
                                f"Download returned misaligned Content-Range "
                                f"{headers.get('Content-Range')!r} at offset {have}"
                            )
                        continue
                    if cr[2] is not None:
                        total = cr[2]
                else:
                    # Range ignored: body is the whole file from byte 0.
                    resumed_from = have
                    have = 0
                    cl = headers.get("Content-Length")
                    total = int(cl) if cl and str(cl).isdigit() else None
                if total is not None and total > max_bytes:
                    evict_cached_zip(part_path)
                    raise FetchError(
                        f"Archive exceeds max size ({total} > {max_bytes} bytes)"
                    )
                want = chunk_bytes if status == 206 else None
                got = 0
                mode = "ab" if have else "wb"
                with part_path.open(mode) as out:
                    while want is None or got < want:
                        try:
                            chunk = resp.read(65536 if want is None else min(65536, want - got))
                        except http.client.IncompleteRead as exc:
                            chunk = exc.partial or b""
                            if chunk:
                                out.write(chunk)
                                got += len(chunk)
                            break
                        if not chunk:
                            break
                        got += len(chunk)
                        if have + got > max_bytes:
                            out.close()
                            evict_cached_zip(part_path)
                            raise FetchError(
                                f"Archive download exceeded max size of {max_bytes} bytes"
                            )
                        out.write(chunk)
                if got == 0:
                    failures += 1
                    if failures > max_retries:
                        raise FetchError(
                            f"Download stalled at {have} bytes for {download_url!r} "
                            f"(.part kept for resume: {part_path})"
                        )
                    continue
                if status == 200 and total is not None and got < total and resumed_from:
                    # Server ignores Range and truncates: resuming cannot
                    # progress, so bound the restarts instead of looping.
                    failures += 1
                    if failures > max_retries:
                        raise FetchError(
                            f"Download truncated at {got}/{total} bytes and server "
                            f"ignores Range for {download_url!r} (.part kept: {part_path})"
                        )
                    continue
                failures = 0
                if status == 200 and (total is None or got >= total):
                    break  # whole body consumed
                if status == 200:
                    continue  # truncated whole-body response: range-resume the rest
                if total is None and got < chunk_bytes:
                    break  # short final chunk, server gave no total
        except FetchError:
            raise
        except urllib.error.HTTPError as exc:
            if exc.code == 416:
                # urlopen raises for 416 instead of returning the response.
                cr = _parse_content_range(
                    exc.headers.get("Content-Range") if exc.headers else None
                )
                if cr is not None and cr[2] is not None:
                    total = cr[2]
                if total is not None and have == total and have > 0:
                    break
                if restarted_after_416:
                    raise FetchError(
                        f"Download range not satisfiable for {download_url!r} "
                        f"(have={have}, total={total})"
                    ) from exc
                restarted_after_416 = True
                evict_cached_zip(part_path)
                total = None
                continue
            failures += 1
            if failures > max_retries:
                raise FetchError(
                    f"Failed downloading archive {download_url!r}: HTTP {exc.code} "
                    f"(.part kept for resume: {part_path})"
                ) from exc
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            failures += 1
            if failures > max_retries:
                raise FetchError(
                    f"Failed downloading archive {download_url!r}: {exc} "
                    f"(.part kept for resume: {part_path})"
                ) from exc

    try:
        validate_zip_archive(part_path, max_bytes=max_bytes)
    except UnsafeArchiveError as exc:
        # Completed-but-invalid bytes are poison; never cache or resume them.
        evict_cached_zip(part_path)
        evict_cached_zip(dest_path)
        raise FetchError(
            f"Downloaded archive failed zip validation for {download_url!r}: {exc}"
        ) from exc
    part_path.replace(dest_path)
    return compute_sha256(dest_path)


def _is_symlink_info(info: zipfile.ZipInfo) -> bool:
    unix_mode = (info.external_attr >> 16) & SYMLINK_MODE_MASK
    return unix_mode == SYMLINK_MODE_TYPE


def _validate_member_path(name: str, dest_root: Path) -> Path:
    if "\x00" in name:
        raise UnsafeArchiveError(f"Null byte in archive entry: {name!r}")
    # Treat backslashes as path separators to prevent Windows-style traversal bypasses.
    raw_posix = name.replace("\\", "/")
    if raw_posix.startswith("/") or (len(raw_posix) >= 2 and raw_posix[1] == ":"):
        raise UnsafeArchiveError(f"Absolute or drive-prefixed path in archive: {name!r}")

    # Check raw segments BEFORE normalization so sneaky ../foo is always caught.
    parts = raw_posix.split("/")
    if any(part == ".." for part in parts):
        raise UnsafeArchiveError(f"Path traversal segment in archive entry: {name!r}")

    normalized = posixpath.normpath(raw_posix).lstrip("./")
    if normalized in {"", "."}:
        return dest_root.resolve()

    resolved_root = dest_root.resolve()
    target = (resolved_root / normalized).resolve()
    try:
        target.relative_to(resolved_root)
    except ValueError as exc:
        raise UnsafeArchiveError(f"Archive entry escapes destination root: {name!r}") from exc
    return target


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_entries: int = DEFAULT_MAX_ARCHIVE_ENTRIES,
    max_extracted_bytes: int = DEFAULT_MAX_EXTRACTED_BYTES,
) -> Path:
    """Extract zip_path into dest_dir with strict zip-slip, symlink, and zip-bomb guards."""
    if not zip_path.is_file():
        raise UnsafeArchiveError(f"Archive not found or not a file: {zip_path}")

    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_root = dest_dir.resolve()

    try:
        zf = zipfile.ZipFile(zip_path, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise UnsafeArchiveError(f"Invalid or unreadable zip archive {zip_path}: {exc}") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            raise UnsafeArchiveError(
                f"Archive entry count ({len(infos)}) exceeds limit ({max_entries})"
            )

        total_uncompressed = 0
        # First pass: validate EVERY entry before writing a single byte to disk.
        validated: list[tuple[zipfile.ZipInfo, Path]] = []
        for info in infos:
            if _is_symlink_info(info):
                raise UnsafeArchiveError(f"Symlink entry rejected: {info.filename!r}")
            total_uncompressed += max(0, info.file_size)
            if total_uncompressed > max_extracted_bytes:
                raise UnsafeArchiveError(
                    f"Extracted size exceeds limit ({total_uncompressed} > {max_extracted_bytes} bytes)"
                )
            target = _validate_member_path(info.filename, resolved_root)
            validated.append((info, target))

        # Second pass: extract safely with hard byte accounting.
        written_bytes = 0
        for info, target in validated:
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    written_bytes += len(chunk)
                    if written_bytes > max_extracted_bytes:
                        raise UnsafeArchiveError(
                            f"Actual extracted bytes exceeded limit ({max_extracted_bytes})"
                        )
                    dst.write(chunk)
            # Ensure no executable/setuid/setgid bits survive extraction.
            os.chmod(target, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)

    return _unwrap_single_root_dir(resolved_root)


def _unwrap_single_root_dir(root: Path) -> Path:
    """Return the single top-level directory when an archive wraps the plugin in one folder."""
    children = [p for p in root.iterdir() if p.name != "__MACOSX"]
    if len(children) == 1 and children[0].is_dir():
        return children[0]
    return root


def enforce_readonly(root: Path) -> None:
    """Set directories to 0555 and files to 0444 bottom-up so workspace is read-only."""
    resolved = root.resolve()
    for dirpath, dirnames, filenames in os.walk(resolved, topdown=False, followlinks=False):
        dp = Path(dirpath)
        for fname in filenames:
            fpath = dp / fname
            if not fpath.is_symlink():
                os.chmod(fpath, 0o444)
        for dname in dirnames:
            dpath = dp / dname
            if not dpath.is_symlink():
                os.chmod(dpath, 0o555)
    os.chmod(resolved, 0o555)


def make_writable_tree(root: Path) -> None:
    """Restore owner write/exec bits so a read-only workspace can be safely deleted."""
    if not root.exists():
        return
    os.chmod(root, 0o755)
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dp = Path(dirpath)
        for dname in dirnames:
            dpath = dp / dname
            if not dpath.is_symlink():
                os.chmod(dpath, 0o755)
        for fname in filenames:
            fpath = dp / fname
            if not fpath.is_symlink():
                os.chmod(fpath, 0o644)


@contextmanager
def temp_workspace(prefix: str = "cog1_stage_") -> Iterator[Path]:
    """Temporary staging directory that cleans up even read-only contents on exit."""
    tmpdir = Path(tempfile.mkdtemp(prefix=prefix))
    try:
        yield tmpdir
    finally:
        if tmpdir.exists():
            make_writable_tree(tmpdir)
            shutil.rmtree(tmpdir, ignore_errors=True)
