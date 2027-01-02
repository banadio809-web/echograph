"""Deterministic vendor, SDK, test, and noise exclusion filter with library hashing."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .fetcher import compute_sha256

VENDOR_DIRS: frozenset[str] = frozenset(
    {
        "vendor",
        "vendor_prefixed",
        "vendor-prefixed",
        "lib-vendor",
        "third-party",
        "third_party",
        "ac_vendor",
        "ac-vendor",
        "redux-core",
        "redux_core",
    }
)

SDK_DIRS: frozenset[str] = frozenset(
    {
        "freemius",
        "action-scheduler",
        "jetpack_vendor",
        "cmb2",
        "redux-framework",
        "plugin-update-checker",
        "carbon-fields",
    }
)

TEST_DIRS: frozenset[str] = frozenset({"tests", "test", "spec", "specs", "__tests__"})
NODE_MODULES_DIRS: frozenset[str] = frozenset({"node_modules"})
BUILD_DIRS: frozenset[str] = frozenset({"build", "dist", "coverage", ".build"})

KNOWN_SDK_COMPOSER_NAMES: dict[str, str] = {
    "woocommerce/action-scheduler": "action-scheduler",
    "freemius/wordpress-sdk": "freemius",
    "automattic/jetpack-": "jetpack_vendor",
    "yahnis-elsts/plugin-update-checker": "plugin-update-checker",
    "cmb2/cmb2": "cmb2",
}

SDK_HEADER_MARKERS: tuple[tuple[str, str], ...] = (
    ("Plugin Name: Action Scheduler", "woocommerce/action-scheduler"),
    ("freemius/wordpress-sdk", "freemius/wordpress-sdk"),
    ("WP_FS__SDK_VERSION", "freemius/wordpress-sdk"),
)

_TEST_FILE_RE = re.compile(r"(?:^.*Test.*\.php$|^phpunit(?:\..+)?\.xml(?:\.dist)?$)", re.IGNORECASE)
_VERSION_CONST_RE = re.compile(
    r"(?:Version\s*:\s*([0-9][0-9A-Za-z.\-+]*)|['\"]WP_FS__SDK_VERSION['\"]\s*,\s*['\"]([^'\"]+)['\"])",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class FilterResult:
    included_php_files: list[dict[str, object]] = field(default_factory=list)
    excluded_paths: list[dict[str, str]] = field(default_factory=list)
    vendor_hashes: list[dict[str, str | None]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _classify_dir_reason(name: str) -> str | None:
    lower = name.lower()
    if name.startswith("."):
        return "dotdir"
    if lower in NODE_MODULES_DIRS:
        return "node_modules"
    if lower in VENDOR_DIRS:
        return "vendor"
    if lower in SDK_DIRS:
        return "sdk"
    if lower in TEST_DIRS:
        return "test"
    if lower in BUILD_DIRS:
        return "build"
    return None


def _read_composer_info(dir_path: Path) -> tuple[str | None, str | None]:
    composer = dir_path / "composer.json"
    if not composer.is_file():
        return None, None
    try:
        data = json.loads(composer.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return None, None
    if not isinstance(data, dict):
        return None, None
    name = data.get("name")
    version = data.get("version")
    return (
        str(name).strip() if isinstance(name, str) and name.strip() else None,
        str(version).strip() if isinstance(version, str) and version.strip() else None,
    )


def _detect_relocated_sdk(dir_path: Path) -> tuple[str, str | None, str] | None:
    """Detect relocated SDK directories using composer.json or known bootstrap markers."""
    comp_name, comp_ver = _read_composer_info(dir_path)
    if comp_name:
        low = comp_name.lower()
        for prefix in KNOWN_SDK_COMPOSER_NAMES:
            if low == prefix or low.startswith(prefix):
                composer_file = dir_path / "composer.json"
                return comp_name, comp_ver, str(composer_file)

    for candidate_name in ("action-scheduler.php", "start.php", "bootstrap.php", "init.php"):
        cand = dir_path / candidate_name
        if not cand.is_file():
            continue
        try:
            with cand.open("rb") as _fh:
                text = _fh.read(8192).decode("utf-8", errors="ignore")
        except OSError:
            continue
        for marker, lib_name in SDK_HEADER_MARKERS:
            if marker.lower() in text.lower():
                ver_match = _VERSION_CONST_RE.search(text)
                ver = (ver_match.group(1) or ver_match.group(2)) if ver_match else comp_ver
                return lib_name, ver, str(cand)
    return None


def _fingerprint_excluded_dir(
    workspace_root: Path,
    dir_path: Path,
    reason: str,
    *,
    detected: tuple[str, str | None, str] | None = None,
    scan: object | None = None,
) -> list[dict[str, str | None]]:
    _by_rel = getattr(scan, "by_rel", None) if scan is not None else None

    def _sha_of(p: Path) -> str:
        if _by_rel is not None:
            try:
                rel = p.relative_to(workspace_root).as_posix()
            except ValueError:
                rel = ""
            rec = _by_rel.get(rel)
            if rec is not None:
                return rec.sha256
        return compute_sha256(p)
    """Record deterministic SHA-256 metadata for excluded vendor/SDK directories."""
    if reason not in {"vendor", "sdk"}:
        return []

    records: list[dict[str, str | None]] = []
    if detected is not None:
        lib_name, lib_ver, src_path = detected
        src_file = Path(src_path)
        records.append(
            {
                "library": lib_name,
                "version": lib_ver,
                "source": src_file.relative_to(workspace_root).as_posix(),
                "sha256": _sha_of(src_file),
            }
        )
        return records

    # Prefer composer.lock or composer.json if present inside the excluded directory.
    for meta_name in ("composer.lock", "composer.json"):
        meta_file = dir_path / meta_name
        if meta_file.is_file():
            comp_name, comp_ver = _read_composer_info(dir_path)
            records.append(
                {
                    "library": comp_name or dir_path.name.lower(),
                    "version": comp_ver,
                    "source": meta_file.relative_to(workspace_root).as_posix(),
                    "sha256": _sha_of(meta_file),
                }
            )
            return records

    # Fallback: hash the primary SDK bootstrap PHP file if present, else first PHP file.
    php_candidates = sorted(
        p for p in dir_path.rglob("*.php") if p.is_file() and not p.is_symlink()
    )
    if php_candidates:
        preferred = next(
            (
                p
                for p in php_candidates
                if p.name in {"action-scheduler.php", "start.php", "autoload.php", "init.php"}
            ),
            php_candidates[0],
        )
        ver: str | None = None
        _rec = _by_rel.get(preferred.relative_to(workspace_root).as_posix()) if _by_rel is not None else None
        if _rec is not None:
            head = _rec.head_bytes[:8192].decode("utf-8", errors="ignore")
            m = _VERSION_CONST_RE.search(head)
            if m:
                ver = m.group(1) or m.group(2)
        else:
            try:
                with preferred.open("rb") as _fh:
                    head = _fh.read(8192).decode("utf-8", errors="ignore")
                m = _VERSION_CONST_RE.search(head)
                if m:
                    ver = m.group(1) or m.group(2)
            except OSError:
                ver = None
        records.append(
            {
                "library": dir_path.name.lower(),
                "version": ver,
                "source": preferred.relative_to(workspace_root).as_posix(),
                "sha256": _sha_of(preferred),
            }
        )
    return records


def filter_workspace(workspace_root: Path, *, scan: object | None = None) -> FilterResult:
    """Partition workspace files into included_php_files, excluded_paths, and vendor_hashes.

    With ``scan`` (TreeScan from the single intake pass), per-file size/SHA
    and symlink warnings come from the records instead of re-statting /
    re-hashing; walk structure (excluded dirs, SDK detection) is unchanged.
    """
    _by_rel = getattr(scan, "by_rel", None) if scan is not None else None
    _pre_warnings: list[str] = list(getattr(scan, "symlink_warnings", ()) or ()) if scan is not None else []
    included: list[dict[str, object]] = []
    excluded: list[dict[str, str]] = []
    vendor_hashes: list[dict[str, str | None]] = []
    warnings: list[str] = list(_pre_warnings)

    for dirpath, dirnames, filenames in os.walk(workspace_root, topdown=True, followlinks=False):
        dp = Path(dirpath)
        dirnames.sort()
        filenames.sort()

        kept_dirs: list[str] = []
        for dname in dirnames:
            dpath = dp / dname
            if dpath.is_symlink():
                warnings.append(f"Skipped symlink directory: {dpath.relative_to(workspace_root).as_posix()}")
                continue
            rel_dir = dpath.relative_to(workspace_root).as_posix() + "/"
            reason = _classify_dir_reason(dname)
            detected_sdk = None
            if reason is None:
                detected_sdk = _detect_relocated_sdk(dpath)
                if detected_sdk is not None:
                    reason = "sdk"
            if reason is not None:
                excluded.append({"path": rel_dir, "reason": reason})
                vendor_hashes.extend(
                    _fingerprint_excluded_dir(workspace_root, dpath, reason, detected=detected_sdk, scan=scan)
                )
            else:
                kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in filenames:
            fpath = dp / fname
            if fpath.is_symlink():
                warnings.append(f"Skipped symlink file: {fpath.relative_to(workspace_root).as_posix()}")
                continue
            rel_file = fpath.relative_to(workspace_root).as_posix()
            if fname.startswith("."):
                excluded.append({"path": rel_file, "reason": "dotdir"})
                continue
            if _TEST_FILE_RE.match(fname):
                excluded.append({"path": rel_file, "reason": "test"})
                continue
            if not fname.lower().endswith(".php"):
                excluded.append({"path": rel_file, "reason": "non_php"})
                continue

            _rec = _by_rel.get(rel_file) if _by_rel is not None else None
            included.append(
                {
                    "path": rel_file,
                    "size_bytes": _rec.size if _rec is not None else fpath.stat().st_size,
                    "sha256": _rec.sha256 if _rec is not None else compute_sha256(fpath),
                }
            )

    included.sort(key=lambda r: str(r["path"]))
    excluded.sort(key=lambda r: (r["path"], r["reason"]))
    vendor_hashes.sort(key=lambda r: (str(r["library"]), str(r["source"])))

    return FilterResult(
        included_php_files=included,
        excluded_paths=excluded,
        vendor_hashes=vendor_hashes,
        warnings=warnings,
    )
