"""Corpus-scale ecosystem index (Plan 04 foundation).

Extracts plugin identities, entrypoints, symbols, state keys, and vendored
libraries into one queryable JSON structure. This is a starting index for
`who registers hook X`, `who writes option Y`, etc., not a full graph DB.
"""

from __future__ import annotations

import json
import re
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

from cog4_gates.state_flow import extract_state_accesses

_PHP_SKIP_PARTS = ("/vendor/", "/node_modules/", "/tests/", "/test/")
_SKIP_PREFIXES = ("vendor/", "node_modules/", "tests/", "test/")

_HEADER_NAME = re.compile(r"Plugin\s+Name:\s*(.+)", re.I)
_HEADER_AUTHOR = re.compile(r"Author:\s*(.+)", re.I)
_HEADER_VERSION = re.compile(r"Version:\s*([^\s]+)", re.I)

_ACTION_RE = re.compile(r"\badd_action\s*\(\s*['\"]([^'\"]+)['\"]")
_FILTER_RE = re.compile(r"\badd_filter\s*\(\s*['\"]([^'\"]+)['\"]")
_SHORTCODE_RE = re.compile(r"\badd_shortcode\s*\(\s*['\"]([^'\"]+)['\"]")
_REST_RE = re.compile(
    r"\bregister_rest_route\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]"
)
_CLASS_RE = re.compile(r"\b(?:class|interface|trait)\s+([A-Za-z_]\w*)")
_FUNCTION_RE = re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\(")


@dataclass
class PluginRecord:
    slug: str
    version: str = ""
    authors: list[str] = field(default_factory=list)
    entrypoints: list[dict[str, str]] = field(default_factory=list)
    symbols: dict[str, list[str]] = field(default_factory=lambda: {"classes": [], "functions": []})
    state_accesses: list[dict[str, Any]] = field(default_factory=list)
    vendored_libraries: list[dict[str, str]] = field(default_factory=list)
    php_files_scanned: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PluginRecord":
        return cls(**data)


def _is_interesting_php(name: str) -> bool:
    lowered = "/" + name.replace("\\", "/").lower()
    if not lowered.endswith(".php"):
        return False
    if any(part in lowered for part in _PHP_SKIP_PARTS):
        return False
    return True


def _parse_headers(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    m = _HEADER_NAME.search(text)
    if m:
        out["name"] = m.group(1).strip()
    m = _HEADER_AUTHOR.search(text)
    if m:
        authors = [a.strip() for a in re.split(r"\s*(?:,| and )\s*", m.group(1)) if a.strip()]
        out["authors"] = authors
    m = _HEADER_VERSION.search(text)
    if m:
        out["version"] = m.group(1).strip()
    return out


def _vendored_from_composer_text(text: str) -> list[dict[str, str]]:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    packages = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(packages, list):
        return []
    result = []
    for package in packages:
        if isinstance(package, dict) and package.get("name"):
            result.append({"name": str(package["name"]), "version": str(package.get("version") or "")})
    return result


def _record_from_texts(slug: str, texts: Iterable[tuple[str, str]]) -> PluginRecord:
    record = PluginRecord(slug=slug)
    entrypoints: list[dict[str, str]] = []
    seen_ep: set[tuple[str, str]] = set()
    classes: set[str] = set()
    functions: set[str] = set()
    accesses: list[dict[str, Any]] = []
    large_files: list[tuple[str, str]] = []

    def add_ep(kind: str, name: str) -> None:
        key = (kind, name)
        if key not in seen_ep:
            seen_ep.add(key)
            entrypoints.append({"kind": kind, "name": name})

    for rel, text in texts:
        large_files.append((rel, text))
        record.php_files_scanned += 1
        if not record.authors or not record.version:
            headers = _parse_headers(text)
            if not record.version and headers.get("version"):
                record.version = headers["version"]
            if not record.authors and headers.get("authors"):
                record.authors = headers["authors"]
        for m in _ACTION_RE.finditer(text):
            add_ep("action", m.group(1))
        for m in _FILTER_RE.finditer(text):
            add_ep("filter", m.group(1))
        for m in _SHORTCODE_RE.finditer(text):
            add_ep("shortcode", m.group(1))
        for m in _REST_RE.finditer(text):
            add_ep("rest", f"{m.group(1)}::{m.group(2)}")
        for m in _CLASS_RE.finditer(text):
            classes.add(m.group(1))
        for m in _FUNCTION_RE.finditer(text):
            functions.add(m.group(1))
        for access in extract_state_accesses(rel, text):
            accesses.append(access.to_dict())

    record.entrypoints = entrypoints
    record.symbols = {"classes": sorted(classes), "functions": sorted(functions)}
    record.state_accesses = accesses
    return record


def index_plugin_directory(slug: str, plugin_dir: Path | str) -> PluginRecord:
    root = Path(plugin_dir)
    texts: list[tuple[str, str]] = []
    for path in sorted(root.rglob("*.php")):
        rel = path.relative_to(root).as_posix()
        if not _is_interesting_php(rel):
            continue
        try:
            texts.append((rel, path.read_text(encoding="utf-8", errors="ignore")))
        except OSError:
            continue
    record = _record_from_texts(slug, texts)
    for lock_name in ("vendor/composer/installed.json", "composer.lock"):
        lock_path = root / lock_name
        if lock_path.is_file():
            try:
                text = lock_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            packages = _vendored_from_composer_text(text)
            if packages:
                record.vendored_libraries = packages
                break
    return record


def index_plugin_zip(slug: str, zip_path: Path | str) -> PluginRecord:
    texts: list[tuple[str, str]] = []
    vendored: list[dict[str, str]] = []
    try:
        with zipfile.ZipFile(zip_path) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                name = info.filename.replace("\\", "/")
                lowered = name.lower()
                if lowered.endswith("composer.lock") or lowered.endswith("composer/installed.json"):
                    try:
                        raw = archive.read(info)
                        vendored = _vendored_from_composer_text(
                            raw.decode("utf-8", errors="ignore")
                        )
                    except (KeyError, ValueError, OSError, zipfile.BadZipFile):
                        pass
                    continue
                if not _is_interesting_php(name):
                    continue
                try:
                    text = archive.read(info).decode("utf-8", errors="ignore")
                except (KeyError, OSError, zipfile.BadZipFile):
                    continue
                texts.append((name, text))
    except (zipfile.BadZipFile, OSError):
        return PluginRecord(slug=slug, version="", authors=[])
    record = _record_from_texts(slug, texts)
    if vendored:
        record.vendored_libraries = vendored
    return record


class EcosystemIndex:
    def __init__(self, plugins: Iterable[PluginRecord]) -> None:
        self.plugins: dict[str, PluginRecord] = {p.slug: p for p in plugins}

    @classmethod
    def build_from_directories(cls, roots: dict[str, Path | str]) -> "EcosystemIndex":
        return cls(index_plugin_directory(slug, path) for slug, path in roots.items())

    @classmethod
    def build_from_zips(cls, zips: Iterable[Path | str]) -> "EcosystemIndex":
        records = []
        for zip_path in zips:
            path = Path(zip_path)
            stem = path.stem
            m = re.match(r"^(.*)\.(\d[\\w.+-]*)$", stem)
            slug = m.group(1) if m else stem
            records.append(index_plugin_zip(slug, path))
        return cls(records)

    def who_registers(self, hook: str) -> list[str]:
        return sorted(
            slug
            for slug, record in self.plugins.items()
            if any(
                ep["kind"] in {"action", "filter"} and ep["name"] == hook
                for ep in record.entrypoints
            )
        )

    def who_uses_shortcode(self, tag: str) -> list[str]:
        return sorted(
            slug
            for slug, record in self.plugins.items()
            if any(ep["kind"] == "shortcode" and ep["name"] == tag for ep in record.entrypoints)
        )

    def who_writes(self, container: str, key: str | None = None) -> list[str]:
        return self._state_query("write", container, key)

    def who_reads(self, container: str, key: str | None = None) -> list[str]:
        return self._state_query("read", container, key)

    def _state_query(self, operation: str, container: str, key: str | None) -> list[str]:
        matches = []
        for slug, record in self.plugins.items():
            for access in record.state_accesses:
                if access.get("operation") != operation or access.get("container") != container:
                    continue
                if key is not None and access.get("key") not in {key, None}:
                    continue
                matches.append(slug)
                break
        return sorted(matches)

    def plugins_by_author(self, author: str) -> list[str]:
        needle = author.strip().lower()
        return sorted(
            slug
            for slug, record in self.plugins.items()
            if any(needle in a.lower() for a in record.authors)
        )

    def vendored(self, package_name: str) -> list[str]:
        return sorted(
            slug
            for slug, record in self.plugins.items()
            if any(v["name"] == package_name for v in record.vendored_libraries)
        )

    def to_dict(self) -> dict[str, Any]:
        return {"plugins": {slug: p.to_dict() for slug, p in self.plugins.items()}}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EcosystemIndex":
        plugins = data.get("plugins") if isinstance(data, dict) else None
        if not isinstance(plugins, dict):
            return cls([])
        return cls(PluginRecord.from_dict(record) for record in plugins.values())

    def save(self, path: Path | str) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), indent=2, sort_keys=True), encoding="utf-8")

    @classmethod
    def load(cls, path: Path | str) -> "EcosystemIndex":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
