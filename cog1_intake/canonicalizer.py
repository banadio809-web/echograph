"""Canonical WordPress plugin header parser, slug resolver, and version-lock verifier."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .errors import (
    HeaderNotFoundError,
    InvalidSlugError,
    MultiPluginError,
    VersionMismatchError,
)

HEADER_READ_BYTES = 65536  # WP core reads 8 KiB; get_plugin_data() also scans 8 KiB, but real headers sitting after a long license preamble were missed. 64 KiB keeps identity cheap while covering observed preambles.

# Generic directory basenames that must never become canonical plugin slugs
# (prevents slug-collapse bugs observed in the 1,075 FP receipts).
FORBIDDEN_SLUGS: frozenset[str] = frozenset(
    {
        "admin",
        "views",
        "templates",
        "includes",
        "inc",
        "unauthenticated",
        "src",
        "lib",
        "libs",
        "vendor",
        "tests",
        "test",
        "public",
        "assets",
        "plugin",
        "plugins",
        "trunk",
        "main",
        "master",
    }
)

# Directories always skipped while searching for the main plugin entry header.
SKIP_SCAN_DIRS: frozenset[str] = frozenset(
    {
        "vendor",
        "vendor_prefixed",
        "vendor-prefixed",
        "freemius",
        "action-scheduler",
        "jetpack_vendor",
        "node_modules",
        "tests",
        "test",
        "__pycache__",
        ".git",
        ".github",
    }
)

# Known bundled SDK plugin names that must never hijack the main plugin identity.
BUNDLED_SDK_NAMES: frozenset[str] = frozenset(
    {
        "action scheduler",
        "freemius",
        "freemius wordpress sdk",
        "cmb2",
        "redux framework",
        "carbon fields",
        "kirki",
        "plugin update checker",
    }
)

_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

_HEADER_PATTERNS: dict[str, re.Pattern[str]] = {
    "plugin_name": re.compile(r"^[ \t/*#@]*Plugin\s+Name\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
    "version": re.compile(r"^[ \t/*#@]*Version\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
    "text_domain": re.compile(r"^[ \t/*#@]*Text\s+Domain\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
    "requires_php": re.compile(r"^[ \t/*#@]*Requires\s+PHP\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE),
    "requires_at_least": re.compile(
        r"^[ \t/*#@]*Requires\s+at\s+least\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE
    ),
}


@dataclass(frozen=True)
class PluginHeader:
    plugin_name: str
    version: str | None = None
    text_domain: str | None = None
    requires_php: str | None = None
    requires_at_least: str | None = None


@dataclass(frozen=True)
class PluginCandidate:
    rel_path: str
    depth: int
    header: PluginHeader
    score: int


def directory_slug_hint(workspace_root: Path, chosen_rel_path: str) -> str | None:
    """Return the directory segment that directly contains the main file.

    WordPress packages a plugin under a single directory whose name is
    the WP.org slug, while the text domain may be shorter (e.g.
    get-a-quote-button-for-woocommerce/ vs Text Domain
    get-a-quote-button). After extraction the workspace may be unwrapped
    to that directory itself, so the immediate parent of the candidate
    file is the reliable hint; the workspace basename only counts when
    the candidate sits directly inside it.
    """
    rel_parent = Path(chosen_rel_path).parts[:-1]
    if rel_parent:
        for candidate in reversed(rel_parent):
            name = candidate.strip().lower()
            if _SLUG_RE.match(name) and name not in FORBIDDEN_SLUGS and _slugify_plugin_name(candidate) == name:
                return name
        return None
    name = workspace_root.name.strip().lower()
    if _SLUG_RE.match(name) and name not in FORBIDDEN_SLUGS and _slugify_plugin_name(workspace_root.name) == name:
        return name
    return None


def _clean_header_value(raw: str) -> str:
    # Strip trailing PHP docblock closers or whitespace.
    value = raw.strip()
    value = re.sub(r"\s*\*/\s*$", "", value)
    return value.strip()


def parse_plugin_header(file_path: Path, *, head_bytes: bytes | None = None) -> PluginHeader | None:
    """Parse genuine WordPress plugin header fields from the first 8 KiB of a PHP file.

    ``head_bytes`` (from the single intake scan) skips the file open;
    legacy callers keep the on-disk read.
    """
    if head_bytes is not None:
        chunk = head_bytes[:HEADER_READ_BYTES]
    else:
        try:
            with file_path.open("rb") as fh:
                chunk = fh.read(HEADER_READ_BYTES)
        except OSError:
            return None

    text = chunk.decode("utf-8", errors="ignore")
    # Require a docblock/comment header containing Plugin Name.
    if "/*" not in text and "//" not in text:
        return None

    # Prefer header comment blocks containing Plugin Name. Some plugins
    # (e.g. toocheke-companion) split fields across two blocks: name in
    # the first, Version/Text Domain in the second. Search all such
    # blocks within the read window, in order.
    blocks = [
        b for b in re.findall(r"/\*.*?\*/", text, re.DOTALL)
        if "plugin name" in b.lower()
    ]
    search_text = "\n".join(blocks) if blocks else text

    name_match = _HEADER_PATTERNS["plugin_name"].search(search_text)
    if not name_match:
        return None
    plugin_name = _clean_header_value(name_match.group(1))
    if not plugin_name:
        return None

    def _opt(key: str) -> str | None:
        m = _HEADER_PATTERNS[key].search(search_text)
        if not m:
            return None
        v = _clean_header_value(m.group(1))
        return v or None

    return PluginHeader(
        plugin_name=plugin_name,
        version=_opt("version"),
        text_domain=_opt("text_domain"),
        requires_php=_opt("requires_php"),
        requires_at_least=_opt("requires_at_least"),
    )


def normalize_version(raw: str) -> str:
    """Normalize minor formatting differences in WordPress version strings."""
    cleaned = raw.strip()
    cleaned = re.sub(r"^[vV](?=\d)", "", cleaned)
    cleaned = re.sub(r"\s+", "", cleaned)
    return cleaned


def compare_versions(left: str, right: str) -> int | None:
    """Compare dotted numeric WordPress versions; None if either is unparseable."""
    def parse(value: str) -> tuple[int, ...] | None:
        cleaned = normalize_version(value)
        if not re.fullmatch(r"\d+(?:\.\d+){0,5}", cleaned):
            return None
        return tuple(int(part) for part in cleaned.split("."))

    lhs = parse(left)
    rhs = parse(right)
    if lhs is None or rhs is None:
        return None
    width = max(len(lhs), len(rhs))
    lhs += (0,) * (width - len(lhs))
    rhs += (0,) * (width - len(rhs))
    return (lhs > rhs) - (lhs < rhs)


def validate_slug(slug: str) -> str:
    """Validate canonical slug syntax and reject forbidden generic directory basenames."""
    normalized = slug.strip().lower()
    if normalized in FORBIDDEN_SLUGS:
        raise InvalidSlugError(
            f"Forbidden generic slug rejected: {slug!r} (never collapse to directory basenames)"
        )
    if not _SLUG_RE.match(normalized):
        raise InvalidSlugError(f"Invalid canonical slug format: {slug!r}")
    return normalized


def _slugify_plugin_name(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    return slug


def _is_in_skipped_dir(rel_parts: tuple[str, ...]) -> bool:
    for part in rel_parts[:-1]:
        if part.startswith(".") or part.lower() in SKIP_SCAN_DIRS:
            return True
    return False


def _score_candidate(
    rel_path: str,
    depth: int,
    header: PluginHeader,
    *,
    requested_slug: str | None,
    root_dir_name: str,
) -> int:
    score = 0
    stem = Path(rel_path).stem.lower()
    text_domain = (header.text_domain or "").lower()
    root_lower = root_dir_name.lower()

    if depth == 0:
        score += 40
    elif depth == 1:
        score += 15
    else:
        score += 5

    if header.version:
        score += 20

    if requested_slug:
        req = requested_slug.lower()
        if stem == req:
            score += 60
        if text_domain == req:
            score += 50
        if _slugify_plugin_name(header.plugin_name) == req:
            score += 30

    if root_lower not in FORBIDDEN_SLUGS and stem == root_lower:
        score += 25
    if root_lower not in FORBIDDEN_SLUGS and text_domain == root_lower:
        score += 15

    if header.plugin_name.strip().lower() in BUNDLED_SDK_NAMES:
        score -= 100

    return score


def discover_plugin_candidates(
    workspace_root: Path,
    *,
    requested_slug: str | None = None,
    max_depth: int = 3,
    heads: dict[str, bytes] | None = None,
    scan: object | None = None,
) -> list[PluginCandidate]:
    """Scan PHP files up to max_depth (relative to workspace_root) for plugin headers.

    With ``scan`` (TreeScan) or ``heads`` ({rel: head_bytes}) from the single
    intake pass, no files are re-opened; otherwise legacy rglob+read.
    """
    candidates: list[PluginCandidate] = []
    root_name = workspace_root.name

    if scan is not None:
        entries = [(r.rel_path, r.head_bytes) for r in scan.records if r.rel_path.lower().endswith(".php")]  # type: ignore[attr-defined]
    elif heads is not None:
        entries = [(rel, hb) for rel, hb in sorted(heads.items()) if rel.lower().endswith(".php")]
    else:
        entries = None  # type: ignore[assignment]

    if entries is not None:
        for rel_posix, head_bytes in entries:
            parts = tuple(rel_posix.split("/"))
            depth = len(parts) - 1
            if depth > max_depth:
                continue
            if _is_in_skipped_dir(parts):
                continue
            if parts[-1].lower().endswith("test.php"):
                continue
            header = parse_plugin_header(workspace_root / rel_posix, head_bytes=head_bytes)
            if header is None:
                continue
            if header.plugin_name.strip().lower() in BUNDLED_SDK_NAMES:
                continue
            score = _score_candidate(rel_posix, depth, header, requested_slug=requested_slug, root_dir_name=root_name)
            candidates.append(PluginCandidate(rel_path=rel_posix, depth=depth, header=header, score=score))
        candidates.sort(key=lambda c: (-c.score, c.depth, c.rel_path))
        return candidates

    for path in sorted(workspace_root.rglob("*.php")):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(workspace_root)
        parts = rel.parts
        depth = len(parts) - 1
        if depth > max_depth:
            continue
        if _is_in_skipped_dir(parts):
            continue
        if path.name.lower().endswith("test.php"):
            continue

        header = parse_plugin_header(path)
        if header is None:
            continue
        # Bundled SDK copies (e.g. a vendored CMB2 inside another plugin)
        # must not hijack identity -- but when the SDK *is* the submitted
        # package (requested slug matches, or it is the only candidate),
        # rejecting it made standalone libraries unauditable (cmb2 batch
        # failure). Keep it as a heavily demoted candidate instead.
        is_bundled_sdk = header.plugin_name.strip().lower() in BUNDLED_SDK_NAMES
        if is_bundled_sdk and requested_slug is not None:
            req = requested_slug.lower()
            matches_request = (
                Path(rel.as_posix()).stem.lower() == req
                or (header.text_domain or "").lower() == req
                or _slugify_plugin_name(header.plugin_name) == req
            )
            if not matches_request:
                continue

        rel_posix = rel.as_posix()
        score = _score_candidate(
            rel_posix,
            depth,
            header,
            requested_slug=requested_slug,
            root_dir_name=root_name,
        )
        candidates.append(
            PluginCandidate(rel_path=rel_posix, depth=depth, header=header, score=score)
        )

    candidates.sort(key=lambda c: (-c.score, c.depth, c.rel_path))
    return candidates


def resolve_canonical_plugin(
    workspace_root: Path,
    *,
    requested_slug: str | None = None,
    expected_version: str | None = None,
    max_depth: int = 3,
    heads: dict[str, bytes] | None = None,
    scan: object | None = None,
) -> tuple[str, PluginCandidate, list[str]]:
    """Resolve canonical (slug, main_candidate, warnings) with strict version-lock."""
    warnings: list[str] = []

    if requested_slug is not None:
        validate_slug(requested_slug)

    candidates = discover_plugin_candidates(
        workspace_root, requested_slug=requested_slug, max_depth=max_depth, heads=heads, scan=scan
    )
    if not candidates:
        raise HeaderNotFoundError(
            f"No genuine WordPress plugin header found within depth <= {max_depth} of {workspace_root}"
        )

    # Multi-plugin ambiguity guard: fail closed if top two distinct root-level plugins tie
    # and neither uniquely matches requested_slug.
    if len(candidates) >= 2:
        top, second = candidates[0], candidates[1]
        same_top_score = top.score == second.score
        distinct_names = top.header.plugin_name.lower() != second.header.plugin_name.lower()
        if same_top_score and distinct_names:
            raise MultiPluginError(
                f"Ambiguous multi-plugin archive: {top.rel_path!r} ({top.header.plugin_name}) "
                f"vs {second.rel_path!r} ({second.header.plugin_name})"
            )
        if top.depth == 0 and second.depth == 0 and distinct_names:
            warnings.append(
                f"Secondary plugin-like header ignored: {second.rel_path} ({second.header.plugin_name})"
            )

    chosen = candidates[0]

    # Resolve canonical slug from explicit request -> package directory ->
    # Text Domain -> Plugin Name. WP.org/Wordfence/OSV key on the package
    # directory slug; Text Domain is only internal identity and may be a
    # shorter prefix (get-a-quote-button vs get-a-quote-button-for-woocommerce),
    # which previously made dedupe report UNKNOWN for known advisories.
    if requested_slug is not None:
        canonical_slug = validate_slug(requested_slug)
    else:
        # Prefer the package directory only when it unambiguously extends
        # the Text Domain (directory get-a-quote-button-for-woocommerce vs
        # Text Domain get-a-quote-button). A renamed checkout root such as
        # repo-main must not override an unrelated Text Domain, and a
        # directory that shares only a loose prefix is not evidence.
        dir_hint = directory_slug_hint(workspace_root, chosen.rel_path)
        text_domain_slug = (
            _slugify_plugin_name(chosen.header.text_domain) if chosen.header.text_domain else ""
        )
        if (
            dir_hint is not None
            and text_domain_slug
            and dir_hint.startswith(text_domain_slug + "-")
        ):
            warnings.append(
                f"Slug resolved from package directory {dir_hint!r}; "
                f"Text Domain {chosen.header.text_domain!r} differs."
            )
            canonical_slug = validate_slug(dir_hint)
        elif chosen.header.text_domain:
            normalized_domain = _slugify_plugin_name(chosen.header.text_domain)
            if normalized_domain:
                canonical_slug = validate_slug(normalized_domain)
            else:
                derived = _slugify_plugin_name(chosen.header.plugin_name)
                canonical_slug = validate_slug(derived)
        else:
            derived = _slugify_plugin_name(chosen.header.plugin_name)
            canonical_slug = validate_slug(derived)

    # Strict version-lock verification.
    header_version_raw = chosen.header.version
    if expected_version is not None:
        if not header_version_raw:
            raise VersionMismatchError(
                f"Main plugin file {chosen.rel_path!r} is missing header Version: "
                f"(expected {expected_version!r})"
            )
        norm_expected = normalize_version(expected_version)
        norm_header = normalize_version(header_version_raw)
        if norm_expected != norm_header:
            raise VersionMismatchError(
                f"Version mismatch for {canonical_slug!r}: header={header_version_raw!r} "
                f"!= expected={expected_version!r}"
            )
        if header_version_raw.strip() != expected_version.strip():
            warnings.append(
                f"Version normalized from header={header_version_raw!r} / expected={expected_version!r}"
            )
    elif not header_version_raw:
        raise VersionMismatchError(
            f"Main plugin file {chosen.rel_path!r} is missing required Version: header"
        )

    return canonical_slug, chosen, warnings
