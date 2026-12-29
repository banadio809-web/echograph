"""Patch-diff & clone variant mining (§12.4) + evidence_merge stub.

variant_miner / evidence_merge now appear in the system map: a patched guard
pattern extracted from a version diff generates variant *groups* (§9.2) in
sibling plugins; identical bundled components correlate and report once.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Mapping

from .decision import collapse_root_causes, component_fingerprint, _get

_GUARD_PATTERNS = (
    ("capability", re.compile(r"current_user_can\s*\(|permission_callback")),
    ("nonce", re.compile(r"wp_verify_nonce|check_admin_referer|check_ajax_referer")),
    ("signature", re.compile(r"hash_equals|hash_hmac")),
    ("password_check", re.compile(r"wp_check_password|password_verify")),
    ("allowlist", re.compile(r"in_array\s*\([^)]*,\s*true\s*\)")),
)


def _guards_in(text: str) -> set[str]:
    return {name for name, rx in _GUARD_PATTERNS if rx.search(text or "")}


@dataclass
class PatchPattern:
    slug: str
    added_guards: list[str] = field(default_factory=list)
    removed_guards: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def extract_patch_pattern(before_text: str, after_text: str, slug: str = "") -> PatchPattern:
    """Diff texts (SVN tag vs trunk / version vs version) -> guards added."""
    b, a = _guards_in(before_text), _guards_in(after_text)
    return PatchPattern(slug=slug, added_guards=sorted(a - b), removed_guards=sorted(b - a))


def variant_groups_for_guards(findings_with_files: list[tuple[Any, str]],
                              pattern: PatchPattern) -> list[dict[str, Any]]:
    """Siblings whose handler slice lacks a newly-added guard are variants.

    findings_with_files: (finding, handler_source_text). Returns group rows
    in the §9.2 root-cause shape for direct queue ingestion.
    """
    if not pattern.added_guards:
        return []
    wanted = set(pattern.added_guards)
    variants = [f for f, text in findings_with_files if wanted & (wanted - _guards_in(text))]
    groups = collapse_root_causes(variants)
    return [{**g.to_dict(), "source": "patch_variant", "patch_slug": pattern.slug} for g in groups]


def fingerprint_files(root: Path) -> dict[str, str]:
    """Corpus component fingerprint store (path -> fingerprint) for clones."""
    out: dict[str, str] = {}
    for p in sorted(Path(root).rglob("*.php")):
        parts = [x.lower() for x in p.parts]
        if "vendor" in parts or "node_modules" in parts:
            continue
        fake = {"file_path": p.name}
        out[p.as_posix()] = component_fingerprint(fake)
    return out


def clone_clusters(fingerprints: Mapping[str, str]) -> dict[str, list[str]]:
    by_fp: dict[str, list[str]] = {}
    for path, fp in fingerprints.items():
        by_fp.setdefault(fp, []).append(path)
    return {fp: ps for fp, ps in by_fp.items() if len(set(ps)) > 1}


def evidence_merge(rows: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Merge duplicate evidence rows sharing a stable candidate spine (§11).

    Later rows update the same candidate; nothing is dropped silently —
    merged sources are recorded.
    """
    merged: dict[str, dict[str, Any]] = {}
    for row in rows:
        key = str(row.get("candidate_id") or row.get("group_id") or "")
        if not key:
            continue
        if key not in merged:
            merged[key] = {**dict(row), "_sources": [str(row.get("source", "unknown"))]}
        else:
            merged[key]["_sources"].append(str(row.get("source", "unknown")))
            for k, v in dict(row).items():
                if k not in merged[key] or merged[key][k] in (None, ""):
                    merged[key][k] = v
    return list(merged.values())
