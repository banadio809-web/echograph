"""Patch-pair variant miner and clone amplification (Plan 17 foundation)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from .source_evidence import make_source_evidence_record

SCHEMA_VERSION = "1.0.0"
FLAG_ENV = "WP_AUDIT_PATCH_VARIANT_MINER"


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _receipt(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "receipt"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _stable_id(prefix: str, *parts: Any) -> str:
    payload = json.dumps(parts, sort_keys=True, separators=(",", ":"))
    return prefix + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def fingerprint_code(code: str) -> dict[str, Any]:
    without_comments = re.sub(r"/\*.*?\*/|//[^\n]*|#[^\n]*", " ",
                              code or "", flags=re.S)
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*|\d+|[^\s]", without_comments)
    normalized = " ".join(token.lower() for token in tokens)
    return {"fingerprint": hashlib.sha256(
        normalized.encode("utf-8")).hexdigest(),
        "tokens": sorted(set(token.lower() for token in tokens)),
        "token_count": len(tokens)}


def token_similarity(left: list[str], right: list[str]) -> float:
    a, b = set(left), set(right)
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


def extract_patch_change_evidence(diff_text: str,
                                  source_ref: str = "patch.diff",
                                  candidate_id: str | None = None
                                  ) -> dict[str, Any]:
    """Extract security-relevant diff hints; additions are not proof."""
    rules = (
        (5, re.compile(r"current_user_can|permission_callback|map_meta_cap", re.I)),
        (6, re.compile(r"check_(?:ajax_)?referer|wp_verify_nonce", re.I)),
        (7, re.compile(r"get_current_user_id|author|owner|post_author", re.I)),
        (8, re.compile(r"sanitize_|absint|intval|validate_", re.I)),
        (12, re.compile(r"esc_(?:html|attr|url|js)|wp_kses", re.I)),
    )
    added, removed = [], []
    for line in (diff_text or "").splitlines():
        if line.startswith(("+++", "---", "@@")):
            continue
        if line.startswith("+"):
            added.append(line[1:].strip())
        elif line.startswith("-"):
            removed.append(line[1:].strip())
    changes = []
    for component_id, pattern in rules:
        new_hits = [line for line in added if pattern.search(line)]
        old_hits = [line for line in removed if pattern.search(line)]
        if new_hits or old_hits:
            changes.append({
                "component_id": component_id,
                "added_guard_lines": new_hits,
                "removed_guard_lines": old_hits,
            })
    stable_id = _stable_id("PD", source_ref, diff_text or "")
    owner_id = candidate_id or stable_id
    evidence = make_source_evidence_record(
        owner_id, 35, "patch_diff_change", "observed" if changes else "unknown",
        {"source_ref": source_ref, "guard_changes": changes,
         "review_required": True}, source_ref, "heuristic")
    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "patch_change_evidence",
        "patch_id": stable_id,
        "candidate_id": candidate_id,
        "source_ref": source_ref,
        "guard_changes": changes,
        "source_evidence": [evidence],
        "proof_level": "static_non_proof",
        "review_required": True,
    }
    record["receipt"] = _receipt(record)
    return record


def _clone_group_ids(clones: list[dict[str, Any]], threshold: float
                     ) -> dict[int, tuple[str, float | None]]:
    fingerprints = []
    for clone in clones:
        code = str(clone.get("code") or clone.get("source_code") or "")
        fingerprints.append(fingerprint_code(code) if code else None)
    parents = list(range(len(clones)))

    def find(index: int) -> int:
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    similarities: dict[tuple[int, int], float] = {}
    for left in range(len(clones)):
        for right in range(left + 1, len(clones)):
            if not fingerprints[left] or not fingerprints[right]:
                continue
            similarity = token_similarity(
                fingerprints[left]["tokens"], fingerprints[right]["tokens"])
            similarities[(left, right)] = similarity
            if similarity >= threshold:
                root_left, root_right = find(left), find(right)
                parents[max(root_left, root_right)] = min(root_left, root_right)
    members: dict[int, list[str]] = {}
    for index, clone in enumerate(clones):
        root = find(index)
        members.setdefault(root, []).append(
            str(clone.get("plugin") or clone.get("function") or index))
    result = {}
    for index in range(len(clones)):
        root = find(index)
        names = sorted(members[root])
        group_id = (_stable_id("CG", *names) if len(names) > 1 else None)
        scores = [value for (left, right), value in similarities.items()
                  if index in (left, right) and value >= threshold]
        result[index] = (group_id, max(scores) if scores else None)
    return result


def _variant_record(scope: str, item: dict[str, Any], operation: str,
                    missing: list[str], status: str, reason: str,
                    clone_group_id: str | None = None,
                    similarity: float | None = None) -> dict[str, Any]:
    parent = str(item.get("source_occurrence_id") or "")
    target_plugin = str(item.get("target_plugin_slug") or
                        item.get("plugin_slug") or item.get("plugin") or "unknown")
    target_version = str(item.get("target_plugin_version") or
                         item.get("plugin_version") or "unknown")
    function = str(item.get("name") or item.get("function") or "unknown")
    code = str(item.get("code") or item.get("source_code") or "")
    code_fp = fingerprint_code(code)["fingerprint"] if code else None
    candidate_id = _stable_id("var_", parent, scope, target_plugin,
                              function, operation, code_fp or "unknown")
    source_evidence = make_source_evidence_record(
        candidate_id, 35, "variant_correlation", "observed" if code_fp
        or clone_group_id or item.get("shared_component_id") else "unknown",
        {"scope": scope, "source_occurrence_id": parent or None,
         "target_plugin_slug": target_plugin,
         "handler_fingerprint": code_fp,
         "clone_group_id": clone_group_id,
         "similarity": similarity, "review_required": True},
        "variant:" + candidate_id, "heuristic")
    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "variant_candidate",
        "candidate_id": candidate_id,
        "variant_id": candidate_id,
        "source_occurrence_id": parent or None,
        "source_version_id": item.get("source_version_id"),
        "source_sha256": item.get("source_sha256"),
        "scope": scope,
        "plugin": target_plugin,
        "target_plugin_slug": target_plugin,
        "target_plugin_version": target_version,
        "function": function,
        "operation": operation,
        "installs": item.get("installs"),
        "missing_guards": missing,
        "shared_component_id": item.get("shared_component_id"),
        "clone_group_id": clone_group_id or item.get("clone_group_id"),
        "handler_fingerprint": code_fp or item.get("handler_fingerprint"),
        "similarity": similarity,
        "similarity_threshold": item.get("similarity_threshold"),
        "confidence": "heuristic",
        "status": status,
        "reason": reason,
        "review_required": True,
        "verified": False,
        "proof_level": "similarity_lead",
        "source_evidence": [source_evidence],
    }
    record["receipt"] = _receipt(record)
    return record


def mine_patch_variants(
    handlers: list[dict[str, Any]],
    clones: list[dict[str, Any]] | None = None,
    patch_diffs: list[dict[str, Any]] | None = None,
    similarity_threshold: float = 0.9,
) -> list[dict[str, Any]]:
    """Create reviewable sibling, patch and clone leads without proof claims."""
    if not 0 <= similarity_threshold <= 1:
        raise ValueError("similarity threshold must be between zero and one")
    records: list[dict[str, Any]] = []
    groups: dict[str, list[dict[str, Any]]] = {}
    for handler in handlers:
        operation = str(handler.get("operation") or handler.get("name") or "")
        groups.setdefault(operation, []).append(handler)
    for operation, group in sorted(groups.items()):
        if len(group) < 2:
            continue
        all_guards = set()
        for handler in group:
            all_guards.update(handler.get("guards") or [])
        for handler in group:
            guards = set(handler.get("guards") or [])
            missing = sorted(all_guards - guards)
            if not missing:
                continue
            records.append(_variant_record(
                "sibling_handler", handler, operation, missing,
                "candidate" if handler.get("reachable", True) else "parked",
                "sibling guard asymmetry requires source review"))

    clone_rows = clones or []
    group_ids = _clone_group_ids(clone_rows, similarity_threshold)
    for index, clone in enumerate(clone_rows):
        if list(clone.get("guards") or []):
            continue
        group_id, computed_similarity = group_ids[index]
        similarity = clone.get("similarity", computed_similarity)
        if similarity is not None and float(similarity) < similarity_threshold:
            continue
        records.append(_variant_record(
            "clone", clone, str(clone.get("operation") or "clone"),
            list(clone.get("missing_guards") or ["capability"]),
            "candidate" if clone.get("reachable", True) else "parked",
            "clone correlation requires source and reachability review",
            clone_group_id=group_id, similarity=(
                float(similarity) if similarity is not None else None)))

    for patch in patch_diffs or []:
        diff_record = extract_patch_change_evidence(
            str(patch.get("diff") or ""),
            str(patch.get("source_ref") or "patch.diff"),
            str(patch.get("source_occurrence_id") or "") or None)
        item = {**patch, "name": patch.get("function") or "patch_diff",
                "source_evidence": diff_record["source_evidence"],
                "patch_id": diff_record["patch_id"]}
        record = _variant_record(
            "patch_diff", item, str(patch.get("operation") or "patch"), [],
            "candidate", "patch change may indicate a variant; review required")
        record["patch_evidence"] = diff_record
        record["receipt"] = _receipt(record)
        records.append(record)
    return records


def validate_variant_record(record: dict[str, Any]) -> None:
    required = {
        "schema_version", "record_type", "candidate_id", "scope", "plugin",
        "function", "status", "reason",
        "variant_id", "verified", "proof_level", "review_required",
    }
    missing = sorted(required - set(record))
    if missing:
        raise ValueError(f"variant record missing fields: {', '.join(missing)}")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported variant schema_version")
    if record.get("record_type") != "variant_candidate":
        raise ValueError("record_type must be variant_candidate")
    if record.get("verified") is not False \
            or record.get("proof_level") != "similarity_lead":
        raise ValueError("variant similarity cannot be proof")
    if record.get("status") not in {"candidate", "parked"}:
        raise ValueError("invalid variant review status")
    if _receipt(record) != record.get("receipt"):
        raise ValueError("variant receipt mismatch")


def _read_jsonl(path: str | Path | None) -> list[dict[str, Any]]:
    if path is None:
        return []
    records = []
    for line_number, line in enumerate(
            Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSONL at line {line_number}: {exc}") from exc
        if not isinstance(value, dict):
            raise ValueError(f"expected JSON object at line {line_number}")
        records.append(value)
    return records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="echograph-variant-miner")
    parser.add_argument("--handlers")
    parser.add_argument("--clones")
    parser.add_argument("--patch-diffs")
    parser.add_argument("--out", required=True)
    parser.add_argument("--similarity-threshold", type=float, default=0.9)
    args = parser.parse_args(argv)
    if not feature_enabled():
        print(f"disabled: set {FLAG_ENV}=1 to run variant mining",
              file=sys.stderr)
        return 2
    records = mine_patch_variants(
        _read_jsonl(args.handlers), _read_jsonl(args.clones),
        _read_jsonl(args.patch_diffs), args.similarity_threshold)
    for record in records:
        validate_variant_record(record)
    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("".join(json.dumps(record, sort_keys=True) + "\n"
                                  for record in records), encoding="utf-8")
    print(json.dumps({"count": len(records), "output": str(output),
                      "proof_promoted": False}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# --- Echograph variant-group helpers (merged from echograph/variant_miner.py) ---
# Merged 2026-12-29: this was the former echograph/variant_miner.py (the
# §12.4 guard-diff helpers), while the code above is the Plan 17 patch-pair
# miner. Same filename, disjoint APIs; consolidated to one module so there
# is a single variant_miner home. Names are prefixed where they collided
# conceptually (echograph_fingerprint_files / echograph_clone_clusters /
# echograph_evidence_merge) — the old echograph module remains importable
# content-wise via these names; see tests/test_critique_integration.py.
from collections.abc import Iterable as _Iterable
from dataclasses import dataclass as _dataclass, field as _field, asdict as _asdict

from policies.constants import VARIANT_GUARD_PATTERNS as _ECHOGRAPH_GUARD_PATTERNS


def _echograph_guards_in(text: str) -> set[str]:
    return {name for name, rx in _ECHOGRAPH_GUARD_PATTERNS if rx.search(text or "")}


@_dataclass
class EchographPatchPattern:
    slug: str
    added_guards: list[str] = _field(default_factory=list)
    removed_guards: list[str] = _field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return _asdict(self)


def extract_patch_pattern(before_text: str, after_text: str, slug: str = "") -> EchographPatchPattern:
    """Diff texts (SVN tag vs trunk / version vs version) -> guards added."""
    b, a = _echograph_guards_in(before_text), _echograph_guards_in(after_text)
    return EchographPatchPattern(slug=slug, added_guards=sorted(a - b), removed_guards=sorted(b - a))


def variant_groups_for_guards(findings_with_files: list[tuple[Any, str]], pattern: EchographPatchPattern) -> list[dict[str, Any]]:
    """Siblings whose handler slice lacks a newly-added guard are variants."""
    if not pattern.added_guards:
        return []
    wanted = set(pattern.added_guards)
    variants = [f for f, text in findings_with_files if wanted & (wanted - _echograph_guards_in(text))]
    from .echograph.decision import collapse_root_causes as _collapse_root_causes
    groups = _collapse_root_causes(variants)
    return [{**g.to_dict(), "source": "patch_variant", "patch_slug": pattern.slug} for g in groups]


def echograph_fingerprint_files(root: Path) -> dict[str, str]:
    """Corpus component fingerprint store (path -> fingerprint) for clones."""
    from .echograph.decision import component_fingerprint as _component_fingerprint
    out: dict[str, str] = {}
    for p in sorted(Path(root).rglob("*.php")):
        parts = [x.lower() for x in p.parts]
        if "vendor" in parts or "node_modules" in parts:
            continue
        fake = {"file_path": p.name}
        out[p.as_posix()] = _component_fingerprint(fake)
    return out


def echograph_clone_clusters(fingerprints: dict[str, str]) -> dict[str, list[str]]:
    by_fp: dict[str, list[str]] = {}
    for path, fp in fingerprints.items():
        by_fp.setdefault(fp, []).append(path)
    return {fp: ps for fp, ps in by_fp.items() if len(set(ps)) > 1}


def echograph_evidence_merge(rows: _Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge duplicate evidence rows sharing a stable candidate spine (§11)."""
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
