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
from collections.abc import Iterable as _Iterable
from dataclasses import dataclass as _dataclass, field as _field, asdict as _asdict

from policies.constants import VARIANT_GUARD_PATTERNS as _ECHOGRAPH_GUARD_PATTERNS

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


def _read_patch_diff_texts(path: str | Path | None) -> list[str]:
    """--patch-diffs file: plain diff text, JSONL strings, or JSONL {diff} rows."""
    if path is None:
        return []
    text = Path(path).read_text(encoding="utf-8")
    rows: list[str] = []
    parsed_any = False
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            parsed_any = False
            break
        parsed_any = True
        if isinstance(value, str):
            rows.append(value)
        elif isinstance(value, dict) and isinstance(value.get("diff"), str):
            rows.append(value["diff"])
        else:
            parsed_any = False
            break
    if parsed_any and rows:
        return rows
    return [text] if text.strip() else []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="echograph-variant-miner",
        description=(
            "Variant mining is feature-flagged: it returns 2 unless "
            f"{FLAG_ENV}=1, including when --patch-diffs or --queue-db "
            "is given explicitly."))
    parser.add_argument("--handlers")
    parser.add_argument("--clones")
    parser.add_argument("--patch-diffs",
                        help="plain diff text file, or JSONL of diff strings / "
                             "{diff, slug} rows; also runs the end-to-end "
                             "patch-diff miner (extract_patch_diff + "
                             "mine_variants_end_to_end)")
    parser.add_argument("--queue-db",
                        help="LifecycleStore SQLite path; mined records with a "
                             "source_occurrence_id are enqueued via "
                             "auto_return_to_queue (flag still required)")
    parser.add_argument("--out", required=True)
    parser.add_argument("--similarity-threshold", type=float, default=0.9)
    args = parser.parse_args(argv)
    if not feature_enabled():
        print(f"disabled: set {FLAG_ENV}=1 to run variant mining",
              file=sys.stderr)
        return 2
    patch_rows = _read_jsonl(args.patch_diffs) \
        if args.patch_diffs and _looks_like_jsonl(args.patch_diffs) else []
    records = mine_patch_variants(
        _read_jsonl(args.handlers), _read_jsonl(args.clones),
        patch_rows, args.similarity_threshold)
    if args.patch_diffs:
        handlers = _read_jsonl(args.handlers)
        grouped: dict[str, list[dict[str, Any]]] = {}
        for handler in handlers:
            slug = str(handler.get("plugin_slug") or handler.get("plugin")
                       or "unknown")
            grouped.setdefault(slug, []).append(handler)
        seen = {r["candidate_id"] for r in records}
        for record in mine_variants_end_to_end(
                grouped, _read_patch_diff_texts(args.patch_diffs),
                threshold=args.similarity_threshold):
            if record["candidate_id"] not in seen:
                records.append(record)
                seen.add(record["candidate_id"])
    for record in records:
        validate_variant_record(record)
    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("".join(json.dumps(record, sort_keys=True) + "\n"
                                  for record in records), encoding="utf-8")
    summary: dict[str, Any] = {"count": len(records), "output": str(output),
                               "proof_promoted": False}
    if args.queue_db:
        from .echograph.store import LifecycleStore, connect
        conn = connect(str(args.queue_db))
        try:
            summary["queued"] = auto_return_to_queue(
                records, LifecycleStore(conn))
        finally:
            conn.close()
    print(json.dumps(summary))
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

# --- End-to-end patch-diff variant mining (gap 3) ---

def _looks_like_jsonl(path) -> bool:
    try:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if line.strip():
                value = json.loads(line)
                return isinstance(value, dict) and "diff" in value
    except Exception:
        return False
    return False


def _svn_parse(diff_text: str):
    """Best-effort lazy import of sibling svn_diff parser; None if absent."""
    try:
        from .echograph.svn_diff import parse_svn_diff  # type: ignore
    except Exception:
        return None
    try:
        return parse_svn_diff(diff_text or "")
    except Exception:
        return None


def _split_diff_sections(diff_text: str) -> list[tuple[str, str]]:
    """Split unified/SVN diff into (path, section_text) pairs."""
    text = diff_text or ""
    sections: list[tuple[str, str]] = []
    current_path = ""
    current: list[str] = []
    have_section = False

    def flush():
        nonlocal current, have_section
        if have_section and current:
            sections.append((current_path, "\n".join(current)))
        current = []
        have_section = False

    for line in text.splitlines():
        stripped = line.strip()
        is_opener = False
        new_path = current_path
        if stripped.startswith("diff --git"):
            parts = stripped[len("diff --git"):].strip().split()
            new_path = parts[1] if len(parts) >= 2 else (parts[0] if parts else "")
            is_opener = True
        elif stripped.startswith("Index:"):
            new_path = stripped[len("Index:"):].strip()
            is_opener = True
        if is_opener:
            if any(line.startswith(("+", "-", "@")) for line in current):
                flush()
            current_path = new_path
            have_section = True
            current.append(line)
            continue
        if line.startswith("+++ ") and not any(line.startswith("+++ ") and not line.startswith("+++") for line in current):
            if not current_path or current_path.startswith("a/"):
                candidate = line[4:].strip()
                if candidate and candidate != "/dev/null":
                    current_path = candidate
        current.append(line)
        have_section = True
    flush()
    if not sections and text.strip():
        sections.append((current_path, text))
    normalized = []
    for path, body in sections:
        p = path or ""
        if p.startswith(("a/", "b/")):
            p = p[2:]
        normalized.append((p, body))
    return normalized


def _guards_in_lines(lines: list[str]) -> list[str]:
    return sorted(_echograph_guards_in("\n".join(lines)))


def extract_patch_diff(diff_text: str, slug: str = "") -> dict[str, Any]:
    """Parse unified/SVN diff into per-file guard changes + overall pattern.

    Uses sibling echograph.svn_diff.parse_svn_diff lazily when available;
    otherwise falls back to local section split + extract_patch_pattern /
    extract_patch_change_evidence. Fail-closed: empty input -> empty lists.
    """
    text = diff_text or ""
    changed_files: list[dict[str, Any]] = []

    svn_result = _svn_parse(text)
    svn_files = None
    if isinstance(svn_result, dict):
        svn_files = svn_result.get("files") or svn_result.get("changed_files")
    elif isinstance(svn_result, list):
        svn_files = svn_result
    if isinstance(svn_files, list) and svn_files:
        for entry in svn_files:
            if not isinstance(entry, dict):
                continue
            path = str(entry.get("path") or entry.get("file") or "")
            before_lines = [str(x) for x in (entry.get("removed_lines") or entry.get("before_lines") or [])]
            after_lines = [str(x) for x in (entry.get("added_lines") or entry.get("after_lines") or [])]
            if not before_lines and not after_lines:
                body = str(entry.get("diff") or entry.get("text") or "")
                before_lines = [line[1:] for line in body.splitlines() if line.startswith("-") and not line.startswith("---")]
                after_lines = [line[1:] for line in body.splitlines() if line.startswith("+") and not line.startswith("+++")]
            pat = extract_patch_pattern("\n".join(before_lines), "\n".join(after_lines), slug=slug)
            changed_files.append({
                "path": path,
                "guards_before": _guards_in_lines(before_lines),
                "guards_after": _guards_in_lines(after_lines),
                "added_guards": pat.added_guards,
                "removed_guards": pat.removed_guards,
            })

    if not changed_files:
        for path, body in _split_diff_sections(text):
            before_lines = [line[1:] for line in body.splitlines() if line.startswith("-") and not line.startswith("---")]
            after_lines = [line[1:] for line in body.splitlines() if line.startswith("+") and not line.startswith("+++")]
            pat = extract_patch_pattern("\n".join(before_lines), "\n".join(after_lines), slug=slug)
            changed_files.append({
                "path": path,
                "guards_before": _guards_in_lines(before_lines),
                "guards_after": _guards_in_lines(after_lines),
                "added_guards": pat.added_guards,
                "removed_guards": pat.removed_guards,
            })

    added: set[str] = set()
    removed: set[str] = set()
    for f in changed_files:
        added.update(f["added_guards"])
        removed.update(f["removed_guards"])
    effective_slug = slug
    if not effective_slug:
        for f in changed_files:
            if f["path"]:
                effective_slug = f["path"].strip("/").split("/")[0] or ""
                break
    pattern = EchographPatchPattern(slug=effective_slug, added_guards=sorted(added), removed_guards=sorted(removed))
    evidence = extract_patch_change_evidence(text, source_ref=effective_slug or "patch.diff")
    return {
        "slug": effective_slug,
        "added_guards": sorted(added),
        "removed_guards": sorted(removed),
        "changed_files": changed_files,
        "pattern": pattern.to_dict(),
        "patch_evidence": evidence,
        "receipt": _receipt({"slug": effective_slug, "changed_files": changed_files}),
    }


def _tokens_of(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, dict):
        tokens = value.get("tokens")
        if tokens:
            return sorted(str(t).lower() for t in tokens)
        code = value.get("code") or value.get("source_code") or ""
        if code:
            return fingerprint_code(str(code))["tokens"]
        return []
    if isinstance(value, str):
        return fingerprint_code(value)["tokens"]
    return sorted(str(t).lower() for t in value)


class VariantSimilarityIndex:
    """In-memory token-set similarity index with JSON persistence."""

    def __init__(self, entries: dict[str, list[str]] | None = None):
        self._entries: dict[str, list[str]] = {}
        for key, tokens in (entries or {}).items():
            self._entries[str(key)] = sorted(set(tokens))

    def __len__(self) -> int:
        return len(self._entries)

    def add_fingerprint(self, entry_id: str, fingerprint: Any) -> None:
        if not str(entry_id):
            raise ValueError("similarity index entry needs an id")
        self._entries[str(entry_id)] = sorted(set(_tokens_of(fingerprint)))

    def query(self, tokens: Any, threshold: float = 0.9) -> list[dict[str, Any]]:
        if not 0 <= threshold <= 1:
            raise ValueError("similarity threshold must be between zero and one")
        wanted = set(_tokens_of(tokens))
        scored = []
        for entry_id, entry_tokens in self._entries.items():
            similarity = token_similarity(sorted(wanted), entry_tokens)
            if similarity >= threshold:
                scored.append({"id": entry_id, "similarity": similarity})
        scored.sort(key=lambda r: (-r["similarity"], r["id"]))
        return scored

    def save(self, path: str | Path) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = {"schema_version": SCHEMA_VERSION, "entries": {k: self._entries[k] for k in sorted(self._entries)}}
        target.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "VariantSimilarityIndex":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        entries = data.get("entries") if isinstance(data, dict) else data
        if not isinstance(entries, dict):
            raise ValueError("invalid similarity index file")
        index = cls()
        for entry_id, tokens in entries.items():
            index._entries[str(entry_id)] = sorted(set(str(t) for t in tokens))
        return index


def _handler_slug(handler: dict[str, Any]) -> str:
    return str(handler.get("target_plugin_slug") or handler.get("plugin_slug") or handler.get("plugin") or "unknown")


def _handler_operation(handler: dict[str, Any]) -> str:
    return str(handler.get("operation") or handler.get("name") or handler.get("function") or "")


def _handler_guards(handler: dict[str, Any]) -> set[str]:
    guards = set(handler.get("guards") or handler.get("guards_observed") or [])
    code = str(handler.get("code") or handler.get("source_code") or "")
    if code:
        guards.update(_echograph_guards_in(code))
    return guards


def _handler_identity(handler: dict[str, Any], pos: int) -> str:
    explicit = handler.get("index_id") or handler.get("handler_id")
    if explicit:
        return str(explicit)
    parts = [_handler_slug(handler), str(handler.get("name") or handler.get("function") or ""), str(handler.get("source_occurrence_id") or "")]
    if not parts[1] and not parts[2]:
        return _stable_id("H", pos, _handler_slug(handler))
    return _stable_id("H", *parts)


def _handler_by_identity(handlers: list[dict[str, Any]], identity: str):
    for pos, handler in enumerate(handlers):
        if _handler_identity(handler, pos) == identity:
            return handler
    return None


def _dedupe_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for record in records:
        key = record["candidate_id"]
        existing = seen.get(key)
        if existing is None or sorted(record.get("missing_guards") or []) > sorted(existing.get("missing_guards") or []):
            seen[key] = record
    return [seen[k] for k in sorted(seen)]


def mine_variants_end_to_end(handlers_by_plugin: dict[str, Any], patch_diffs: list[Any] | None = None, index: VariantSimilarityIndex | None = None, threshold: float = 0.9) -> list[dict[str, Any]]:
    """Combine (a) sibling asymmetry, (b) clone similarity via index,
    (c) patch-diff pattern variants. All records are similarity leads."""
    if not 0 <= threshold <= 1:
        raise ValueError("similarity threshold must be between zero and one")
    all_handlers: list[dict[str, Any]] = []
    for bucket_slug, handlers in (handlers_by_plugin or {}).items():
        for handler in handlers or []:
            item = dict(handler)
            item.setdefault("plugin", bucket_slug)
            all_handlers.append(item)
    records: list[dict[str, Any]] = []

    groups: dict[str, list[dict[str, Any]]] = {}
    for handler in all_handlers:
        groups.setdefault(_handler_operation(handler), []).append(handler)
    for operation, group in sorted(groups.items()):
        if len(group) < 2 or not operation:
            continue
        union: set[str] = set()
        for handler in group:
            union.update(_handler_guards(handler))
        for handler in group:
            missing = sorted(union - _handler_guards(handler))
            if not missing:
                continue
            records.append(_variant_record("sibling_handler", handler, operation, missing, "candidate" if handler.get("reachable", True) else "parked", "sibling guard asymmetry requires source review"))

    sim_index = index
    if sim_index is None:
        sim_index = VariantSimilarityIndex()
        for pos, handler in enumerate(all_handlers):
            code = str(handler.get("code") or handler.get("source_code") or "")
            if code:
                sim_index.add_fingerprint(_handler_identity(handler, pos), fingerprint_code(code))
    for pos, handler in enumerate(all_handlers):
        code = str(handler.get("code") or handler.get("source_code") or "")
        if not code:
            continue
        own_id = _handler_identity(handler, pos)
        hits = [h for h in sim_index.query(fingerprint_code(code)["tokens"], threshold) if h["id"] != own_id]
        if not hits:
            continue
        best = hits[0]
        missing = list(handler.get("missing_guards") or [])
        guards = _handler_guards(handler)
        if not missing:
            chosen = None
            for hit in hits:
                other = _handler_by_identity(all_handlers, hit["id"])
                if other is not None and _handler_guards(other) - guards:
                    chosen = (hit, sorted(_handler_guards(other) - guards))
                    break
            if chosen:
                best, missing = chosen
            elif not guards:
                missing = ["capability"]
            else:
                continue
        records.append(_variant_record("clone", handler, _handler_operation(handler) or "clone", missing, "candidate" if handler.get("reachable", True) else "parked", "clone similarity via index requires source and reachability review", clone_group_id=_stable_id("CG", own_id, best["id"]), similarity=float(best["similarity"])))

    for diff_text in patch_diffs or []:
        if isinstance(diff_text, dict):
            diff_body = str(diff_text.get("diff") or "")
            diff_slug = str(diff_text.get("slug") or diff_text.get("plugin_slug") or "")
            diff_source = str(diff_text.get("source_occurrence_id") or "") or None
        else:
            diff_body = str(diff_text or "")
            diff_slug = ""
            diff_source = None
        extracted = extract_patch_diff(diff_body, slug=diff_slug)
        added = extracted["added_guards"]
        if not added:
            continue
        for handler in all_handlers:
            if extracted["slug"] and _handler_slug(handler) == extracted["slug"]:
                continue
            handler_guards = _handler_guards(handler)
            missing = sorted(set(added) - handler_guards)
            if not missing:
                continue
            item = dict(handler)
            if diff_source and not item.get("source_occurrence_id"):
                item["source_occurrence_id"] = diff_source
            elif not item.get("source_occurrence_id"):
                for other in all_handlers:
                    if _handler_slug(other) == extracted["slug"] and other.get("source_occurrence_id"):
                        item["source_occurrence_id"] = other["source_occurrence_id"]
                        break
            op = _handler_operation(handler)
            record = _variant_record("patch_diff", item, op or "patch", missing, "candidate" if handler.get("reachable", True) else "parked", "guard added in patched plugin is missing in this sibling; patch-diff pattern requires source review")
            record["patch_diff"] = {"slug": extracted["slug"], "added_guards": extracted["added_guards"], "removed_guards": extracted["removed_guards"], "changed_files": extracted["changed_files"]}
            record["receipt"] = _receipt(record)
            records.append(record)

    records = _dedupe_records(records)
    for record in records:
        validate_variant_record(record)
    return records


def auto_return_to_queue(records: list[dict[str, Any]], store: Any) -> int:
    """Enqueue records carrying a real source_occurrence_id; skip others.

    Returns number enqueued. Records without one are never fabricated.
    Import of the store module is lazy / duck-typed for test doubles.
    """
    if store is None:
        raise ValueError("auto_return_to_queue needs a LifecycleStore")
    try:
        from .echograph.store import LifecycleStore  # noqa: F401
    except Exception:
        pass
    enqueued = 0
    for record in records or []:
        validate_variant_record(record)
        source_occurrence_id = record.get("source_occurrence_id")
        if not source_occurrence_id:
            continue
        store.record_variant_lead(str(source_occurrence_id), record)
        enqueued += 1
    return enqueued


def enqueue_patch_variants(store: Any, diffs: list[Any], handlers: Any) -> int:
    """Corpus helper: mine end-to-end from patch diffs + handlers and enqueue.

    handlers may be flat list or dict grouped by plugin slug; diffs items
    may be raw strings or {diff, slug} dicts. Returns number enqueued."""
    if isinstance(handlers, dict):
        grouped = handlers
    else:
        grouped = {}
        for handler in handlers or []:
            grouped.setdefault(_handler_slug(handler), []).append(handler)
    records = mine_variants_end_to_end(grouped, list(diffs or []))
    return auto_return_to_queue(records, store)

