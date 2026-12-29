
"""EchoGraph adapter for Cog 4: scan_plugin candidates as CandidatePaths.

EchoGraph is an options-update-centric static scanner. This adapter
feeds its candidates into Cog 4 as candidate_only evidence so they
flow through the normal kill gates and Cog5 bridging, without
changing packet eligibility semantics. Non-fatal: failures degrade
to an error summary, never an exception.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from ..gates import canonicalize_path
from ..models import CandidatePath
from .builtin_scanner import ELIGIBILITY_ALIASES

_ECHOGRAPH_CLASS = "arbitrary_options_update"


def _eligible(class_id, eligible_set):
    if not eligible_set:
        return True
    allowed = ELIGIBILITY_ALIASES.get(class_id, frozenset({class_id}))
    return bool(allowed & {item.lower() for item in eligible_set})


def _parse_site(site):
    text = str(site or "")
    if ":" in text:
        file_part, _, line_part = text.rpartition(":")
        try:
            return canonicalize_path(file_part), max(1, int(line_part))
        except ValueError:
            pass
    return canonicalize_path(text), 1


def _sink_call_snippet(sink, literals, option_name):
    """Reconstruct the sink call so Cog 4 gates see the real option-name expr.

    G2 (arbitrary options update) inspects arg0 of update_option(...) in the
    candidate snippet. Feeding a bare option name or bare sink target hides
    the argument shape, so literal option names would slip through the
    LITERAL_OPTION_NAME kill that the builtin scanner already applies.
    """
    target = str(sink.get("target") or "update_option")
    name_expr = str(literals.get("name_expr") or "").strip()
    if not name_expr:
        return str(option_name or target)
    value_expr = str(literals.get("value_expr") or "").strip()
    if value_expr:
        return "{}({}, {})".format(target, name_expr, value_expr)
    return "{}({})".format(target, name_expr)


def _entrypoint_ref(cand, scoped):
    entry = cand.get("entrypoint") if isinstance(cand.get("entrypoint"), dict) else {}
    hook = "{}:{}".format(entry.get("kind") or "", entry.get("id") or "").strip(":")
    return {
        "candidate_id": cand.get("candidate_id"),
        "entrypoint_id": entry.get("id"),
        "hook": hook,
        "actor": cand.get("actor"),
        "verdict": (scoped or {}).get("verdict"),
        "score": (scoped or {}).get("score"),
    }


def echograph_candidate_to_path(cand, scoped):
    sink = cand.get("sink") if isinstance(cand.get("sink"), dict) else {}
    site = sink.get("site") or ""
    canonical_file, line = _parse_site(site)
    literals = cand.get("literals") if isinstance(cand.get("literals"), dict) else {}
    source = cand.get("source") if isinstance(cand.get("source"), dict) else {}
    entry = cand.get("entrypoint") if isinstance(cand.get("entrypoint"), dict) else {}
    hooks = "{}:{}".format(entry.get("kind") or "", entry.get("id") or "")
    option_name = literals.get("option_name") or ""
    snippet = _sink_call_snippet(sink, literals, option_name)
    metadata = {
        "authority": "candidate_only",
        "engine": "echograph",
        "echograph_candidate_id": cand.get("candidate_id"),
        "echograph_scope": scoped,
        "guards_observed": cand.get("guards_observed") or [],
        "name_control": cand.get("name_control") or {},
        "literals": literals,
        "static_confidence": cand.get("static_confidence"),
        "actor": cand.get("actor"),
        "plugin_slug": cand.get("plugin_slug"),
        "plugin_version": cand.get("plugin_version"),
    }
    sig = hashlib.sha256(
        "|".join([str(cand.get("candidate_id") or ""), str(site),
                  str(sink.get("arg")), str(option_name)]).encode("utf-8")
    ).hexdigest()
    return CandidatePath(
        id="echograph-" + str(cand.get("candidate_id") or sig[:16]),
        class_id=_ECHOGRAPH_CLASS,
        engine="echograph",
        canonical_file=canonical_file,
        line=line,
        source_node=str(source.get("path") or entry.get("id") or "request"),
        intermediates=[str(p) for p in (cand.get("static_path") or [])],
        sink_node=str(sink.get("target") or literals.get("name_expr") or "update_option"),
        snippet=snippet,
        hook=hooks.strip(":"),
        sig_hash=sig,
        metadata=metadata,
    )


def run_echograph(workspace, slug="", version="", installs=None,
                  eligible_classes=None, rel_files=None, out_dir=None):
    warnings = []
    summary = {"status": "ok", "candidates": 0}
    if not _eligible(_ECHOGRAPH_CLASS, eligible_classes):
        summary["status"] = "skipped_ineligible_class"
        summary["verdict_counts"] = {}
        summary["category_counts"] = {}
        return [], warnings, summary
    try:
        from wp_audit_harness.echograph.candidates import MAX_PHP_BYTES, SKIP_DIRS, scan_plugin
        from wp_audit_harness.echograph.scope import scope_record
    except Exception as exc:
        warnings.append("EchoGraph unavailable: " + str(exc))
        summary = {"status": "error", "error": type(exc).__name__ + ": " + str(exc),
                   "candidates": 0, "verdict_counts": {}, "category_counts": {}}
        return [], warnings, summary
    root = Path(workspace).resolve()
    files = {}
    try:
        if not root.is_dir():
            raise FileNotFoundError("PHP workspace is not a directory: " + str(root))
        if rel_files is None:
            paths = sorted(p for p in root.rglob("*.php") if p.is_file() and not p.is_symlink())
        else:
            paths = []
            for rel in rel_files:
                candidate = (root / rel).resolve()
                try:
                    candidate.relative_to(root)
                except ValueError as exc:
                    raise ValueError("Changed file escapes workspace: " + repr(rel)) from exc
                if candidate.suffix.lower() == ".php" and candidate.is_file() and not candidate.is_symlink():
                    paths.append(candidate)
            paths = sorted(set(paths))
        for path in paths:
            rel = path.relative_to(root).as_posix()
            lowered = "/" + rel.lower()
            if any(skip in lowered for skip in SKIP_DIRS):
                continue
            parts = rel.lower().split("/")
            if any(seg.startswith("vendor") for seg in parts[:-1]):
                continue
            try:
                if path.stat().st_size > MAX_PHP_BYTES:
                    continue
                files[rel] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
        result = scan_plugin(slug, version, files, installs)
        candidates = list(result.get("candidates") or [])
        verdict_counts = {}
        category_counts = {}
        # Collapse candidates that describe the same sink from different
        # entrypoints of the same plugin (for example a wp_ajax_ and
        # wp_ajax_nopriv_ pair reaching one handler). Keep the highest-scoring
        # candidate and record the sibling entrypoints on it so the
        # anonymous-reachable variant is never lost to the authenticated one.
        by_site = {}
        for cand in candidates:
            try:
                scoped = scope_record(cand, {slug: installs} if installs is not None else None)
            except Exception:
                scoped = {"verdict": "unknown", "category": None, "in_scope": False}
            path = echograph_candidate_to_path(cand, scoped)
            literals = cand.get("literals") if isinstance(cand.get("literals"), dict) else {}
            sink = cand.get("sink") if isinstance(cand.get("sink"), dict) else {}
            site_key = (
                path.canonical_file, path.line, path.sink_node,
                str(literals.get("option_name") or ""), str(sink.get("arg")),
            )
            entry = {
                "candidate": cand,
                "scoped": scoped,
                "path": path,
                "score": float((scoped or {}).get("score") or 0),
                "entrypoints": [],
            }
            kept = by_site.get(site_key)
            if kept is None:
                by_site[site_key] = entry
                continue
            if entry["score"] > kept["score"]:
                entry["entrypoints"] = kept["entrypoints"] + [
                    _entrypoint_ref(kept["candidate"], kept["scoped"])
                ]
                by_site[site_key] = entry
            else:
                kept["entrypoints"].append(_entrypoint_ref(cand, scoped))
        ordered = sorted(
            by_site.values(),
            key=lambda e: (-e["score"], e["path"].canonical_file, e["path"].line, e["path"].id),
        )
        rows = []
        paths_out = []
        for entry in ordered:
            cand = entry["candidate"]
            scoped = entry["scoped"]
            path = entry["path"]
            if entry["entrypoints"]:
                cand = dict(cand)
                cand["duplicate_entrypoints"] = entry["entrypoints"]
                path.metadata["echograph_duplicate_entrypoints"] = entry["entrypoints"]
            verdict = str(scoped.get("verdict") or "unknown")
            verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1
            category = scoped.get("category")
            if category:
                category_counts[str(category)] = category_counts.get(str(category), 0) + 1
            rows.append({"candidate": cand, "echograph_scope": scoped})
            paths_out.append(path)
        summary = {
            "status": "ok",
            "php_files": len(files),
            "entrypoints": int(result.get("entrypoints") or 0),
            "handlers_resolved": int(result.get("handlers_resolved") or 0),
            "candidates": len(paths_out),
            "raw_candidates": len(candidates),
            "duplicates_collapsed": len(candidates) - len(paths_out),
            "verdict_counts": verdict_counts,
            "category_counts": category_counts,
            "active_installs": installs,
        }
        if out_dir is not None:
            out = Path(out_dir)
            out.mkdir(parents=True, exist_ok=True)
            cand_path = out / "echograph_candidates.jsonl"
            cand_path.write_text("".join(json.dumps(r, sort_keys=True, default=str) + "\n" for r in rows), encoding="utf-8")
            summary["candidates_path"] = str(cand_path)
            (out / "echograph_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
        return paths_out, warnings, summary
    except Exception as exc:
        warnings.append("EchoGraph scan failed: " + str(exc))
        summary = {"status": "error", "error": type(exc).__name__ + ": " + str(exc),
                   "candidates": 0, "verdict_counts": {}, "category_counts": {}}
        if out_dir is not None:
            try:
                out = Path(out_dir)
                out.mkdir(parents=True, exist_ok=True)
                (out / "echograph_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
            except OSError:
                pass
        return [], warnings, summary
