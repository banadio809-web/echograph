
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

from ..gates import canonicalize_path
from ..models import CandidatePath
from .builtin_scanner import ELIGIBILITY_ALIASES

_ECHOGRAPH_CLASS = "arbitrary_options_update"

# EchoGraph classes now traced beyond options (general sink rule).
_ECHOGRAPH_CLASSES = frozenset({
    "arbitrary_options_update", "arbitrary_file_upload",
    "arbitrary_file_read", "arbitrary_file_delete", "rce",
    "auth_bypass_admin", "privesc_admin",
})


def _candidate_class(cand):
    hint = str((cand or {}).get("vuln_class_hint") or "").strip()
    return hint if hint in _ECHOGRAPH_CLASSES else _ECHOGRAPH_CLASS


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


def _sink_call_snippet(sink, literals, option_name, cand=None):
    """Reconstruct the sink call so Cog 4 gates see the real option-name expr.

    G2 (arbitrary options update) inspects arg0 of update_option(...) in the
    candidate snippet. Feeding a bare option name or bare sink target hides
    the argument shape, so literal option names would slip through the
    LITERAL_OPTION_NAME kill that the builtin scanner already applies.
    """
    target = str(sink.get("target") or "update_option")
    if cand is not None and _candidate_class(cand) != _ECHOGRAPH_CLASS:
        # General sink: reconstruct decisive-arg call from literals.
        decisive = str(literals.get("name_expr") or "").strip()
        other = str(literals.get("value_expr") or "").strip()
        arg_idx = sink.get("arg")
        if decisive:
            if arg_idx == 1 and other:
                return "{}({}, {})".format(target, other, decisive)
            return "{}({})".format(target, decisive)
        return target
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
    snippet = _sink_call_snippet(sink, literals, option_name, cand)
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
        class_id=_candidate_class(cand),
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
                  eligible_classes=None, rel_files=None, out_dir=None,
                  lab_base_url=None, lab_events_path=None,
                  lab_ledger_path=None, php_texts=None, lab_transport=None):
    warnings = []
    summary = {"status": "ok", "candidates": 0}
    if eligible_classes and not any(_eligible(c, eligible_classes) for c in _ECHOGRAPH_CLASSES):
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
            # Item 7: prefer the shared in-memory PHP texts when the caller
            # supplied them (single tree read for every analyser).
            if php_texts is not None and rel in php_texts:
                if len(php_texts[rel].encode("utf-8", errors="replace")) > MAX_PHP_BYTES:
                    continue
                files[rel] = php_texts[rel]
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
            if eligible_classes and not _eligible(_candidate_class(cand), eligible_classes):
                continue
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
        # ---- Item 5: Echograph is one stage, not four manual CLIs ----
        # frontier -> compile -> optional lab differential, in-process.
        # Every candidate gets a stamped hypothesis_id + dynamic verdict
        # in CandidatePath.metadata so Cog5/Cog6 consume verdicts instead
        # of re-running anything. Non-fatal: failures degrade to a warning.
        dynamic_rows = []
        frontier_info = {"status": "skipped", "weak": 0, "unique": 0, "capped": 0}
        compile_stats = {}
        hyp_by_candidate = {}
        try:
            from wp_audit_harness.echograph.frontier import build_frontier
            _norm, _weak, _unique, _capped = build_frontier([r["candidate"] for r in rows])
            frontier_info = {"status": "ok", "weak": len(_weak),
                             "unique": len(_unique), "capped": len(_capped)}
            # Frontier verdict/score keyed by candidate_id from the
            # normalized/capped records (build_frontier preserves ids).
            _front_by_id = {}
            for _rec in list(_capped) + list(_norm):
                _cid = _rec.get("candidate_id")
                if _cid and _cid not in _front_by_id:
                    _front_by_id[_cid] = {
                        "verdict": _rec.get("verdict"),
                        "frontier_score": _rec.get("frontier_score"),
                        "guard_state": _rec.get("guard_state"),
                        "in_frontier": _rec in _capped,
                    }
        except Exception as exc:  # noqa: BLE001 - stage must not fail the scan
            warnings.append("EchoGraph frontier failed: " + str(exc))
            _front_by_id = {}
        try:
            from wp_audit_harness.echograph.compiler import compile_candidates, load_policies
            _pol_dir = Path(__file__).resolve().parents[2] / "policies" / "echograph"
            if _pol_dir.is_dir():
                _policies = load_policies(_pol_dir)
                _only = [r["candidate"] for r in rows]
                _compiled = compile_candidates(_only, _policies)
                compile_stats = dict(_compiled.stats or {})
                # Map hypothesis -> source candidate ids via evidence_refs
                # plus (entrypoint_id, sink_site) fallback.
                _by_site = {}
                for _r in rows:
                    _c = _r["candidate"]
                    _s = _c.get("sink") or {}
                    _ep = _c.get("entrypoint") or {}
                    _by_site.setdefault((_ep.get("id"), _s.get("site")), []).append(_c.get("candidate_id"))
                for _h in _compiled.hypotheses:
                    _hd = _h.to_dict()
                    _cands = list(_by_site.get((_hd.get("entrypoint_id"), _hd.get("sink_site")), []))
                    for _cid in _cands:
                        hyp_by_candidate[_cid] = _hd
        except Exception as exc:  # noqa: BLE001
            warnings.append("EchoGraph compile failed: " + str(exc))
        # Optional lab differential: only when a lab base_url AND events
        # file were explicitly configured. Never default-live.
        diff_by_hyp = {}
        if lab_base_url and lab_events_path:
            try:
                from wp_audit_harness.echograph.runner import run_differential
                for _hd in {id(v): v for v in hyp_by_candidate.values()}.values():
                    try:
                        _res = run_differential(_hd, lab_base_url, lab_events_path,
                                                transport=lab_transport,
                                                ledger_path=lab_ledger_path)
                        diff_by_hyp[_hd["hypothesis_id"]] = _res
                    except Exception as exc:  # noqa: BLE001
                        warnings.append("EchoGraph differential failed for "
                                        + str(_hd.get("hypothesis_id")) + ": " + str(exc))
            except Exception as exc:  # noqa: BLE001
                warnings.append("EchoGraph differential unavailable: " + str(exc))
        # Stamp hypothesis/frontier/dynamic verdicts onto each path and
        # build the machine-readable verdict file Cog5/Cog6 consume.
        _DIFF_MAP = {"confirmed_candidate": "confirmed",
                     "refuted_candidate": "refuted",
                     "inconclusive": "inconclusive"}
        for _row, _path in zip(rows, paths_out):
            _cand = _row["candidate"]
            _cid = _cand.get("candidate_id")
            _hd = hyp_by_candidate.get(_cid) or {}
            _hid = _hd.get("hypothesis_id")
            _diff = diff_by_hyp.get(_hid) if _hid else None
            _dverdict = (_diff or {}).get("verdict")
            _front = _front_by_id.get(_cid) or {}
            _poc_text = ""
            if _diff:
                _lines = []
                for _run in (_diff.get("runs") or []):
                    _lines.append("{} {} status={} token={}".format(
                        _run.get("variant", ""), _run.get("parameter", ""),
                        _run.get("status", ""), _run.get("token", "")))
                _poc_text = "\n".join(_lines)
            if _hid:
                _path.metadata["hypothesis_id"] = _hid
            _path.metadata["echograph_frontier"] = _front or None
            _path.metadata["echograph_dynamic_verdict"] = (
                _DIFF_MAP.get(str(_dverdict).lower(), str(_dverdict or "unknown"))
                if _dverdict else "unknown")
            _path.metadata["echograph_lab_receipt"] = _diff
            dynamic_rows.append({
                "candidate_id": _cid,
                "path_id": _path.id,
                "hypothesis_id": _hid,
                "scope_verdict": ((_row.get("echograph_scope") or {}).get("verdict")),
                "frontier_verdict": _front.get("verdict"),
                "frontier_score": _front.get("frontier_score"),
                "in_frontier": bool(_front.get("in_frontier")),
                "dynamic_verdict": _path.metadata["echograph_dynamic_verdict"],
                "differential_verdict": _dverdict,
                "poc_text": _poc_text,
                "poc_environment": (("lab base_url={} events={}".format(
                    lab_base_url, lab_events_path)) if _diff else ""),
            })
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
            "frontier": frontier_info,
            "compile": compile_stats,
            "dynamic_verdicts": len(dynamic_rows),
        }
        if out_dir is not None:
            out = Path(out_dir)
            out.mkdir(parents=True, exist_ok=True)
            cand_path = out / "echograph_candidates.jsonl"
            cand_path.write_text("".join(json.dumps(r, sort_keys=True, default=str) + "\n" for r in rows), encoding="utf-8")
            summary["candidates_path"] = str(cand_path)
            dyn_path = out / "echograph_dynamic_verdicts.jsonl"
            dyn_path.write_text("".join(json.dumps(r, sort_keys=True, default=str) + "\n" for r in dynamic_rows), encoding="utf-8")
            summary["dynamic_verdicts_path"] = str(dyn_path)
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
