"""Optional evidence wiring for Wave 1 feature flags.

Runs actor-lattice extraction, guard-dominance proofs, and active-learning
triage slices at the end of a pipeline run when their flags are enabled. All
outputs are read-only summaries/artifacts; feature flags off preserves prior
behaviour.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True) + "\n")




def _enclosing_function_name(source: str, sink_line: int) -> str | None:
    active: list[tuple[int, str]] = []
    depth = 0
    result = None
    for idx, line in enumerate(source.splitlines(), start=1):
        start_depth = depth
        m = __import__("re").search(r"(?:^|[^A-Za-z0-9_])function\s+([A-Za-z_]\w*)\s*\(", line)
        if m:
            active.append((start_depth, m.group(1)))
        depth += line.count("{") - line.count("}")
        if idx == sink_line and active:
            result = active[-1][1]
        while active and depth <= active[-1][0]:
            active.pop()
    return result


def _actor_matches_for_name(actor_records: list[dict[str, Any]], name: str) -> list[dict[str, Any]]:
    matches = []
    for record in actor_records:
        cb = record.get("callback_ref") or {}
        callback = str(record.get("callback") or "")
        if (
            cb.get("function") == name
            or cb.get("method") == name
            or callback == name
            or callback.endswith("::" + name)
        ):
            matches.append(record)
    return matches


def _infer_actor_for_candidate(
    actor_records: list[dict[str, Any]] | None,
    *,
    source: str | None,
    sink_line: int,
    candidate: dict[str, Any],
    summaries: list[dict[str, Any]] | None = None,
    call_edges: list[dict[str, Any]] | None = None,
    file_path: str = "",
) -> tuple[str, dict[str, Any] | None]:
    if not actor_records or source is None:
        return "unknown", None
    from cog3_graph.actor_lattice import ACTOR_ORDER

    func_name = _enclosing_function_name(source, sink_line)
    if not func_name:
        return "unknown", None

    def evidence_for(matches: list[dict[str, Any]], function: str, path: list[str] | None = None) -> dict[str, Any]:
        return {
            "status": "resolved",
            "function": function,
            "resolution_path": path or [function],
            "entrypoints": [
                {
                    "entrypoint_id": m.get("entrypoint_id"),
                    "kind": m.get("kind"),
                    "hook_name": m.get("hook_name"),
                    "min_actor": m.get("min_actor"),
                    "actor_proof": m.get("actor_proof"),
                }
                for m in matches
            ],
        }

    direct_matches = _actor_matches_for_name(actor_records, func_name)
    known = [m for m in direct_matches if m.get("min_actor") in ACTOR_ORDER]
    if known:
        best = min(known, key=lambda m: ACTOR_ORDER[m["min_actor"]])
        return str(best["min_actor"]), evidence_for(direct_matches, func_name)

    if not summaries or not call_edges:
        return "unknown", None

    sink_summary = next(
        (
            s for s in summaries
            if s.get("file") == file_path
            and int(s.get("start_line", 0)) <= sink_line <= int(s.get("end_line", 0))
        ),
        None,
    )
    if sink_summary is None:
        sink_summary = next((s for s in summaries if s.get("name") == func_name), None)
    if sink_summary is None:
        return "unknown", None

    by_id = {s.get("function_id"): s for s in summaries}
    reverse: dict[str, list[str]] = {}
    for edge in call_edges or []:
        if edge.get("resolved") and edge.get("callee") in by_id and edge.get("caller") in by_id:
            reverse.setdefault(str(edge["callee"]), []).append(str(edge["caller"]))

    queue: list[tuple[str, list[str]]] = [(str(sink_summary["function_id"]), [func_name])]
    visited: set[str] = set()
    matched_records: list[dict[str, Any]] = []
    matched_paths: list[list[str]] = []
    while queue:
        current_id, path = queue.pop(0)
        if current_id in visited or len(path) > 6:
            continue
        visited.add(current_id)
        summary = by_id.get(current_id)
        if summary is None:
            continue
        name = str(summary.get("name") or "")
        matches = _actor_matches_for_name(actor_records, name)
        if matches:
            matched_records.extend(matches)
            matched_paths.append(path)
        for caller_id in reverse.get(current_id, []):
            caller = by_id.get(caller_id)
            caller_name = str(caller.get("name")) if caller else "?"
            queue.append((caller_id, [caller_name] + path))

    known = [m for m in matched_records if m.get("min_actor") in ACTOR_ORDER]
    if not known:
        return "unknown", None
    best = min(known, key=lambda m: ACTOR_ORDER[m["min_actor"]])
    evidence = evidence_for(matched_records, func_name, matched_paths[0] if matched_paths else None)
    evidence["resolution_paths"] = matched_paths
    return str(best["min_actor"]), evidence


def _summary_for_sink(summaries, file_path: str, sink_line: int):
    for summary in summaries or []:
        if summary.get("file") == file_path and int(summary.get("start_line", 0)) <= sink_line <= int(summary.get("end_line", 0)):
            return summary
    return None


def _caller_guards_for_sink(
    workspace: Path | None,
    summaries: list[dict[str, Any]],
    hook_edges: list[dict[str, Any]],
    call_edges: list[dict[str, Any]],
    sink_summary: dict[str, Any] | None,
    candidate_id: str,
    _cache: dict[str, str | None] | None = None,
    _php_texts: dict[str, str] | None = None,
) -> list[dict[str, Any]] | None:
    if sink_summary is None or (workspace is None and _php_texts is None):
        return None
    name = str(sink_summary.get("name") or "")
    for edge in hook_edges:
        cb = edge.get("callback")
        if cb and (cb == name or str(cb).endswith("::" + name)):
            # Hook callbacks have framework-controlled call sites; do not credit
            # a direct-call guard from another location.
            return None
    callers = [
        ce for ce in call_edges
        if ce.get("resolved") and ce.get("callee") == sink_summary.get("function_id")
        and ce.get("caller") != sink_summary.get("function_id")
    ]
    if not callers:
        return None
    from cog4_gates.guard_prover import prove_guard_dominance

    guards: list[dict[str, Any]] = []
    for ce in callers:
        caller = next((s for s in summaries if s.get("function_id") == ce.get("caller")), None)
        if caller is None:
            return None
        caller_source, _fp = _read_source(workspace, {"file_path": caller["file"]}, _cache, _php_texts)
        if caller_source is None:
            return None
        lines = caller_source.splitlines()
        call_line = None
        pattern = re.compile(r"(?:^|[^A-Za-z0-9_])" + re.escape(name) + r"\s*\(")
        for ln in range(int(caller["start_line"]), min(len(lines), int(caller["end_line"])) + 1):
            if pattern.search(lines[ln - 1]):
                call_line = ln
                break
        if call_line is None:
            return None
        proof = prove_guard_dominance(
            caller_source, candidate_id=candidate_id, sink_line=call_line, source_file=caller["file"]
        )
        if proof.get("verdict") != "dominating_guard":
            return None
        for guard in proof.get("dominating_guards", []):
            item = dict(guard)
            item["via_caller"] = caller.get("name")
            item["caller_file"] = caller.get("file")
            guards.append(item)
    return guards or None


def _survivor_source(out_dir: Path) -> tuple[Path | None, list[dict[str, Any]]]:
    candidates = [
        out_dir / "cog6" / "survivors.jsonl",
        out_dir / "cog5" / "survivors_raw.jsonl",
    ]
    for path in candidates:
        if not path.is_file():
            continue
        records: list[dict[str, Any]] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                records.append(item)
        return path, records
    return None, []


def _read_source(workspace: Path | None, candidate: dict[str, Any], _cache: dict[str, str | None] | None = None, _php_texts: dict[str, str] | None = None) -> tuple[str | None, str]:
    file_path = str(
        candidate.get("file_path") or candidate.get("file")
        or candidate.get("canonical_file") or ""
    )
    if not file_path:
        return None, file_path
    if _cache is not None and file_path in _cache:
        return _cache[file_path], file_path
    if _php_texts is not None and file_path in _php_texts:
        text = _php_texts[file_path]
        if _cache is not None:
            _cache[file_path] = text
        return text, file_path
    if workspace is None:
        return None, file_path
    path = workspace / file_path
    if not path.is_file():
        if _cache is not None:
            _cache[file_path] = None
        return None, file_path
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        text = None
    if _cache is not None:
        _cache[file_path] = text
    return text, file_path


def wire_optional_evidence(
    *,
    out_dir: Path,
    workspace: Path | None,
    summary: Any,
    php_texts: dict[str, str] | None = None,
) -> None:
    """Run enabled Wave 1 evidence modules and attach artifacts/counts."""
    from cog3_graph.actor_lattice import analyze_plugin, feature_enabled as actor_enabled
    from cog3_graph.summaries import analyze_workspace, feature_enabled as summaries_enabled
    from cog4_gates.guard_prover import feature_enabled as guard_enabled, prove_guard_dominance
    from cog4_gates.nonce_exposure import analyze_workspace as analyze_nonce_graph, feature_enabled as nonce_enabled
    from cog4_gates.mass_assignment import analyze_workspace as analyze_mass_assignment, feature_enabled as mass_enabled
    from wp_audit_harness.triage import attribute_sink_line, build_slice, feature_enabled as triage_enabled
    from wp_audit_harness.evidence_merge import merge_slices_with_artifacts, summarize_evidence, write_evidence_bundle
    from wp_audit_harness.detector_runtime import extract_candidate_evidence
    from wp_audit_harness.source_evidence import extract_source_evidence

    actor_records = None
    if actor_enabled() and workspace is not None and workspace.is_dir():
        actor_records, stats = analyze_plugin(workspace, slug=getattr(summary, "plugin_slug", None), php_texts=php_texts)
        actor_path = out_dir / "cog3" / "actor_lattice.jsonl"
        _write_jsonl(actor_path, actor_records)
        summary.artifacts["actor_lattice"] = str(actor_path)
        summary.counts["actor_lattice_entries"] = int(stats.get("entrypoints", 0))
        summary.counts["actor_lattice_unknown_actor"] = int(stats.get("unknown_actor", 0))

    summaries: list[dict[str, Any]] = []
    hook_edges: list[dict[str, Any]] = []
    call_edges: list[dict[str, Any]] = []
    if (summaries_enabled() or guard_enabled()) and workspace is not None and workspace.is_dir():
        summaries, hook_edges, call_edges = analyze_workspace(workspace, php_texts=php_texts)
        if summaries_enabled():
            summary_path = out_dir / "cog3" / "function_summaries.jsonl"
            _write_jsonl(summary_path, summaries)
            _write_jsonl(out_dir / "cog3" / "hook_edges.jsonl", hook_edges)
            _write_jsonl(out_dir / "cog3" / "call_edges.jsonl", call_edges)
            summary.artifacts["function_summaries"] = str(summary_path)
            summary.counts["function_summaries"] = len(summaries)
            summary.counts["hook_edges"] = len(hook_edges)
            summary.counts["call_edges"] = len(call_edges)

    if mass_enabled() and workspace is not None and workspace.is_dir():
        mass_records = analyze_mass_assignment(workspace, php_texts=php_texts)
        mass_path = out_dir / "cog4" / "mass_assignment.jsonl"
        _write_jsonl(mass_path, mass_records)
        summary.artifacts["mass_assignment"] = str(mass_path)
        candidates = [r for r in mass_records if r.get("record_type") == "mass_assignment_candidate"]
        summary.counts["mass_assignment_candidates"] = len(candidates)
        summary.counts["mass_assignment_kills"] = sum(1 for r in candidates if r.get("verdict") == "kill")
        summary.counts["mass_assignment_dangerous_keys"] = sum(
            1 for r in candidates if r.get("dangerous_keys_reachable")
        )

    if nonce_enabled() and workspace is not None and workspace.is_dir():
        nonce_records = analyze_nonce_graph(workspace, php_texts=php_texts)
        nonce_path = out_dir / "cog4" / "nonce_graph.jsonl"
        _write_jsonl(nonce_path, nonce_records)
        summary.artifacts["nonce_graph"] = str(nonce_path)
        summary.counts["nonce_mints"] = sum(1 for r in nonce_records if r.get("record_type") == "nonce_mint")
        summary.counts["nonce_verifies"] = sum(1 for r in nonce_records if r.get("record_type") == "nonce_verify")
        pairs = [r for r in nonce_records if r.get("record_type") == "nonce_pair"]
        summary.counts["nonce_pairs"] = len(pairs)
        summary.counts["nonce_exposed_pairs"] = sum(1 for p in pairs if p.get("verdict") == "exposed")

    candidate_path, candidates = _survivor_source(out_dir)

    _source_cache: dict[str, str | None] = {}
    proofs_by_id: dict[str, dict[str, Any]] = {}
    if guard_enabled() and candidate_path is not None:
        proofs: list[dict[str, Any]] = []
        counts = {"dominating": 0, "no_dominating": 0, "unknown": 0}
        for candidate in candidates:
            cid = str(
                candidate.get("candidate_id") or candidate.get("finding_id")
                or candidate.get("id") or "candidate"
            )
            source, file_path = _read_source(workspace, candidate, _source_cache, php_texts)
            sink_line = int(candidate.get("line_start") or candidate.get("line") or 0)
            if source is not None and sink_line > 0:
                attribution = attribute_sink_line(
                    source,
                    sink_line,
                    sink_expr=str(candidate.get("sink_type") or candidate.get("sink_symbol") or ""),
                    code_slice=str(candidate.get("code_slice") or candidate.get("snippet") or ""),
                )
                sink_line = int(attribution.get("line") or sink_line)
            if source is None or sink_line <= 0:
                record = {
                    "schema_version": "1.0.0",
                    "candidate_id": cid,
                    "source_file": file_path,
                    "sink_line": sink_line,
                    "verdict": "unknown",
                    "decision": "keep",
                    "unknown_reason": "source_unavailable" if source is None else "sink_line_unavailable",
                    "dominating_guards": [],
                    "ineffective_guards": [],
                    "counterexample_path": [],
                    "closure_complete": False,
                }
                record["receipt"] = hashlib.sha256(
                    json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
                counts["unknown"] += 1
            else:
                record = prove_guard_dominance(
                    source, candidate_id=cid, sink_line=sink_line, source_file=file_path
                )
                if record["verdict"] != "dominating_guard" and summaries:
                    sink_summary = _summary_for_sink(summaries, file_path, sink_line)
                    caller_guards = _caller_guards_for_sink(
                        workspace, summaries, hook_edges, call_edges, sink_summary, cid, _source_cache, php_texts
                    )
                    if caller_guards:
                        record["verdict"] = "dominating_guard"
                        record["decision"] = "kill"
                        record["dominating_guards"] = list(record.get("dominating_guards", [])) + caller_guards
                        record["caller_guard_proof"] = True
                        record["receipt"] = hashlib.sha256(
                            json.dumps({k: v for k, v in record.items() if k != "receipt"}, sort_keys=True, separators=(",", ":")).encode("utf-8")
                        ).hexdigest()
                if record["verdict"] == "dominating_guard":
                    counts["dominating"] += 1
                else:
                    counts["no_dominating"] += 1
            proofs.append(record)
            proofs_by_id[cid] = record
        proof_path = out_dir / "cog5" / "guard_proofs.jsonl"
        _write_jsonl(proof_path, proofs)
        summary.artifacts["guard_proofs"] = str(proof_path)
        summary.counts["guard_proof_dominating"] = counts["dominating"]
        summary.counts["guard_proof_no_dominating"] = counts["no_dominating"]
        summary.counts["guard_proof_unknown"] = counts["unknown"]

    if triage_enabled() and candidate_path is not None:
        slices: list[dict[str, Any]] = []
        unknown_actor = 0
        detector_records: dict[str, list[dict[str, Any]]] = {
            "value_domain": [], "file_model": [], "sql_context": [], "state_flow": [],
            "taint_map": [], "escaping_state": [], "template_engine": [], "ssrf_gate": [],
            "type_juggling": [], "closure": [], "chain_synth": [],
            "sibling_diff": [], "variant_miner": [],
            "source_evidence": [],
        }
        for candidate in candidates:
            source, file_path = _read_source(workspace, candidate, _source_cache, php_texts)
            sink_line = int(candidate.get("line_start") or candidate.get("line") or 0)
            sink_expr = str(candidate.get("sink_type") or candidate.get("sink_symbol") or "")
            if source is not None and sink_line > 0:
                sink_line = int(attribute_sink_line(
                    source, sink_line, sink_expr=sink_expr,
                    code_slice=str(candidate.get("code_slice") or candidate.get("snippet") or ""),
                ).get("line") or sink_line)
            enriched = dict(candidate)
            if enriched.get("auth_context") in {None, "", "unknown"} and actor_records:
                actor, entrypoint_evidence = _infer_actor_for_candidate(
                    actor_records, source=source, sink_line=sink_line, candidate=candidate,
                    summaries=summaries, call_edges=call_edges, file_path=file_path,
                )
                if actor != "unknown":
                    enriched["actor"] = actor
                    if entrypoint_evidence:
                        enriched["entrypoint_evidence"] = entrypoint_evidence
            slice_record = build_slice(enriched, source=source, source_file=file_path)
            source_records = extract_source_evidence(enriched)
            slice_record["source_evidence"] = source_records
            detector_records["source_evidence"].extend(source_records)
            cid = str(enriched.get("candidate_id") or enriched.get("finding_id") or enriched.get("id") or "candidate")
            line_text = ""
            if source and 1 <= sink_line <= len(source.splitlines()):
                line_text = source.splitlines()[sink_line - 1]
            observed_sanitizers = [
                str(item.get("sanitizer")) for item in (slice_record.get("sanitizer_verdict") or {}).get("observed", [])
                if item.get("sanitizer")
            ]
            extracted = extract_candidate_evidence(
                cid,
                vuln_type=str(enriched.get("vulnerability_type") or enriched.get("cwe_candidate") or ""),
                source=source,
                sink_line=sink_line,
                line_text=line_text or sink_expr,
                sanitizers=observed_sanitizers,
            )
            for family, records in extracted.items():
                detector_records[family].extend(records)
            proof = proofs_by_id.get(cid)
            if proof and proof.get("caller_guard_proof") and proof.get("verdict") == "dominating_guard":
                nonce_evidence = (slice_record.get("guard_verdict") or {}).get("nonce", {"mints": [], "verifies": []})
                slice_record["guard_verdict"] = {
                    "verdict": "dominating_guard",
                    "decision": "kill",
                    "dominating_guards": proof.get("dominating_guards", []),
                    "ineffective_guards": proof.get("ineffective_guards", []),
                    "nonce": nonce_evidence,
                    "caller_guard_proof": True,
                }
            if slice_record.get("actor") == "unknown":
                unknown_actor += 1
            slices.append(slice_record)
        for family, records in detector_records.items():
            if not records:
                continue
            subdir = "cog5" if family in {"closure", "chain_synth", "sibling_diff", "variant_miner"} else "cog4"
            artifact_path = out_dir / subdir / f"{family}.jsonl"
            _write_jsonl(artifact_path, records)
            summary.artifacts[family] = str(artifact_path)
            summary.counts[f"{family}_records"] = len(records)
        slices = merge_slices_with_artifacts(out_dir, slices)
        slice_path = out_dir / "cog6" / "triage_slices.jsonl"
        _write_jsonl(slice_path, slices)
        summary.artifacts["triage_slices"] = str(slice_path)
        summary.counts["triage_slices"] = len(slices)
        summary.counts["triage_unknown_actor"] = unknown_actor
        evidence_counts = summarize_evidence(slices)
        if evidence_counts["candidates"]:
            bundle_path = write_evidence_bundle(out_dir, slices)
            summary.artifacts["evidence_bundle"] = str(bundle_path)
            summary.counts["evidence_merge_candidates"] = evidence_counts["candidates"]
            summary.counts["evidence_merge_entries"] = evidence_counts["entries"]
            summary.counts["evidence_merge_kills"] = evidence_counts["kills"]
            summary.counts["evidence_merge_unknowns"] = evidence_counts["unknowns"]
