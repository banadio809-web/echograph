"""CLI entrypoint: `python3 -m cog6_export`."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Sequence

from cog6_export.dedupe import DedupeEngine, DedupeVerdict
from cog6_export.lab_pack import scaffold_lab_pack
from cog6_export.models import load_eligibility, load_manifest, load_survivors
from cog6_export.packets import PatchstackPacketBuilder, WordfencePacketBuilder
from cog6_export.sarif_export import export_remediation_jsonl, export_sarif
from cog6_export.scope_routing import evaluate_scope_routing
from cog6_export.workflow import WorkflowDB, WorkflowState
from cog6_export.log_helpers import check_packet_quality_gate, submission_ready


def _package_raw_analyzer_reports(
    out_path: Path,
    reports: dict[str, dict[str, object]] | None,
    *,
    allowed_root: Path | None,
) -> tuple[dict[str, dict[str, object]], str, list[str]]:
    packaged: dict[str, dict[str, object]] = {}
    warnings: list[str] = []
    if not reports:
        return packaged, "", warnings
    if allowed_root is None:
        return packaged, "", ["Raw analyzer reports were not packaged because no allowed source root was supplied."]

    root = allowed_root.resolve()
    target_dir = out_path / "analyzer_reports"
    for tool_name, reference in sorted(reports.items()):
        source = Path(str(reference.get("path", "")))
        if source.is_symlink() or not source.is_file():
            warnings.append(f"Raw {tool_name} SARIF is missing or is a symlink; attachment omitted.")
            continue
        resolved = source.resolve()
        try:
            resolved.relative_to(root)
        except ValueError:
            warnings.append(f"Raw {tool_name} SARIF is outside the allowed report root; attachment omitted.")
            continue
        raw_bytes = resolved.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        expected = str(reference.get("sha256", ""))
        if not expected or digest != expected:
            warnings.append(f"Raw {tool_name} SARIF hash does not match Cog 4 provenance; attachment omitted.")
            continue
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", tool_name).strip("._-").lower() or "analyzer"
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / f"{safe_name}.sarif"
        target.write_bytes(raw_bytes)
        packaged[safe_name] = {
            "path": target.relative_to(out_path).as_posix(),
            "sha256": digest,
            "size_bytes": len(raw_bytes),
            "format": "SARIF 2.1.0",
        }

    manifest_path = ""
    if packaged:
        manifest_path_obj = target_dir / "manifest.json"
        manifest_path_obj.write_text(
            json.dumps({"schema_version": "1.0.0", "reports": packaged}, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        manifest_path = str(manifest_path_obj)
    return packaged, manifest_path, warnings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cog6_export",
        description="Cog 6: Pre-Filing Dedupe, Packet Builder & Remediation Exporter (defensive, no auto-submit).",
    )
    parser.add_argument("--survivors", required=True, help="Path to survivors.jsonl (or JSON array)")
    parser.add_argument("--eligibility", required=True, help="Path to eligibility_decision.json (Cog 2)")
    parser.add_argument("--manifest", required=True, help="Path to workspace_manifest.json (Cog 1)")
    parser.add_argument("--out-dir", required=True, help="Output directory for SARIF, JSONL, and packet drafts")
    parser.add_argument("--offline", action="store_true",
                        help="Offline dedupe from cache files only; missing/stale cache = UNKNOWN (fail-closed)")
    parser.add_argument("--wordfence-cache", default=None, help="Wordfence feed cache JSON ({fetched_at, entries})")
    parser.add_argument("--osv-cache", default=None, help="OSV advisory cache JSON")
    parser.add_argument("--github-cache", default=None, help="GitHub issues/PRs cache JSON")
    parser.add_argument("--scaffold-lab-packs", action="store_true",
                        help="Generate lab/<finding>/ dirs+README for dedupe-clear eligible findings (no execution)")
    parser.add_argument("--state-db", default=None, help="Optional SQLite path for human sign-off state DB")
    parser.add_argument("--scope-ledger", default=None, help="Optional scope submission ledger JSONL; locked fingerprints block packaging for the other program")
    parser.add_argument("--wordfence-tier", default="standard", choices=["standard", "resourceful", "1337"], help="Wordfence researcher tier for scope routing")
    parser.add_argument("--wordfence-pending", type=int, default=0, help="Pending Wordfence submissions for scope routing")
    return parser


def run_pipeline(
    *,
    survivors_path: Path | str,
    eligibility_path: Path | str,
    manifest_path: Path | str,
    out_dir: Path | str,
    offline: bool = False,
    state_db: Path | str | None = None,
    dedupe_engine: DedupeEngine | None = None,
    wordfence_cache: str | None = None,
    osv_cache: str | None = None,
    github_cache: str | None = None,
    scaffold_lab_packs: bool = False,
    scope_ledger_path: Path | str | None = None,
    wordfence_tier: str = "standard",
    wordfence_pending: int = 0,
    raw_analyzer_reports: dict[str, dict[str, object]] | None = None,
    raw_analyzer_root: Path | None = None,
) -> dict[str, object]:
    """Execute the Cog 6 pre-filing pipeline end-to-end without auto-submitting."""
    survivors = load_survivors(survivors_path)
    eligibility = load_eligibility(eligibility_path)
    manifest = load_manifest(manifest_path)

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    db_path = Path(state_db) if state_db else out_path / "workflow.db"

    engine = dedupe_engine or DedupeEngine(
        offline=offline, wordfence_cache=wordfence_cache,
        osv_cache=osv_cache, github_cache=github_cache,
    )
    wf_builder = WordfencePacketBuilder()
    ps_builder = PatchstackPacketBuilder()

    dedupe_map = {}
    _serialized: list[dict[str, object]] = []
    decision_summary: dict[str, object] = {}
    summary_items = []
    packets_written: list[str] = []
    lab_packs: list[dict[str, object]] = []

    with WorkflowDB(db_path) as db:
        for finding in survivors:
            db.register_survivor(finding.finding_id, finding.plugin_slug)
            result = engine.run(finding, manifest)
            dedupe_map[finding.finding_id] = result

            current = db.get_state(finding.finding_id)
            if current == WorkflowState.SURVIVOR:
                if result.verdict == DedupeVerdict.CLEAR:
                    db.transition(
                        finding.finding_id,
                        WorkflowState.DEDUPE_CLEAR,
                        dedupe_verdict=result.verdict.value,
                        note="All read-only dedupe connectors clear",
                    )
                elif result.verdict in {DedupeVerdict.PUBLIC_ISSUE, DedupeVerdict.INCOMPLETE_PATCH_TAIL}:
                    db.transition(
                        finding.finding_id,
                        WorkflowState.DO_NOT_SUBMIT,
                        stamp=result.stamp,
                        re_audit_watch=result.re_audit_watch,
                        dedupe_verdict=result.verdict.value,
                        note=f"Auto-stamped DO-NOT-SUBMIT ({result.verdict.value})",
                    )
                else:
                    db.transition(
                        finding.finding_id,
                        WorkflowState.DEDUPE_UNKNOWN,
                        dedupe_verdict=result.verdict.value,
                        note="; ".join(result.connector_gaps) or "Connector degraded",
                    )

            breaker_warnings: dict[str, list[str]] = {}
            # Canonical gate decides packaging (evaluate_scope_routing =
            # evaluate_scope + router.route). The Cog2 eligibility flag is
            # only a legacy fallback when the gate is unavailable; a hold/
            # none routing or locked program never gets a packet.
            scope_routing = None
            _gate_programs: list[str] = []
            if result.verdict == DedupeVerdict.CLEAR:
                scope_routing = evaluate_scope_routing(
                    finding, manifest, eligibility,
                    wordfence_tier=wordfence_tier,
                    wordfence_pending=wordfence_pending,
                    ledger_path=scope_ledger_path,
                )
                if scope_routing and scope_routing.get("status") == "evaluated":
                    _route_to = str((scope_routing.get("decision") or {}).get("route_to", ""))
                    _blocked = set(scope_routing.get("blocked_programs", []) or [])
                    for _prog in ("wordfence", "patchstack"):
                        _st = str((scope_routing.get(_prog) or {}).get("status", ""))
                        if _st == "eligible" and _prog not in _blocked:
                            if _route_to in ("", _prog):
                                _gate_programs.append(_prog)
                    # Exclusivity: when routed to one program, package only
                    # that one even if the other is also eligible.
                    if _route_to in ("wordfence", "patchstack") and _route_to in _gate_programs:
                        _gate_programs = [_route_to]
                elif eligibility.in_scope_flag:
                    _gate_programs = list(eligibility.eligible_programs)
            if scaffold_lab_packs and result.verdict == DedupeVerdict.CLEAR and _gate_programs:
                lab_packs.append(scaffold_lab_pack(
                    out_path, finding, manifest,
                    programs=tuple(_gate_programs),
                ).to_dict())
            if result.verdict == DedupeVerdict.CLEAR and _gate_programs:
                for prog in _gate_programs:
                    status = db.check_circuit_breaker(prog)
                    if status.blocked:
                        breaker_warnings[prog] = list(status.reasons)
                        continue
                    if scope_routing and prog in scope_routing.get("blocked_programs", []):
                        breaker_warnings[prog] = [f"Scope ledger lock blocks packaging for {prog}"]
                        continue
                    if prog == "wordfence":
                        pkt = wf_builder.build(finding, manifest, result,
                            local_lab_verified=(str(getattr(finding, "dynamic_verdict", "unknown")).lower() == "confirmed" and bool(finding.lab_receipt)),
                            poc_text=(getattr(finding, "poc_text", "") or None),
                            poc_environment=(getattr(finding, "poc_environment", "") or None),)
                        _ok, _missing = check_packet_quality_gate(pkt)
                        pkt["packet_quality_gate"] = {"ok": _ok, "missing_fields": _missing}
                        pkt["submission_ready"] = submission_ready(pkt)  # quality gate AND packet_ready AND non-mock
                        j_path, m_path = wf_builder.write(pkt, out_path)
                        packets_written.extend([str(j_path), str(m_path)])
                    elif prog == "patchstack":
                        pkt = ps_builder.build(finding, manifest, result,
                            local_lab_verified=(str(getattr(finding, "dynamic_verdict", "unknown")).lower() == "confirmed" and bool(finding.lab_receipt)),
                            how_to_reproduce=(getattr(finding, "poc_text", "") or None),)
                        _ok, _missing = check_packet_quality_gate(pkt)
                        pkt["packet_quality_gate"] = {"ok": _ok, "missing_fields": _missing}
                        pkt["submission_ready"] = submission_ready(pkt)  # quality gate AND packet_ready AND non-mock
                        j_path, m_path = ps_builder.write(pkt, out_path)
                        packets_written.extend([str(j_path), str(m_path)])

            summary_items.append(
                {
                    "finding_id": finding.finding_id,
                    "state": db.get_state(finding.finding_id).value,
                    "dedupe": result.to_dict(),
                    "breaker_warnings": breaker_warnings,
                    "scope_routing": scope_routing,
                }
            )

    # Critique sections 9-10: decision layer (root-cause groups + EV queue) & prover
    # recipes. Additive/summary-only: never changes packet eligibility above.
    try:
        from wp_audit_harness.echograph.decision import (
            collapse_root_causes as _collapse, known_check as _known,
            rank_groups as _rank, score_group as _score, queue_summary as _qsum,
        )
        from wp_audit_harness.echograph.recipe import extract_recipe as _recipe
        from wp_audit_harness.echograph.lifecycle import stable_candidate_id as _scid
        _groups = _collapse(survivors)
        _first = {f.finding_id: f for f in survivors}
        _rows = []
        for _g in _groups:
            _rep = _first.get(_g.representative_id)
            if _rep is None:
                continue
            _kc = _known(_g, _rep, None)
            _ev = _score(_g, _rep, installs=None, known_status=_kc.status,
                         routing='unknown', payout_table=None)
            _rows.append((_g, _ev))
            _g_row = _g.to_dict()
            _g_row.update({'candidate_id': _scid(_rep), 'known_check': _kc.to_dict(),
                           'ev': _ev.to_dict(), 'recipe': _recipe(_rep).to_dict()})
            _serialized.append(_g_row)
        _ranked = _rank(_rows)
        _evmap = {g.group_id: e for g, e in _rows}
        (out_path / 'decision_queue.jsonl').write_text(
            chr(10).join(json.dumps(r, sort_keys=True, default=str) for r in _serialized) + (chr(10) if _serialized else ''),
            encoding='utf-8')
        decision_summary = {'queue': _qsum([g for g, _ in _ranked], _evmap),
                            'top_group_ids': [g.group_id for g, _ in _ranked[:20]]}
    except Exception as _exc:  # decision layer must never break packet flow
        decision_summary = {'error': f'{type(_exc).__name__}: {_exc}'}
    sarif_path = export_sarif(survivors, manifest, out_path / "findings.sarif", dedupe_map)
    jsonl_path = export_remediation_jsonl(survivors, manifest, out_path / "remediation.jsonl", dedupe_map)
    packaged_reports, raw_report_manifest_path, raw_report_warnings = _package_raw_analyzer_reports(
        out_path, raw_analyzer_reports, allowed_root=raw_analyzer_root
    )
    summary_path = out_path / "dedupe_summary.json"
    summary = {
        "workspace_id": manifest.workspace_id,
        "findings_count": len(survivors),
        "sarif_path": str(sarif_path),
        "remediation_jsonl_path": str(jsonl_path),
        "state_db_path": str(db_path),
        "packets_written": packets_written,
        "lab_packs": lab_packs,
        "raw_analyzer_reports": packaged_reports,
        "raw_analyzer_manifest_path": raw_report_manifest_path,
        "raw_analyzer_warnings": raw_report_warnings,
        "auto_submitted": False,
        "decision": decision_summary,
        "items": summary_items,
    }
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    run_pipeline(
        survivors_path=args.survivors,
        eligibility_path=args.eligibility,
        manifest_path=args.manifest,
        out_dir=args.out_dir,
        offline=args.offline,
        state_db=args.state_db,
        wordfence_cache=args.wordfence_cache,
        osv_cache=args.osv_cache,
        github_cache=args.github_cache,
        scaffold_lab_packs=args.scaffold_lab_packs,
        scope_ledger_path=args.scope_ledger,
        wordfence_tier=args.wordfence_tier,
        wordfence_pending=args.wordfence_pending,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
