"""Local, reviewable candidate queue and operator actions."""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from . import priors
from .models import normalize_plugin_slug, plugin_identity
from .scope import scope_record
from .store import LifecycleStore, connect
from .advisory_feed import (
    ingest_advisory_feed, poll_feed)
from .semantic_dedupe import (
    apply_human_merge, propose_semantic_links)

DUPLICATE_HOLD_TYPES = {
    "advisory", "patched_changelog", "submitted", "rejected",
    "merged_into"}


def _read_json(path: str | Path | None, default: Any) -> Any:
    if path is None:
        return default
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _latest_decision(store: LifecycleStore,
                     occurrence_id: str) -> dict[str, Any] | None:
    row = store.conn.execute(
        "SELECT decision_json FROM eg_program_decision "
        "WHERE occurrence_id = ? ORDER BY created_at DESC LIMIT 1",
        (occurrence_id,)).fetchone()
    return json.loads(row[0]) if row else None


def build_queue(store: LifecycleStore,
                ranking_inputs: dict[str, dict[str, Any]] | None = None,
                installs: dict[str, Any] | None = None,
                current_policy_version: str | None = None,
                limit: int | None = None) -> list[dict[str, Any]]:
    """Return explainable queue rows; ranking never changes policy decisions."""
    ranking_inputs = ranking_inputs or {}
    installs = installs or {}
    rows = store.conn.execute(
        "SELECT occurrence_id, plugin_id, source_version_id, hypothesis_id, "
        "root_cause_id, status, candidate_json FROM eg_candidate_occurrence "
        "ORDER BY first_seen_at, occurrence_id").fetchall()
    queue = []
    for row in rows:
        occurrence_id = row[0]
        candidate = json.loads(row[6])
        input_values = dict(ranking_inputs.get(occurrence_id) or {})
        route = _latest_decision(store, occurrence_id)
        if route:
            input_values.setdefault("program_decision", route.get("decision"))
        source_state = store.conn.execute(
            "SELECT is_current FROM eg_source_version "
            "WHERE source_version_id = ?", (row[2],)).fetchone()
        source_stale = (row[5] == "stale" or not source_state
                        or not source_state[0])
        policy_stale = bool(
            route and current_policy_version
            and route.get("policy_version") != current_policy_version)
        if source_stale or policy_stale:
            input_values["program_decision"] = None
        scope = scope_record(candidate, installs)
        input_values.setdefault("research_scope", scope["verdict"])
        prior = candidate.get("prior") or {}
        input_values.setdefault("vuln_class", candidate.get("vuln_class"))
        input_values.setdefault(
            "attacker_role", candidate.get("actor"))
        input_values.setdefault("eligible_install_band", {
            "active_installs": scope["active_installs"],
            "research_scope": scope["verdict"],
            "cog2_install_risk": (route or {}).get("install_risk_flag"),
        })
        static_confidence = candidate.get("static_confidence")
        if static_confidence is None:
            static_confidence = prior.get("static_confidence")
        input_values.setdefault("static_confidence", static_confidence)
        ranking = priors.expected_value(input_values)
        ranking["prior_score"] = prior.get("score")
        ranking["priority_score"] = (
            ranking["score"] if ranking["score"] is not None
            else prior.get("score"))
        ranking["ranking_basis"] = (
            "expected_value_v1" if ranking["score"] is not None
            else "uncalibrated_research_prior")
        if route and current_policy_version:
            ranking["stored_policy_version"] = route.get("policy_version")
        ranking["policy_stale"] = policy_stale
        ranking["source_stale"] = source_stale
        store.record_queue_score(occurrence_id, ranking)

        signal_rows = store.conn.execute(
            "SELECT signal_type, external_ref, status, evidence_json "
            "FROM eg_duplicate_signal WHERE occurrence_id = ? "
            "ORDER BY signal_type, external_ref", (occurrence_id,)).fetchall()
        signals = [{"signal_type": signal[0], "external_ref": signal[1],
                    "status": signal[2], "evidence": json.loads(signal[3])}
                   for signal in signal_rows]
        active_duplicate_signals = [
            signal for signal in signals
            if signal["signal_type"] in DUPLICATE_HOLD_TYPES
            and signal["status"] != "dismissed"]
        queue_state = store.conn.execute(
            "SELECT state, assignee, snooze_until, reason FROM eg_review_queue "
            "WHERE root_cause_id = ?", (row[4],)).fetchone()
        links = store.conn.execute(
            "SELECT link_id, relation, status, evidence_json "
            "FROM eg_root_cause_link WHERE left_root_cause_id = ? "
            "OR right_root_cause_id = ? ORDER BY relation, link_id",
            (row[4], row[4])).fetchall()
        report_selection = store.conn.execute(
            "SELECT selection, reason, actor FROM eg_report_selection "
            "WHERE root_cause_id = ? AND plugin_id = ?",
            (row[4], row[1])).fetchone()
        variant_rows = store.conn.execute(
            "SELECT variant_id, variant_json, status, review_reason, reviewed_by "
            "FROM eg_variant_lead WHERE source_occurrence_id = ? "
            "ORDER BY variant_id", (occurrence_id,)).fetchall()
        route_value = (route or {}).get("decision")
        if source_stale:
            route_state = "source_stale"
        elif policy_stale:
            route_state = "policy_stale"
        elif route_value in {
            "ROUTE_PATCHSTACK", "ROUTE_WORDFENCE", "ROUTE_OWN_PROGRAM",
                "ROUTE_HACKERONE"}:
            route_state = "routed"
        elif route_value in {"PARK", "NEITHER", "ROUTE_NONE"}:
            route_state = "policy_hold"
        else:
            route_state = "route_unknown"
        hold_reasons = list(ranking["hold_reasons"])
        if source_stale:
            hold_reasons.append("candidate source is stale; re-scan/revalidate")
        if active_duplicate_signals:
            hold_reasons.append("known-issue/submission signals require review")
        if policy_stale:
            hold_reasons.append("stored Cog 2 decision uses a stale policy snapshot")
        review_state = queue_state[0] if queue_state else "pending"
        if review_state == "rejected":
            hold_reasons.append("candidate group was rejected by an operator")
        elif review_state == "snoozed":
            hold_reasons.append("candidate group is snoozed by an operator")
        queue.append({
            "occurrence_id": occurrence_id,
            "plugin_id": row[1],
            "source_version_id": row[2],
            "hypothesis_id": row[3],
            "root_cause_id": row[4],
            "candidate_status": row[5],
            "plugin_slug": candidate.get("plugin_slug"),
            "candidate": candidate,
            "research_scope": scope,
            "program_decision": route,
            "route_state": route_state,
            "duplicate_signals": signals,
            "variant_leads": [{
                "variant_id": variant[0],
                "record": json.loads(variant[1]),
                "status": variant[2], "review_reason": variant[3],
                "reviewed_by": variant[4],
            } for variant in variant_rows],
            "root_cause_links": [{
                "link_id": link[0], "relation": link[1],
                "status": link[2], "evidence": json.loads(link[3])}
                for link in links],
            "review": ({"state": queue_state[0],
                        "assignee": queue_state[1],
                        "snooze_until": queue_state[2],
                        "reason": queue_state[3]} if queue_state else
                       {"state": "pending", "assignee": None,
                        "snooze_until": None, "reason": None}),
            "ranking": ranking,
            "hold_reasons": hold_reasons,
            "report_selection": ({"selection": report_selection[0],
                                  "reason": report_selection[1],
                                  "actor": report_selection[2]}
                                 if report_selection else
                                 {"selection": "undecided",
                                  "reason": None, "actor": None}),
            "verified": False,
        })
    queue.sort(key=lambda item: (
        item["route_state"] != "routed",
        {"promoted": 0, "pending": 1, "assigned": 1,
         "snoozed": 2, "rejected": 3}.get(
             item["review"]["state"], 4),
        item["ranking"]["priority_score"] is None,
        -(item["ranking"]["priority_score"] or 0),
        item["plugin_slug"] or "", item["occurrence_id"]))
    if limit is not None:
        queue = queue[:max(0, limit)]
    return queue


def build_review_groups(store: LifecycleStore,
                        queue: list[dict[str, Any]] | None = None
                        ) -> list[dict[str, Any]]:
    """Materialize linked root causes for triage without merging identities."""
    queue = queue if queue is not None else build_queue(store)
    by_root: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in queue:
        by_root[item["root_cause_id"]].append(item)
    parents = {root: root for root in by_root}

    def find(root: str) -> str:
        while parents[root] != root:
            parents[root] = parents[parents[root]]
            root = parents[root]
        return root

    def union(left: str, right: str) -> None:
        left_root, right_root = find(left), find(right)
        if left_root != right_root:
            parents[max(left_root, right_root)] = min(left_root, right_root)

    links = store.conn.execute(
        "SELECT link_id, left_root_cause_id, right_root_cause_id, relation, "
        "status, evidence_json FROM eg_root_cause_link "
        "WHERE status IN ('proposed', 'accepted') ORDER BY link_id").fetchall()
    for link in links:
        if link[1] in parents and link[2] in parents:
            union(link[1], link[2])

    components: dict[str, set[str]] = defaultdict(set)
    for root in by_root:
        components[find(root)].add(root)
    result = []
    for roots in components.values():
        members = [item for root in sorted(roots) for item in by_root[root]]
        if len(roots) == 1 and len(members) < 2:
            continue
        group_links = [{
            "link_id": link[0], "relation": link[3], "status": link[4],
            "evidence": json.loads(link[5])}
            for link in links if link[1] in roots and link[2] in roots]
        root_ids = sorted(roots)
        proposed = any(link["status"] == "proposed" for link in group_links)
        merged = any(link["status"] == "accepted"
                     and (link["evidence"].get("merged") is True
                          or link["evidence"].get("canonical_root_cause_id"))
                     for link in group_links)
        group_key = "|".join(root_ids)
        group_id = "RG-" + hashlib.sha256(
            group_key.encode("utf-8")).hexdigest()[:24]
        result.append({
            "review_group_id": group_id,
            "root_cause_ids": root_ids,
            "occurrences": [member["occurrence_id"] for member in members],
            "plugins": sorted({member["plugin_id"] for member in members}),
            "plugin_slugs": sorted({
                member["plugin_slug"] for member in members
                if member["plugin_slug"]}),
            "links": group_links,
            "state": ("needs_link_review" if proposed else
                      "linked" if len(roots) > 1 else "same_root_cause"),
            "review_required": proposed,
            "merged": merged,
            "report_selection": [
                {"plugin_id": member["plugin_id"],
                 "root_cause_id": member["root_cause_id"],
                 **member["report_selection"]} for member in members],
        })
    result.sort(key=lambda group: group["review_group_id"])
    return result


def ingest_duplicate_signals(store: LifecycleStore,
                             records: list[dict[str, Any]]) -> int:
    count = 0
    for record in records:
        store.record_duplicate_signal(
            record["occurrence_id"], record["signal_type"],
            str(record["external_ref"]), record.get("evidence"),
            record.get("status", "unreviewed"))
        count += 1
    return count


def _entry_handler(candidate: dict[str, Any]) -> str | None:
    entry = candidate.get("entrypoint") or {}
    return (entry.get("id") or candidate.get("entrypoint_id")
            or candidate.get("handler"))


def _catalog_match(candidate: dict[str, Any], occurrence_id: str,
                   record: dict[str, Any]) -> str | None:
    if record.get("occurrence_id") == occurrence_id:
        return "exact_occurrence_id"
    if (record.get("root_cause_id")
            and record["root_cause_id"] == candidate.get("root_cause_id")):
        return "exact_root_cause_id"
    fingerprint = record.get("root_cause_fingerprint")
    if fingerprint and fingerprint == candidate.get("root_cause_fingerprint"):
        return "exact_root_cause_fingerprint"
    if record.get("shared_component_id") and record["shared_component_id"] == \
            candidate.get("shared_component_id"):
        return "exact_shared_component_id"
    if record.get("clone_group_id") and record["clone_group_id"] == \
            candidate.get("clone_group_id"):
        return "exact_clone_group_id"

    signal_type = record.get("signal_type")
    if signal_type in {"shared_component", "clone"}:
        return None
    catalog_slug = record.get("plugin_slug")
    if catalog_slug:
        try:
            if normalize_plugin_slug(catalog_slug) != normalize_plugin_slug(
                    candidate.get("plugin_slug", "")):
                return None
        except ValueError:
            return None
    version_set = record.get("affected_versions") or record.get("versions")
    if version_set and candidate.get("plugin_version") not in version_set:
        return None
    if (record.get("vuln_class")
            and record["vuln_class"] != candidate.get("vuln_class")):
        return None

    catalog_handler = record.get("handler") or record.get("entrypoint_id")
    candidate_handler = _entry_handler(candidate)
    if catalog_handler and candidate_handler \
            and str(catalog_handler).lower() == str(candidate_handler).lower():
        catalog_sink = record.get("sink_kind")
        candidate_sink = ((candidate.get("sink") or {}).get("kind")
                          or candidate.get("sink_kind"))
        if catalog_sink and candidate_sink \
                and str(catalog_sink).lower() != str(candidate_sink).lower():
            return None
        catalog_path = record.get("source_path")
        candidate_path = candidate.get("source_path")
        if catalog_path and candidate_path and str(catalog_path).replace(
                "\\", "/").lower() != str(candidate_path).replace(
                    "\\", "/").lower():
            return None
        return "plugin_handler_sink_match"

    catalog_path = record.get("source_path")
    candidate_path = candidate.get("source_path")
    catalog_sink = record.get("sink_kind")
    candidate_sink = ((candidate.get("sink") or {}).get("kind")
                      or candidate.get("sink_kind"))
    if catalog_path and candidate_path and catalog_sink and candidate_sink:
        same_path = str(catalog_path).replace("\\", "/").lower() == \
            str(candidate_path).replace("\\", "/").lower()
        same_sink = str(catalog_sink).lower() == str(candidate_sink).lower()
        if same_path and same_sink:
            return "plugin_source_sink_match"
    return None


def match_duplicate_catalog(store: LifecycleStore,
                            records: list[dict[str, Any]]) -> int:
    """Match supplied advisory/change/report data by exact explainable keys.

    A match creates an unreviewed signal only; it never merges candidates or
    labels them confirmed duplicates.
    """
    rows = store.conn.execute(
        "SELECT occurrence_id, candidate_json FROM eg_candidate_occurrence"
    ).fetchall()
    count = 0
    for record in records:
        signal_type = record.get("signal_type")
        external_ref = record.get("external_ref")
        if not signal_type or not external_ref:
            raise ValueError("catalog record requires signal_type and external_ref")
        for row in rows:
            candidate = json.loads(row[1])
            basis = _catalog_match(candidate, row[0], record)
            if not basis:
                continue
            evidence = {
                "match_basis": basis,
                "catalog_record": record,
                "review_required": True,
                "automatic_duplicate_verdict": False,
            }
            store.record_duplicate_signal(
                row[0], signal_type, str(external_ref), evidence,
                record.get("status", "unreviewed"))
            count += 1
    return count


def ingest_variant_leads(store: LifecycleStore,
                         records: list[dict[str, Any]]) -> int:
    from wp_audit_harness.variant_miner import validate_variant_record

    count = 0
    for record in records:
        validate_variant_record(record)
        source_occurrence_id = record.get("source_occurrence_id")
        if not source_occurrence_id:
            raise ValueError(
                "variant lead cannot enter the queue without a source occurrence")
        store.record_variant_lead(str(source_occurrence_id), record)
        count += 1
    return count


def propose_root_cause_links(store: LifecycleStore) -> int:
    """Add conservative, explainable links; never merge root-cause identities."""
    rows = store.conn.execute(
        "SELECT occurrence_id, root_cause_id, candidate_json "
        "FROM eg_candidate_occurrence ORDER BY occurrence_id").fetchall()
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        candidate = json.loads(row[2])
        explicit = candidate.get("root_cause_fingerprint")
        shared = candidate.get("shared_component_id")
        clone = candidate.get("clone_group_id")
        entry = candidate.get("entrypoint") or {}
        sink = candidate.get("sink") or {}
        guards = candidate.get("guards_observed") or []
        missing_guard = candidate.get("missing_guard")
        if missing_guard is None and not guards:
            missing_guard = "none_observed"
        handler = (entry.get("id") or candidate.get("entrypoint_id")
                   or candidate.get("handler"))
        sink_kind = sink.get("kind") or candidate.get("sink_kind")
        sink_target = sink.get("target")
        if explicit:
            groups[("explicit_fingerprint", str(explicit))].append(
                {"root": row[1], "occurrence": row[0],
                 "basis": "explicit root-cause fingerprint"})
        if shared:
            groups[("shared_component", str(shared))].append(
                {"root": row[1], "occurrence": row[0],
                 "basis": "shared component identifier"})
        if clone:
            groups[("clone", str(clone))].append(
                {"root": row[1], "occurrence": row[0],
                 "basis": "clone group identifier"})
        if handler and (sink_kind or sink_target) and missing_guard:
            signature = "|".join((
                str(handler).lower(), str(sink_kind or sink_target).lower(),
                str(missing_guard).lower()))
            member = {"root": row[1], "occurrence": row[0],
                      "plugin_slug": candidate.get("plugin_slug"),
                      "basis": "same handler/sink and guard signature; heuristic"}
            groups[("handler_sink_guard",
                    str(candidate.get("plugin_slug") or "").lower()
                    + "|" + signature)].append(member)
            source_fingerprint = (candidate.get("handler_fingerprint")
                                  or candidate.get("source_fingerprint"))
            if source_fingerprint:
                groups[("cross_plugin_source_handler_fingerprint",
                        str(source_fingerprint) + "|" + signature)].append(member)

    links = 0
    for (relation, signature), members in groups.items():
        roots: dict[str, list[str]] = defaultdict(list)
        for member in members:
            roots[member["root"]].append(member["occurrence"])
        unique_roots = sorted(roots)
        if len(unique_roots) < 2:
            continue
        if relation == "cross_plugin_source_handler_fingerprint":
            slugs_by_root = defaultdict(set)
            for member in members:
                slugs_by_root[member["root"]].add(
                    str(member.get("plugin_slug") or "").lower())
            if not any(
                    left_slug != right_slug
                    for left_root in unique_roots
                    for right_root in unique_roots
                    if left_root < right_root
                    for left_slug in slugs_by_root[left_root]
                    for right_slug in slugs_by_root[right_root]):
                continue
        representative = unique_roots[0]
        for other in unique_roots[1:]:
            store.record_root_cause_link(
                representative, other, relation,
                {"signature": signature,
                 "members": {representative: sorted(roots[representative]),
                             other: sorted(roots[other])},
                 "plugin_slugs": sorted({
                     str(member.get("plugin_slug") or "").lower()
                     for member in members}),
                 "heuristic": relation in {
                     "handler_sink_guard",
                     "cross_plugin_source_handler_fingerprint"},
                 "review_required": True})
            links += 1
    return links


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="echograph-queue")
    parser.add_argument("command", choices=(
        "list", "ingest-signals", "match-catalog", "propose-groups",
        "group", "assign",
        "snooze", "reject", "promote", "select-plugin", "review-link",
        "ingest-variants", "review-variant", "feed-poll",
        "propose-semantic", "merge-link", "report-lifecycle", "validate-packet"))
    parser.add_argument("--db", required=True)
    parser.add_argument("--file")
    parser.add_argument("--root-cause")
    parser.add_argument("--left")
    parser.add_argument("--right")
    parser.add_argument("--relation", default="operator_group")
    parser.add_argument("--evidence", default="{}")
    parser.add_argument("--reason")
    parser.add_argument("--actor", default="operator")
    parser.add_argument("--assignee")
    parser.add_argument("--plugin-slug")
    parser.add_argument("--link-id")
    parser.add_argument("--variant-id")
    parser.add_argument("--selection", choices=(
        "selected", "hold", "not_selected", "accepted", "rejected"))
    parser.add_argument("--until")
    parser.add_argument("--ranking-inputs")
    parser.add_argument("--installs")
    parser.add_argument("--policy-version")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--source", action="append", default=[],
                        help="feed source name (wordfence/patchstack/wpsec/osv); repeatable")
    parser.add_argument("--threshold", type=float, default=0.6)
    parser.add_argument("--min-similarity", type=float, default=0.0)
    parser.add_argument("--report-key")
    parser.add_argument("--event")
    parser.add_argument("--program", choices=("wordfence", "patchstack"), default="wordfence")
    parser.add_argument("--result", choices=("fixed", "still_vuln"))
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    conn = connect(args.db)
    try:
        store = LifecycleStore(conn)
        if args.command == "list":
            all_rows = build_queue(
                store, _read_json(args.ranking_inputs, {}),
                _read_json(args.installs, {}), args.policy_version)
            groups = build_review_groups(store, all_rows)
            rows = all_rows if args.limit is None else all_rows[:max(0, args.limit)]
            print(json.dumps({"count": len(rows), "items": rows,
                              "group_count": len(groups), "groups": groups},
                             indent=2, sort_keys=True))
        elif args.command == "ingest-signals":
            if not args.file:
                raise ValueError("ingest-signals requires --file")
            records = [json.loads(line) for line in
                       Path(args.file).read_text(encoding="utf-8").splitlines()
                       if line.strip()]
            print(json.dumps({"ingested": ingest_duplicate_signals(
                store, records)}))
        elif args.command == "match-catalog":
            if not args.file:
                raise ValueError("match-catalog requires --file")
            records = _read_json(args.file, [])
            print(json.dumps({"signals": match_duplicate_catalog(
                store, records)}))
        elif args.command == "ingest-variants":
            if not args.file:
                raise ValueError("ingest-variants requires --file")
            records = [json.loads(line) for line in
                       Path(args.file).read_text(encoding="utf-8").splitlines()
                       if line.strip()]
            print(json.dumps({"ingested": ingest_variant_leads(
                store, records), "proof_promoted": False}))
        elif args.command == "propose-groups":
            print(json.dumps({"proposed_links":
                              propose_root_cause_links(store)}))
        elif args.command == "group":
            if not args.left or not args.right or not args.reason:
                raise ValueError("group requires --left, --right, and --reason")
            evidence = json.loads(args.evidence)
            link_id = store.record_root_cause_link(
                args.left, args.right, args.relation,
                {"operator_evidence": evidence, "reason": args.reason})
            action_id = store.record_group_action(
                args.left, args.right, args.reason, args.actor)
            print(json.dumps({"link_id": link_id, "status": "proposed",
                              "action_id": action_id, "merged": False}))
        elif args.command == "select-plugin":
            if not args.root_cause or not args.plugin_slug \
                    or not args.selection or not args.reason:
                raise ValueError(
                    "select-plugin requires --root-cause, --plugin-slug, "
                    "--selection, and --reason")
            selection_id = store.record_report_selection(
                args.root_cause, plugin_identity(args.plugin_slug),
                args.selection, args.reason, args.actor)
            print(json.dumps({"selection_id": selection_id,
                              "selection": args.selection,
                              "submitted": False, "packet_ready": False}))
        elif args.command == "review-link":
            if not args.link_id or not args.selection or not args.reason:
                raise ValueError(
                    "review-link requires --link-id, --selection, and --reason")
            if args.selection not in {"accepted", "rejected"}:
                raise ValueError("review-link selection must be accepted/rejected")
            store.review_root_cause_link(
                args.link_id, args.selection, args.reason, args.actor)
            print(json.dumps({"link_id": args.link_id,
                              "status": args.selection, "merged": False}))
        elif args.command == "review-variant":
            if not args.variant_id or not args.selection or not args.reason:
                raise ValueError(
                    "review-variant requires --variant-id, --selection, and --reason")
            if args.selection not in {"accepted", "rejected"}:
                raise ValueError("review-variant selection must be accepted/rejected")
            status = store.review_variant_lead(
                args.variant_id, args.selection, args.reason, args.actor)
            print(json.dumps({"variant_id": args.variant_id, "status": status,
                              "proof_promoted": False}))
        elif args.command == "feed-poll":
            if not args.file:
                raise ValueError(
                    "feed-poll requires --file (feed.jsonl, a JSON file path, "
                    "or one or more URLs)")
            targets = [part.strip() for part in str(args.file).split(",")
                       if part.strip()]
            file_targets = [x for x in targets
                            if not x.lower().startswith(("http://", "https://"))]
            url_targets = [x for x in targets
                           if x.lower().startswith(("http://", "https://"))]
            sources = []
            for target in file_targets:
                path = Path(target)
                if not path.exists():
                    raise ValueError("feed file not found: %s" % target)
                text = path.read_text(encoding="utf-8")
                stripped = text.strip()
                if not stripped:
                    records = []
                elif stripped.startswith("[") or stripped.startswith("{"):
                    data = json.loads(stripped)
                    records = data if isinstance(data, list) else [data]
                else:
                    records = [json.loads(line) for line in
                               stripped.splitlines() if line.strip()]
                normalised = []
                for record in records:
                    from .advisory_feed import NORMALIZERS
                    if isinstance(record, dict) and "external_id" in record \
                            and "source" in record:
                        normalised.append(record)
                    elif isinstance(record, dict):
                        fmt = (args.source[0] if args.source
                               else record.get("source") or "")
                        fn = NORMALIZERS.get(str(fmt).lower())
                        if fn is None:
                            raise ValueError(
                                "feed record needs --source or a source field "
                                "(wordfence/patchstack/wpsec/osv)")
                        normalised.append(fn(record))
                    else:
                        raise ValueError("feed record must be an object")
                result = ingest_advisory_feed(
                    store, normalised, min_similarity=args.min_similarity)
                sources.append({"source": target, "status": "ok",
                                "ingested": result["ingested"],
                                "signals_created": result["signals_created"],
                                "error": None})
            if url_targets:
                url_sources = [{"url": u,
                                "source": args.source[0] if args.source else None}
                               for u in url_targets]
                summary = poll_feed(store, url_sources)
                sources.extend(summary["sources"])
                ingested_total = (sum(s.get("ingested", 0) for s in sources)
                                  if file_targets else summary["ingested"])
                signals_total = (sum(s.get("signals_created", 0) for s in sources)
                                 if file_targets else summary["signals_created"])
            else:
                ingested_total = sum(s.get("ingested", 0) for s in sources)
                signals_total = sum(s.get("signals_created", 0) for s in sources)
            print(json.dumps({"sources": sources,
                              "ingested": ingested_total,
                              "signals_created": signals_total,
                              "ok": all(s.get("status") == "ok" for s in sources)}))
        elif args.command == "validate-packet":
            if not args.file:
                raise ValueError("validate-packet requires --file")
            from cog6_export.report_lifecycle import validate_packet_completeness
            _packet = json.loads(Path(args.file).read_text(encoding="utf-8"))
            _verdict = validate_packet_completeness(_packet, args.program)
            print(json.dumps(_verdict))
            if not _verdict["complete"]:
                return 2
        elif args.command == "report-lifecycle":
            if not args.root_cause or not args.report_key or not args.event:
                raise ValueError("report-lifecycle requires --root-cause, --report-key, and --event")
            from cog6_export.report_lifecycle import InvalidTransition, record_lifecycle_event
            _payload = {}
            if args.result:
                _payload["result"] = args.result
            try:
                _res = record_lifecycle_event(store, args.root_cause, args.report_key, args.event, actor=args.actor, payload=_payload)
            except InvalidTransition as _exc:
                print(json.dumps({"error": str(_exc), "ok": False}))
                return 2
            print(json.dumps({"ok": True, **_res}))
        elif args.command == "propose-semantic":
            print(json.dumps({"proposed_links": propose_semantic_links(
                store, threshold=args.threshold)}))
        elif args.command == "merge-link":
            if not args.link_id or not args.reason:
                raise ValueError(
                    "merge-link requires --link-id, --actor, and --reason")
            result = apply_human_merge(
                store, args.link_id, args.actor, args.reason)
            print(json.dumps(result))
        else:
            if not args.root_cause or not args.reason:
                raise ValueError(
                    f"{args.command} requires --root-cause and --reason")
            action_id = store.record_review_action(
                args.root_cause, args.command, args.reason, args.actor,
                assignee=args.assignee, snooze_until=args.until)
            print(json.dumps({"action_id": action_id,
                              "state": {"assign": "assigned",
                                        "snooze": "snoozed",
                                        "reject": "rejected",
                                        "promote": "promoted"}[args.command],
                              "verified": False,
                              "submitted": False}))
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())