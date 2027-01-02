"""CLI entrypoint for `python3 -m cog5_agent`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .contracts import DEFAULT_PLUGIN_TOKEN_BUDGET, TokenBudgetTracker
from .db import connect_db, init_db
from cog6_export.dedupe import DedupeChecker
from .pattern_adapter import DeterministicMockAdapter
from .real_adapter import RealTriageAdapter
from .loop import Cog5Loop, write_survivors
from .primitives import Cog5Primitives


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cog5_agent",
        description="Cog 5: Constrained Agent Harness, 4 Primitives & Disproof-First Triage Loop",
    )
    parser.add_argument("--db", required=True, help="Path to SQLite code_graph.db")
    parser.add_argument("--workspace", required=True, help="Path to read-only target plugin directory")
    parser.add_argument("--out", required=True, help="Output path for survivors (.jsonl or .json) for Cog 6")
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=DEFAULT_PLUGIN_TOKEN_BUDGET,
        help=f"Per-plugin token budget cap (default: {DEFAULT_PLUGIN_TOKEN_BUDGET})",
    )
    parser.add_argument(
        "--context-lines",
        type=int,
        default=12,
        help="Context lines around entry/intermediate/sink windows (2-40, default: 12)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and slice without mutating SQLite or persisting terminal verdicts",
    )
    parser.add_argument(
        "--triage-mode",
        choices=["mock", "real"],
        default="real",
        help="Triage adapter mode: mock (pattern hints) or real "
        "(reachability + dedupe + eligibility merge, fail-closed)",
    )
    parser.add_argument("--eligibility", default=None,
                        help="Cog 2 eligibility_decision.json (required leg in real mode)")
    parser.add_argument("--plugin-slug", default="", help="Plugin slug for dedupe queries")
    parser.add_argument("--plugin-version", default="", help="Plugin version for dedupe queries")
    parser.add_argument("--wordfence-cache", default=None,
                        help="Wordfence feed cache JSON ({fetched_at, entries}); absent = dedupe UNKNOWN")
    parser.add_argument("--osv-cache", default=None, help="OSV advisory cache JSON")
    parser.add_argument("--github-cache", default=None, help="GitHub issues/PRs cache JSON")
    parser.add_argument("--review-out", default=None,
                        help="Optional JSONL path for parked REVIEW/PARK/DO-NOT-SUBMIT records")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    conn = connect_db(args.db)
    try:
        init_db(conn)
        tracker = TokenBudgetTracker(max_tokens=args.max_tokens)
        primitives = Cog5Primitives(
            conn=conn,
            workspace_dir=args.workspace,
            budget_tracker=tracker,
            dry_run=args.dry_run,
        )
        if args.triage_mode == "real":
            eligibility = None
            if args.eligibility:
                with open(args.eligibility, encoding="utf-8") as fh:
                    eligibility = json.load(fh)
            adapter = RealTriageAdapter(
                eligibility=eligibility,
                dedupe_checker=DedupeChecker.from_caches(
                    wordfence_cache=args.wordfence_cache,
                    osv_cache=args.osv_cache,
                    github_cache=args.github_cache,
                ),
                plugin_slug=args.plugin_slug,
                plugin_version=args.plugin_version,
                require_eligibility=True,
                require_dedupe=True,
            )
        else:
            adapter = DeterministicMockAdapter()
        loop = Cog5Loop(
            primitives=primitives,
            adapter=adapter,
            context_lines=args.context_lines,
        )
        result = loop.run()
        if not args.dry_run:
            write_survivors(args.out, result.survivor_records)
            if args.review_out:
                review_path = Path(args.review_out)
                review_path.parent.mkdir(parents=True, exist_ok=True)
                with review_path.open("w", encoding="utf-8") as fh:
                    for rec in result.review_records:
                        fh.write(json.dumps(rec, sort_keys=True) + "\n")
            # Budget-deferred candidates are never dropped: always emit
            # them beside the survivors/review artifacts for re-queueing.
            deferred_path = Path(args.out).parent / "deferred_review.jsonl"
            deferred_path.parent.mkdir(parents=True, exist_ok=True)
            with deferred_path.open("w", encoding="utf-8") as fh:
                for rec in result.deferred_records:
                    fh.write(json.dumps(rec, sort_keys=True) + "\n")
        summary = result.to_summary_dict()
        summary["dry_run"] = bool(args.dry_run)
        summary["out"] = args.out
        print(json.dumps(summary, sort_keys=True))
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
