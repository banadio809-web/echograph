"""CLI entrypoint for Cog 4: Static Analysis & Receipt-Backed Kill-Gate Engine."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Sequence

from .ledger import verify_chain
from .pipeline import run_cog4_pipeline


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cog4_gates",
        description="Cog 4: Deterministic Static Analysis & Receipt-Backed Kill-Gate Engine",
    )
    parser.add_argument("--db", required=True, type=Path, help="Path to Cog 3 SQLite code_graph.db")
    parser.add_argument("--workspace", type=Path, help="Path to target WordPress plugin directory")
    parser.add_argument("--eligibility", type=Path, help="Path to Cog 2 eligibility_decision.json")
    parser.add_argument("--stubs-dir", type=Path, default=None, help="Optional directory of Cog 3 PHP stubs")
    parser.add_argument("--run-psalm", action="store_true", help="Invoke Psalm 7 taint analysis if installed")
    parser.add_argument("--run-opengrep", action="store_true", help="Invoke Opengrep/Semgrep if installed")
    parser.add_argument("--no-builtin", action="store_true", help="Disable built-in deterministic PHP fallback scanner")
    parser.add_argument("--out-summary", type=Path, default=None, help="Write cog4_summary.json to this path")
    parser.add_argument("--verify-only", action="store_true", help="Verify SHA-256 receipts hash chain and exit")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.verify_only:
        conn = sqlite3.connect(str(args.db))
        try:
            result = verify_chain(conn)
        finally:
            conn.close()
        payload = {
            "status": result.status,
            "ok": result.ok,
            "length": result.length,
            "failed_seq": result.failed_seq,
            "reason": result.reason,
        }
        print(json.dumps(payload, indent=2))
        return 0 if result.ok else 2

    if args.workspace is None or args.eligibility is None:
        parser.error("--workspace and --eligibility are required unless --verify-only is specified")

    summary = run_cog4_pipeline(
        db_path=args.db,
        workspace=args.workspace,
        eligibility_path=args.eligibility,
        stubs_dir=args.stubs_dir,
        use_psalm=bool(args.run_psalm),
        use_opengrep=bool(args.run_opengrep),
        use_builtin=not bool(args.no_builtin),
    )

    out_json = json.dumps(summary.to_dict(), indent=2)
    if args.out_summary is not None:
        args.out_summary.parent.mkdir(parents=True, exist_ok=True)
        args.out_summary.write_text(out_json + "\n", encoding="utf-8")

    print(out_json)
    return 0 if summary.chain_status == "VERIFY_OK" else 2


if __name__ == "__main__":
    sys.exit(main())
