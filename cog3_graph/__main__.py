"""CLI entrypoint for Cog 3: python3 -m cog3_graph."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from typing import Optional, Sequence

from .indexer import Cog3Indexer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cog3_graph",
        description="Cog 3: SQLite Code Graph & AST Surface Indexer (defensive static analysis).",
    )
    parser.add_argument(
        "--manifest",
        required=True,
        help="Path to Cog 1 workspace_manifest.json",
    )
    parser.add_argument(
        "--eligibility",
        required=True,
        help="Path to Cog 2 eligibility_decision.json",
    )
    parser.add_argument(
        "--db",
        required=True,
        help="Output path for SQLite code graph (code_graph.db)",
    )
    parser.add_argument(
        "--stubs-dir",
        required=True,
        help="Output directory for synthetic WordPress entry stubs",
    )
    parser.add_argument(
        "--no-php-bridge",
        action="store_true",
        help="Disable the nikic/php-parser PHP bridge; Cog 3 falls back to the Python parser.",
    )
    parser.add_argument(
        "--incremental",
        action="store_true",
        help="Enable incremental content_hash / ast_hash re-indexing",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    indexer = Cog3Indexer(
        manifest_path=args.manifest,
        eligibility_path=args.eligibility,
        db_path=args.db,
        stubs_dir=args.stubs_dir,
        prefer_php_bridge=not bool(getattr(args, "no_php_bridge", False)),
    )
    result = indexer.run(incremental=bool(args.incremental))
    print(json.dumps(asdict(result), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
