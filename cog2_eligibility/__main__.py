"""CLI entrypoint for Cog 2: Stage 0 Eligibility & Scope Routing Engine."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .evaluator import evaluate_finding, evaluate_plugin
from .policy_loader import PolicyLoadError, load_policy_bundle, parse_iso_date


def _load_json_file(path: Path, label: str) -> dict:
    if not path.is_file():
        raise ValueError(f"{label} file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to read {label} JSON ({path}): {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{label} JSON must be an object: {path}")
    return data


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m cog2_eligibility",
        description="Cog 2: Stage 0 Eligibility & Scope Routing Engine (read-only policy gatekeeper).",
    )
    parser.add_argument(
        "--manifest",
        required=True,
        type=Path,
        help="Path to Cog 1 workspace_manifest.json",
    )
    parser.add_argument(
        "--finding",
        required=False,
        type=Path,
        default=None,
        help="Path to finding.json (triggers Phase B post-triage check)",
    )
    parser.add_argument(
        "--policy-dir",
        required=True,
        type=Path,
        help="Directory containing declarative policy JSON files",
    )
    parser.add_argument(
        "--out",
        required=True,
        type=Path,
        help="Output path for eligibility_decision.json",
    )
    parser.add_argument(
        "--as-of",
        required=False,
        default=None,
        help="Evaluation date (YYYY-MM-DD); defaults to today",
    )
    parser.add_argument(
        "--mvdp-index",
        required=False,
        type=Path,
        default=None,
        help="Optional explicit path to mvdp-index.json cache",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        as_of = parse_iso_date(args.as_of) if args.as_of else None
        manifest = _load_json_file(args.manifest, "manifest")
        bundle = load_policy_bundle(
            args.policy_dir,
            as_of=as_of,
            mvdp_index_path=args.mvdp_index,
        )

        if args.finding is not None:
            finding = _load_json_file(args.finding, "finding")
            decision = evaluate_finding(manifest, finding, bundle)
        else:
            decision = evaluate_plugin(manifest, bundle)

        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(decision.to_json(), encoding="utf-8")
        return 0
    except (PolicyLoadError, ValueError) as exc:
        print(f"cog2_eligibility error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
