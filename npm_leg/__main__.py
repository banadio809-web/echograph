"""CLI: gate one npm candidate (JSON in, JSON decision out). No filing."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .gate import NpmCandidate, evaluate_npm_candidate
from .scope import load_npm_scope


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="npm_leg",
        description="Patchstack npm exact-110 scope gate (interface only; no filing).",
    )
    parser.add_argument("--package", required=True, help="npm package name (exact)")
    parser.add_argument("--version", default="")
    parser.add_argument("--vuln-class", default="")
    parser.add_argument("--policy", default=None, help="Override npm scope policy JSON")
    parser.add_argument("--list-packages", action="store_true",
                        help="Print the exact 110 list and exit")
    for flag, dest in [
        ("--in-listed-package-itself", "in_listed_package_itself"),
        ("--supported-stable", "supported_stable"),
        ("--documented-default-usage", "documented_default_usage"),
        ("--package-alone-causes-impact", "package_alone_causes_impact"),
        ("--app-mistake", "app_mistake"),
        ("--attack-complexity-high", "attack_complexity_high"),
        ("--xss-click-required", "xss_click_required"),
        ("--has-working-exploit", "has_working_exploit"),
    ]:
        parser.add_argument(flag, dest=dest, action=argparse.BooleanOptionalAction,
                            default=None)
    parser.add_argument("--supply-chain-kind", default="")
    parser.add_argument("--weekly-downloads", type=int, default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    scope = load_npm_scope(args.policy)
    if args.list_packages:
        print(json.dumps({
            "policy_id": scope.policy_id,
            "package_count": len(scope.packages),
            "packages": sorted(scope.packages),
        }, indent=2))
        return 0
    candidate = NpmCandidate(
        package=args.package,
        version=args.version,
        vuln_class=args.vuln_class,
        in_listed_package_itself=args.in_listed_package_itself,
        supported_stable=args.supported_stable,
        documented_default_usage=args.documented_default_usage,
        package_alone_causes_impact=args.package_alone_causes_impact,
        app_mistake=args.app_mistake,
        attack_complexity_high=args.attack_complexity_high,
        xss_click_required=args.xss_click_required,
        has_working_exploit=args.has_working_exploit,
        supply_chain_kind=args.supply_chain_kind,
        weekly_downloads=args.weekly_downloads,
    )
    decision = evaluate_npm_candidate(candidate, scope)
    print(json.dumps(decision.to_dict(), indent=2, sort_keys=True))
    return 0 if decision.disposition == "PASS" else 3


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
