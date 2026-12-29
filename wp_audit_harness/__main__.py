"""CLI entrypoint for `wp-audit` / `python3 -m wp_audit_harness`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from cog5_agent.contracts import DEFAULT_PLUGIN_TOKEN_BUDGET, MAX_PLUGIN_TOKEN_BUDGET

from .pipeline import STAGES, PipelineConfig, run_pipeline
from .scan_modes import ScanModeConfig, get_scan_mode, list_scan_modes, scan_mode_choices


def _parse_token_budget(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("max tokens must be an integer") from exc
    if not 1 <= parsed <= MAX_PLUGIN_TOKEN_BUDGET:
        raise argparse.ArgumentTypeError(
            f"max tokens must be between 1 and {MAX_PLUGIN_TOKEN_BUDGET}"
        )
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wp-audit",
        description=(
            "Defensive WordPress plugin auditing harness unifying Cogs 1-6 "
            "(static analysis, receipt-backed kill gates, SARIF/JSONL remediation, "
            "human-approved coordinated disclosure packets; no auto-submission)."
        ),
    )
    src = parser.add_mutually_exclusive_group()
    src.add_argument("--plugin-zip", type=Path, help="Path to local WordPress plugin .zip archive.")
    src.add_argument("--plugin-dir", type=Path, help="Path to local extracted WordPress plugin directory.")

    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("./wp_audit_out"),
        help="Output directory for all cog artifacts and pipeline_summary.json.",
    )
    parser.add_argument(
        "--wpharness-home",
        type=Path,
        default=None,
        help="Storage home (defaults to WPHARNESS_HOME or ./var/wp-audit-harness).",
    )
    parser.add_argument("--slug", default=None, help="Optional explicit plugin slug override for Cog 1.")
    parser.add_argument(
        "--expected-version",
        default=None,
        help="Optional strict plugin version lock for Cog 1.",
    )
    network = parser.add_mutually_exclusive_group()
    network.add_argument(
        "--offline",
        dest="offline",
        action="store_true",
        help="Run without network lookups (the default).",
    )
    network.add_argument(
        "--online",
        dest="offline",
        action="store_false",
        help="Allow network-backed lookups, such as dedupe connectors.",
    )
    parser.set_defaults(offline=True)
    parser.add_argument(
        "--triage-mode",
        choices=["mock", "real"],
        default="mock",
        help="Cog 5 triage: mock (pattern hints) or real (reachability + "
        "dedupe caches + eligibility merge, fail-closed).",
    )
    parser.add_argument(
        "--mvdp-index",
        type=Path,
        default=None,
        help="Optional explicit path to Patchstack mVDP index cache JSON for Cog 2.",
    )
    parser.add_argument(
        "--own-bounty",
        action="store_true",
        help="Mark this plugin as operating its own public bug bounty program in Cog 2.",
    )
    parser.add_argument(
        "--program-policy",
        type=Path,
        default=None,
        help="Optional custom policy directory or single policy JSON file overlay for Cog 2.",
    )
    parser.add_argument(
        "--stop-after",
        choices=list(STAGES),
        default="cog6",
        help="Stop pipeline cleanly after the specified stage (default: cog6).",
    )
    parser.add_argument(
        "--scan-mode",
        choices=list(scan_mode_choices()),
        default=None,
        help=(
            "Scan mode preset. Choices: "
            + ", ".join(scan_mode_choices())
            + ". Overrides engine selection, eligible classes, hook types, "
            "token budget, and context lines. Use --list-scan-modes to see descriptions."
        ),
    )
    parser.add_argument(
        "--list-scan-modes",
        action="store_true",
        default=False,
        help="List all scan mode descriptions and exit.",
    )
    parser.add_argument(
        "--max-tokens",
        type=_parse_token_budget,
        default=DEFAULT_PLUGIN_TOKEN_BUDGET,
        help=f"Per-plugin token budget cap for Cog 5 (default: {DEFAULT_PLUGIN_TOKEN_BUDGET}).",
    )
    parser.add_argument(
        "--as-of",
        default=None,
        help="Optional evaluation date (YYYY-MM-DD) for Cog 2 policy selection.",
    )
    parser.add_argument(
        "--run-psalm",
        action="store_true",
        help="Enable optional Psalm 7 taint analysis bridge in Cog 4 if installed.",
    )
    parser.add_argument(
        "--run-opengrep",
        action="store_true",
        help="Enable optional Opengrep/Semgrep bridge in Cog 4 if installed.",
    )
    parser.add_argument(
        "--run-phpstan",
        action="store_true",
        help="Enable optional PHPStan diagnostics as non-authoritative type witnesses.",
    )
    parser.add_argument(
        "--run-echograph",
        action="store_true",
        help="Enable the EchoGraph options-update scanner (Cog4.5 feed into Cog 4/Cog5).",
    )
    parser.add_argument(
        "--run-php-worker",
        action="store_true",
        help="Enable the optional Composer/nikic PHP AST worker; its findings remain candidates only.",
    )
    parser.add_argument(
        "--opengrep-full-sweep",
        action="store_true",
        help="Scan the full plugin with Opengrep even during an incremental run.",
    )
    parser.add_argument("--cog3-timeout-seconds", type=int, default=None,
                        help="Wall-clock budget for Cog 3 graph construction (report §5.3).")
    parser.add_argument("--wordfence-cache", type=Path, default=None,
                        help="Wordfence feed cache JSON ({fetched_at, entries}); absent = dedupe UNKNOWN.")
    parser.add_argument("--osv-cache", type=Path, default=None, help="OSV advisory cache JSON.")
    parser.add_argument("--github-cache", type=Path, default=None, help="GitHub issues/PRs cache JSON.")
    parser.add_argument("--scaffold-lab-packs", action="store_true",
                        help="Generate lab pack dirs/README for dedupe-clear findings (no execution).")
    parser.add_argument(
        "--incremental",
        action="store_true",
        help="Enable incremental content_hash / ast_hash indexing in Cog 3.",
    )
    parser.add_argument(
        "--wordfence-decjan-mode",
        action="store_true",
        help="Enable Dec 15 - Jan 15 Wordfence Standard high-threat window: "
        "only seven accepted classes (RCE, arbitrary file upload/read/deletion, "
        "auth bypass to admin, priv esc to admin), unauth/Subscriber/Customer, "
        "1,000+ active installs. All other classes auto-killed by Cog 4 G0.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_scan_modes:
        for name in sorted(list_scan_modes()):
            desc = list_scan_modes()[name]
            print(f"  {name}: {desc}")
        return 0

    if not args.plugin_zip and not args.plugin_dir:
        parser.error("one of the arguments --plugin-zip --plugin-dir is required")

    # Apply scan mode preset (overrides individual engine/class/hook flags).
    scan_cfg: ScanModeConfig | None = None
    if args.scan_mode:
        scan_cfg = get_scan_mode(args.scan_mode)

    config = PipelineConfig(
        out_dir=args.out_dir,
        plugin_zip=args.plugin_zip,
        plugin_dir=args.plugin_dir,
        slug=args.slug,
        expected_version=args.expected_version,
        offline=bool(args.offline),
        triage_mode=args.triage_mode,
        mvdp_index=args.mvdp_index,
        own_bounty=bool(args.own_bounty),
        program_policy=args.program_policy,
        stop_after=scan_cfg.stop_after if scan_cfg else args.stop_after,
        max_tokens=scan_cfg.max_tokens if scan_cfg else args.max_tokens,
        as_of=args.as_of,
        run_psalm=scan_cfg.run_psalm if scan_cfg else bool(args.run_psalm),
        run_opengrep=scan_cfg.run_opengrep if scan_cfg else bool(args.run_opengrep),
        run_phpstan=scan_cfg.run_phpstan if scan_cfg else bool(args.run_phpstan),
        run_php_worker=scan_cfg.run_php_worker if scan_cfg else bool(args.run_php_worker),
        run_echograph=scan_cfg.run_echograph if scan_cfg else bool(args.run_echograph),
        opengrep_full_sweep=bool(args.opengrep_full_sweep),
        incremental=bool(args.incremental),
        wordfence_cache=args.wordfence_cache,
        osv_cache=args.osv_cache,
        github_cache=args.github_cache,
        scaffold_lab_packs=bool(args.scaffold_lab_packs),
        wpharness_home=args.wpharness_home,
        scan_mode=args.scan_mode,
        cog3_timeout_seconds=args.cog3_timeout_seconds,
        wordfence_decjan_mode=scan_cfg.wordfence_decjan_mode if scan_cfg else bool(args.wordfence_decjan_mode),
        eligible_classes=scan_cfg.eligible_classes if scan_cfg else None,
        hook_types=scan_cfg.hook_types if scan_cfg else None,
        focus_components=scan_cfg.focus_components if scan_cfg else None,
    )

    try:
        summary = run_pipeline(config)
    except Exception as exc:
        err = {"status": "error", "message": str(exc)}
        print(json.dumps(err, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(summary.to_dict(), indent=2, sort_keys=True))
    chain_ok = summary.receipt_chain.get("ok", True)
    return 0 if chain_ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
