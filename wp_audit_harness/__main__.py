"""CLI entrypoint for `wp-audit` / `python3 -m wp_audit_harness`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from cog3_graph.indexer import BridgeRequiredError
from cog5_agent.contracts import DEFAULT_PLUGIN_TOKEN_BUDGET, MAX_PLUGIN_TOKEN_BUDGET

from .pipeline import STAGES, TRIAGE_MODES_SORTED, PipelineConfig, run_pipeline, warn_if_mock_triage
from .scan_modes import ALL_ENV_FLAGS, KNOWN_ENV_FLAGS, ScanModeConfig, apply_env_flags, get_scan_mode, list_scan_modes, scan_mode_choices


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
    parser.add_argument("--launcher", default="cli", help="Launcher identity stamped into the run receipt (milestone 3).")
    parser.add_argument("--slug", default=None, help="Optional explicit plugin slug override for Cog 1.")
    parser.add_argument(
        "--expected-version",
        default=None,
        help="Optional strict plugin version lock for Cog 1.",
    )
    parser.add_argument(
        "--check-latest-version",
        action="store_true",
        help="Verify the scanned ZIP is the latest WP.org version (warns when outdated; unknown when unconfirmed).",
    )
    parser.add_argument(
        "--no-check-latest-version",
        action="store_true",
        help="Disable the latest-version check even in online mode.",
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
        choices=list(TRIAGE_MODES_SORTED),
        default="real",
        help="Cog 5 triage: mock (pattern hints) or real (reachability + "
        "dedupe caches + eligibility merge, fail-closed).",
    )
    parser.add_argument(
        "--no-php-bridge",
        action="store_true",
        help="Disable the nikic/php-parser PHP bridge; Cog 3 falls back to the "
        "Python parser (run is labelled degraded). Default: bridge enabled when PHP + vendor are present.",
    )
    parser.add_argument(
        "--require-php-bridge",
        action="store_true",
        help="Fail closed: refuse any Cog 3 file not parsed by the canonical PHP bridge "
        "instead of falling back. Mutually exclusive with --no-php-bridge.",
    )
    parser.add_argument(
        "--allow-tree-sitter-fallback",
        action="store_true",
        help="Opt in to the tree-sitter PHP fallback (syntax validation then Python "
        "normalizer) when the bridge returns partial/error. Off by default.",
    )
    parser.add_argument(
        "--no-python-fallback",
        action="store_true",
        help="Disable the Python fallback parser; without a bridge result Cog 3 fails closed.",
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
    parser.add_argument("--echograph-lab-base-url", default=None,
        help="Local lab base URL for the Echograph differential (both lab flags required).")
    parser.add_argument("--echograph-lab-events", type=Path, default=None,
        help="Lab events JSONL path for the Echograph differential.")
    parser.add_argument("--echograph-lab-ledger", type=Path, default=None,
        help="Provenance ledger path for the Echograph differential.")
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
    # Optional fast-scanner bridge (Go/PHP utility). Disabled by default.
    parser.add_argument("--scanner-bridge", action="store_true",
                        help="Run the optional fast scanner and map findings into EchoGraph candidates (default off).")
    parser.add_argument("--scanner-binary", type=Path, default=None,
                        help="Path to the fast-scanner orchestrator binary.")
    parser.add_argument("--scanner-manifest", type=Path, default=None,
                        help="Manifest JSONL for the fast scanner.")
    parser.add_argument("--scanner-findings", type=Path, default=None,
                        help="Precomputed findings.ndjson to map instead of running the binary.")
    parser.add_argument("--scanner-lab-results", type=Path, default=None,
                        help="Lab result JSON/JSONL for closure binding (optional).")
    parser.add_argument("--scanner-workers", type=int, default=4,
                        help="Worker count for the fast scanner (default: 4).")
    # Optional EchoSpider browser exploration streamline. Disabled by default.
    parser.add_argument("--echospider", action="store_true",
                        help="Run the EchoSpider activation + role crawl streamline (default off).")
    parser.add_argument("--echospider-base-url", default="http://localhost:8089",
                        help="Lab WordPress base URL for EchoSpider.")
    parser.add_argument("--echospider-accounts", type=Path, default=None,
                        help="Accounts JSON mapping role -> {username,password}.")
    parser.add_argument("--echospider-daemon", type=Path, default=None,
                        help="Path to the EchoSpider Go daemon binary.")
    parser.add_argument("--echospider-worker", type=Path, default=None,
                        help="Path to the compiled TypeScript worker.")
    parser.add_argument("--echospider-findings", type=Path, default=None,
                        help="Static scanner findings.ndjson to join with exposure labels.")
    parser.add_argument("--echospider-container", default=None,
                        help="WordPress lab Docker container name.")
    parser.add_argument("--enable-env-flag", action="append", default=[], metavar="WP_AUDIT_*",
                        help="Enable a WP_AUDIT_* feature flag without raw env (repeatable). "
                             "See --list-env-flags. Analysis is silently weaker with flags off.")
    parser.add_argument("--list-env-flags", action="store_true", default=False,
                        help="List all WP_AUDIT_* feature flags grouped by cog and exit.")
    parser.add_argument("--echospider-roles", default="anonymous,subscriber,administrator",
                        help="Comma-separated roles to crawl.")
    parser.add_argument("--echospider-wp-root", type=Path, default=None,
                        help="Local WordPress lab root for snapshot/restore EchoSpider runs.")
    parser.add_argument("--unified", action="store_true",
                        help="Unified conditional flow.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_scan_modes:
        for name in sorted(list_scan_modes()):
            desc = list_scan_modes()[name]
            print(f"  {name}: {desc}")
        return 0

    if getattr(args, "list_env_flags", False):
        for cog, flags in KNOWN_ENV_FLAGS.items():
            print(f"[{cog}]")
            for flag in flags:
                print(f"  {flag}")
        return 0

    # Apply scan-mode env flags + explicit --enable-env-flag (before pipeline).
    _env_flags: list[str] = []
    if args.scan_mode:
        _env_flags.extend(get_scan_mode(args.scan_mode).env_flags)
    _env_flags.extend(getattr(args, "enable_env_flag", []) or [])
    if _env_flags:
        unknown_flags = [f for f in _env_flags if f not in ALL_ENV_FLAGS]
        if unknown_flags:
            parser.error(f"unknown WP_AUDIT_* env flag(s): {', '.join(sorted(set(unknown_flags)))}")
        apply_env_flags(_env_flags)

    if not args.plugin_zip and not args.plugin_dir:
        parser.error("one of the arguments --plugin-zip --plugin-dir is required")

    # Apply scan mode preset (overrides individual engine/class/hook flags).
    scan_cfg: ScanModeConfig | None = None
    if args.scan_mode:
        scan_cfg = get_scan_mode(args.scan_mode)

    # Construction stays outside run_pipeline's try (below): a config
    # error here must still surface as clean JSON, not a bare traceback.
    try:
        config = PipelineConfig(
            out_dir=args.out_dir,
        plugin_zip=args.plugin_zip,
        plugin_dir=args.plugin_dir,
        slug=args.slug,
        expected_version=args.expected_version,
        check_latest_version=(
            False if args.no_check_latest_version else True if args.check_latest_version else None
        ),
        offline=bool(args.offline),
        triage_mode=args.triage_mode,
        prefer_php_bridge=not bool(getattr(args, "no_php_bridge", False)),
        require_php_bridge=bool(getattr(args, "require_php_bridge", False)),
        allow_tree_sitter_fallback=bool(getattr(args, "allow_tree_sitter_fallback", False)),
        allow_python_fallback=not bool(getattr(args, "no_python_fallback", False)),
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
        echograph_lab_base_url=getattr(args, "echograph_lab_base_url", None),
        echograph_lab_events_path=getattr(args, "echograph_lab_events", None),
        echograph_lab_ledger_path=getattr(args, "echograph_lab_ledger", None),
        opengrep_full_sweep=bool(args.opengrep_full_sweep),
        # None = derive from scan-mode preset (full/component modes on);
        # explicit --incremental flag always wins.
        incremental=True if args.incremental else None,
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
        scanner_enable=bool(args.scanner_bridge),
        scanner_binary=args.scanner_binary,
        scanner_manifest=args.scanner_manifest,
        scanner_findings=args.scanner_findings,
        scanner_lab_results=args.scanner_lab_results,
        scanner_workers=max(1, int(args.scanner_workers)),
        echospider_enable=bool(args.echospider),
        echospider_base_url=args.echospider_base_url,
        echospider_accounts=args.echospider_accounts,
        echospider_daemon=args.echospider_daemon,
        echospider_worker=args.echospider_worker,
        echospider_findings=args.echospider_findings,
        echospider_container=args.echospider_container,
        echospider_roles=tuple(r.strip() for r in str(args.echospider_roles).split(",") if r.strip()),
        echospider_wp_root=args.echospider_wp_root,
        unified=bool(args.unified),
        env_flags=tuple(dict.fromkeys(_env_flags)),
            launcher=str(getattr(args, "launcher", "cli") or "cli"),
        )
    except Exception as exc:
        err = {"status": "error", "error_type": type(exc).__name__, "message": str(exc)}
        print(json.dumps(err, indent=2), file=sys.stderr)
        return 1

    _marker = warn_if_mock_triage(args.triage_mode, surface="cli")
    if _marker.get("mock_warning"):
        print(f"WARNING: {_marker['mock_warning']}", file=sys.stderr)
    if getattr(args, "require_php_bridge", False) and getattr(args, "no_php_bridge", False):
        print("ERROR: --require-php-bridge and --no-php-bridge are mutually exclusive.", file=sys.stderr)
        return 2
    if getattr(args, "no_php_bridge", False):
        print(
            "WARNING: PHP bridge disabled (--no-php-bridge); Cog 3 will use "
            "the Python fallback parser instead of nikic/php-parser-5. The run summary "
            "and manifest will be labelled DEGRADED.",
            file=sys.stderr,
        )

    try:
        summary = run_pipeline(config)
    except BridgeRequiredError as exc:
        # Fail-closed parser refusal (e.g. --no-python-fallback without a
        # working PHP bridge): clean error + usage exit code, no traceback.
        print(f"ERROR: {exc}", file=sys.stderr)
        print(
            "hint: install the Cog 3 PHP bridge (composer install in "
            "cog3_graph/php_bridge, PHP on PATH) or drop --no-python-fallback "
            "to accept a degraded Python-fallback run.",
            file=sys.stderr,
        )
        return 2
    except Exception as exc:
        err = {"status": "error", "error_type": type(exc).__name__, "message": str(exc)}
        print(json.dumps(err, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(summary.to_dict(), indent=2, sort_keys=True))
    # S7: exit code reflects the run receipt (the only cross-stage chain
    # of record), recomputed from disk — not the cog-local receipt_chain
    # flag. A receipt that cannot be verified (broken/missing) fails.
    try:
        from .run_receipt import load_receipt_status as _load_rs
        _rs = _load_rs(config.out_dir)
    except Exception:
        _rs = {"verified": False, "status": "broken"}
    cog_local_ok = summary.receipt_chain.get("ok") if isinstance(summary.receipt_chain, dict) else None
    if cog_local_ok is False:
        return 2
    _artifacts = getattr(summary, "artifacts", None)
    if _artifacts and isinstance(_artifacts, dict) and _artifacts.get("run_receipt"):
        return 0 if _rs.get("verified") else 2
    # No receipt artifact recorded on the summary (e.g. mocked summaries
    # in unit tests): fall back to the cog-local flag only. A real run
    # always records artifacts["run_receipt"] via _finalize_summary.
    return 0 if cog_local_ok is not False else 2


if __name__ == "__main__":
    raise SystemExit(main())
