"""CLI entrypoint for Cog 1: Intake, Canonicalizer & Noise Filter."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .errors import Cog1Error
from .pipeline import IntakeRequest, run_intake


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cog1_intake",
        description="Cog 1: Defensive WordPress plugin intake, canonicalizer, and noise filter.",
    )
    parser.add_argument("--slug", help="WordPress plugin slug (fetches from WP.org unless --offline).")
    parser.add_argument("--zip", dest="zip_path", type=Path, help="Local plugin .zip archive path.")
    parser.add_argument("--dir", dest="source_dir", type=Path, help="Local extracted plugin directory.")
    parser.add_argument(
        "--expected-version",
        dest="expected_version",
        help=(
            "Version lock. With --slug and online access, pins the download to this exact "
            "WP.org version (fails if that version is unavailable). With --zip/--dir, "
            "validates the plugin header Version: only (validation-only; no download)."
        ),
    )
    parser.add_argument(
        "--out",
        dest="out_dir",
        type=Path,
        default=Path("./workspaces"),
        help="Output directory for read-only workspace and workspace_manifest.json.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Disable WP.org network lookups; use local --zip or --dir only.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="HTTP timeout in seconds for WP.org API requests.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    req = IntakeRequest(
        out_dir=args.out_dir,
        slug=args.slug,
        zip_path=args.zip_path,
        source_dir=args.source_dir,
        expected_version=args.expected_version,
        offline=args.offline,
        timeout=args.timeout,
    )
    try:
        result = run_intake(req)
    except Cog1Error as exc:
        err = {"status": "error", "code": exc.code, "message": str(exc)}
        print(json.dumps(err, indent=2), file=sys.stderr)
        return 1

    summary = {
        "status": "ok",
        "slug": result.slug,
        "version": result.version,
        "workspace_path": str(result.workspace_path),
        "manifest_path": str(result.manifest_path),
        "included_php_count": len(result.manifest["included_php_files"]),  # type: ignore[arg-type]
        "excluded_count": len(result.manifest["excluded_paths"]),  # type: ignore[arg-type]
        "vendor_hash_count": len(result.manifest["vendor_hashes"]),  # type: ignore[arg-type]
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
