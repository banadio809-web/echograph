"""Static analysis engine adapters for Cog 4."""

from .builtin_scanner import scan_workspace_builtin
from .echograph_runner import echograph_candidate_to_path, run_echograph
from .cpg_scanner import scan_workspace_cpg
from .opengrep_runner import parse_opengrep_json, run_opengrep
from .phpstan_runner import parse_phpstan_json, run_phpstan
from .php_worker_runner import PHPWorkerRun, php_worker_version, run_php_worker
from .psalm_runner import (
    build_psalm_xml,
    parse_psalm_json,
    parse_psalm_sarif,
    run_psalm,
)

__all__ = [
    "build_psalm_xml",
    "parse_opengrep_json",
    "parse_phpstan_json",
    "parse_psalm_json",
    "parse_psalm_sarif",
    "run_opengrep",
    "run_phpstan",
    "PHPWorkerRun",
    "php_worker_version",
    "run_php_worker",
    "run_psalm",
    "scan_workspace_builtin",
    "scan_workspace_cpg",
    "echograph_candidate_to_path",
    "run_echograph",
]
