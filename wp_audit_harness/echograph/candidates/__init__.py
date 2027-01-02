"""EchoGraph candidates package (S5 split of the former candidates.py).

Public API is unchanged: scan_plugin, scan_corpus,
slug_version_from_filename, read_plugin_zip, MAX_PHP_BYTES,
SKIP_DIRS, OPTION_SINKS, SANITIZERS and the lexical helpers are all
re-exported here. Implementation:
  textutil    - lexical helpers, function/entrypoint extraction
  taint       - request taint, source/name-control classification
  guards      - guard dominance, capability/role primitives
  proofs      - guard proof helpers, Phase-15.7 constants
  filters     - add_filter registry, class hierarchy
  tokens      - provided/secret token guards
  mint        - nonce-minting exposure pricing
  registration- registration-site capability gates
  registry    - symbol table, option-name resolution
  rules       - registered sink rules + analyze_body dispatcher
  scan        - scan_plugin/scan_corpus/CLI entry points
"""
from __future__ import annotations

from .guards import _capability_detail as _capability_detail
from .rules import analyze_body
from .scan import main, read_plugin_zip, scan_corpus, scan_plugin
from .scan import slug_version_from_filename
from .taint import MAX_PHP_BYTES, SKIP_DIRS
from .textutil import (
    extract_entrypoints,
    extract_functions,
    line_of,
    match_delim,
    parse_callback,
    split_args,
    string_literal,
    strip_comments,
)
from policies.constants import OPTION_SINKS
from policies.constants import CANDIDATES_SANITIZERS as SANITIZERS

__all__ = [
    "MAX_PHP_BYTES",
    "OPTION_SINKS",
    "SANITIZERS",
    "SKIP_DIRS",
    "analyze_body",
    "extract_entrypoints",
    "extract_functions",
    "line_of",
    "match_delim",
    "main",
    "parse_callback",
    "read_plugin_zip",
    "scan_corpus",
    "scan_plugin",
    "slug_version_from_filename",
    "split_args",
    "string_literal",
    "strip_comments",
]

