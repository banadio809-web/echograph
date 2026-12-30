"""EchoGraph candidates package (S5 split of the former candidates.py).

Public API is unchanged: scan_plugin, scan_corpus,
slug_version_from_filename, read_plugin_zip, MAX_PHP_BYTES,
SKIP_DIRS, OPTION_SINKS, SANITIZERS and the lexical helpers are all
re-exported here. Implementation lives in _core (temporary home for
the not-yet-carved remainder) and textutil; further modules are
carved out one at a time, behaviour-preservingly.
"""
from __future__ import annotations

from . import _core as _core
from ._core import *  # noqa: F401,F403
from ._core import (
    MAX_PHP_BYTES,
    OPTION_SINKS,
    SANITIZERS,
    SKIP_DIRS,
    slug_version_from_filename,
)
from .scan import main, read_plugin_zip, scan_corpus, scan_plugin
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
