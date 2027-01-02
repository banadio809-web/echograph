"""Backward-compat shim. Quick-wins S8.10: renamed to pattern_adapter.

The mock adapter is a deterministic pattern matcher, not an LLM.
"""
from .pattern_adapter import *  # noqa: F401,F403
from .pattern_adapter import (  # noqa: F401
    DeterministicMockAdapter, TriageAdapter, _iter_slice_lines, _sink_citation,
)
