"""Backward-compat shim. Quick-wins S8.10: renamed to candidate_extractor.

This module extracts candidate evidence from a plugin zip; it is not
the Cog5 triage loop (wp_audit_harness.triage / cog5_agent).
"""
from .candidate_extractor import *  # noqa: F401,F403
