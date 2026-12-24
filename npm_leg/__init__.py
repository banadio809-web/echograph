"""Patchstack npm leg: exact 110-package scope gating (interface only).

No auditing, no network, no filing: this package loads the exact
110-package list (Brendan's form list, 2026-12-19; the 12 extra
rules-page packages are unverified in the form and do not pass) and
gates a candidate description against the Dec 2026 npm rules.
"""

from .gate import NpmCandidate, NpmGateDecision, evaluate_npm_candidate
from .scope import (
    EXPECTED_PACKAGE_COUNT,
    RULES_PAGE_ONLY_UNVERIFIED,
    NpmScope,
    NpmScopeError,
    load_npm_scope,
)

__all__ = [
    "EXPECTED_PACKAGE_COUNT",
    "RULES_PAGE_ONLY_UNVERIFIED",
    "NpmCandidate",
    "NpmGateDecision",
    "NpmScope",
    "NpmScopeError",
    "evaluate_npm_candidate",
    "load_npm_scope",
]
__version__ = "1.0.0"
