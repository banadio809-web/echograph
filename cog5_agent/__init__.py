"""Cog 5: Agent Harness, 4 Primitives & Disproof-First Triage Loop."""

from .contracts import (
    DISPROOF_CHECKS,
    BudgetExceededError,
    RetryExecutor,
    TokenBudgetTracker,
    estimate_tokens,
    contracts_digest_hash,
    format_contracts_digest,
    load_wp_helper_contracts,
)
from .db import GENESIS_HASH, connect_db, init_db, verify_receipt_chain
from cog6_export.dedupe import DedupeChecker, DedupeCheckResult, DedupeQuery
from .dedupe import (
    GitHubIssuesSource,
    OSVSource,
    WordfenceFeedCacheSource,
)
from .eligibility_merge import MergedEligibility, merge_eligibility
from .pattern_adapter import DeterministicMockAdapter, TriageAdapter
from .reachability import ReachabilityVerdict, trace_reachability
from .real_adapter import RealTriageAdapter, TriageReviewRequired
from .loop import Cog5Loop, RunResult
from .primitives import CitationError, Cog5Primitives, PrimitiveError
from .schemas import SchemaValidationError, validate_schema

__all__ = [
    "DISPROOF_CHECKS",
    "GENESIS_HASH",
    "BudgetExceededError",
    "CitationError",
    "Cog5Loop",
    "DedupeChecker",
    "DedupeQuery",
    "DedupeCheckResult",
    "GitHubIssuesSource",
    "MergedEligibility",
    "OSVSource",
    "ReachabilityVerdict",
    "RealTriageAdapter",
    "TriageReviewRequired",
    "WordfenceFeedCacheSource",
    "merge_eligibility",
    "trace_reachability",
    "Cog5Primitives",
    "DeterministicMockAdapter",
    "PrimitiveError",
    "RetryExecutor",
    "RunResult",
    "SchemaValidationError",
    "TokenBudgetTracker",
    "TriageAdapter",
    "connect_db",
    "estimate_tokens",
    "contracts_digest_hash",
    "format_contracts_digest",
    "init_db",
    "load_wp_helper_contracts",
    "validate_schema",
    "verify_receipt_chain",
]

__version__ = "1.0.0"
