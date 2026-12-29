"""Cog 7 -- seven-system graph contracts, adapters, obligations, and closure.

This cog is deliberately fail-closed. It normalizes evidence into a stable
node/edge graph and keeps *candidate signals* separate from *verified
violations*. A candidate never becomes verified without an isolated-lab,
receipt-backed observation that names the same actor, resource, effect, and
trace.
"""

from __future__ import annotations

from .contract import (
    NODE_KINDS,
    EDGE_RELATIONS,
    SEVEN_SYSTEMS,
    Edge,
    Node,
    canonical_json,
    seal,
    unseal,
)
from .adapters import (
    AdapterResult,
    corpus_fingerprint,
    crawler_observations,
    runtime_state,
    snapshot_diff,
    static_handler_inventory,
)
from .obligations import (
    ObligationSpec,
    obligation_candidate,
    obligation_status,
)
from .closure import ClosureResult, close_from_lab_results
from .patchstack_scope import evaluate_scope, patchstack_xp
from .patchstack_submission import PatchstackSubmission, build_patchstack_submission, make_evidence_zip
from .wordfence_scope import (
    evaluate_wordfence,
    evaluate_wordfence_researcher,
    in_wordfence_slowdown,
)
from .wordfence_submission import WordfenceSubmission, build_wordfence_submission

__all__ = [
    "NODE_KINDS",
    "EDGE_RELATIONS",
    "SEVEN_SYSTEMS",
    "Node",
    "Edge",
    "canonical_json",
    "seal",
    "unseal",
    "AdapterResult",
    "static_handler_inventory",
    "snapshot_diff",
    "corpus_fingerprint",
    "crawler_observations",
    "runtime_state",
    "ObligationSpec",
    "obligation_candidate",
    "obligation_status",
    "ClosureResult",
    "close_from_lab_results",
    "evaluate_scope",
    "patchstack_xp",
    "PatchstackSubmission",
    "build_patchstack_submission",
    "make_evidence_zip",
    "evaluate_wordfence",
    "evaluate_wordfence_researcher",
    "in_wordfence_slowdown",
    "WordfenceSubmission",
    "build_wordfence_submission",
]
