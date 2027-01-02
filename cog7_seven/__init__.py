"""Cog 7 -- seven-system graph contracts, adapters, obligations, and closure.

This cog is deliberately fail-closed. It normalizes evidence into a stable
node/edge graph and keeps *candidate signals* separate from *verified
violations*. A candidate never becomes verified without an isolated-lab,
receipt-backed observation that names the same actor, resource, effect, and
trace.

S4: echospider_pipeline.run_echospider_pipeline is the single pipeline runner
(flag-gated via PipelineConfig.echospider_enable / WP_AUDIT_ECHOSPIDER; see
cog7_seven.resolver for daemon/container/Docker resolution). http_probe,
candidate_pipeline and batch remain importable standalones with no pipeline
reachability.

Item 6: rendered_crawl.py (orphaned Playwright crawler) deleted --
http_probe is the one Python crawler; the Go daemon (tools/echospider)
is the browser crawler. Do not add a third.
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
from .lab_receipts import (
    ALG_ED25519,
    ALG_HMAC,
    ReceiptVerifier,
    keyring_from_env,
    sign_result_receipt,
)
from .batch import run_batch as run_echospider_batch
from .http_probe import probe_plugin, run_fast_batch
# Submission builders moved to canonical Cog6 scope engine; re-exported.
# S1: dict-policy evaluators deleted -- the one decision is gate.evaluate_scope.
from cog6_export.scope_engine import (
    PatchstackSubmission,
    WordfenceSubmission,
    build_patchstack_submission,
    build_wordfence_submission,
    evaluate_scope,
    make_evidence_zip,
)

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
    "ALG_ED25519",
    "ALG_HMAC",
    "ReceiptVerifier",
    "keyring_from_env",
    "sign_result_receipt",
    "evaluate_scope",
    "PatchstackSubmission",
    "build_patchstack_submission",
    "make_evidence_zip",
    "WordfenceSubmission",
    "build_wordfence_submission",
    "probe_plugin",
    "run_fast_batch",
    "run_echospider_batch",
]
