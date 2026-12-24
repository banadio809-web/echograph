"""Cog 4: Static Analysis & Receipt-Backed Kill-Gate Engine."""

from .gates import evaluate_all_gates
from .ledger import (
    GENESIS_HASH,
    ChainVerificationResult,
    compute_evidence_hash,
    compute_fp_sig_hash,
    compute_receipt_hash,
    lookup_auto_suppression,
    record_kill_receipt,
    verify_chain,
)
from .models import CandidatePath, GateDecision, PipelineSummary
from .schema import init_schema


def run_cog4_pipeline(*args, **kwargs):
    """Load the optional scanner-backed pipeline only when it is requested."""
    from .pipeline import run_cog4_pipeline as _run_cog4_pipeline

    return _run_cog4_pipeline(*args, **kwargs)

__all__ = [
    "CandidatePath",
    "ChainVerificationResult",
    "GENESIS_HASH",
    "GateDecision",
    "PipelineSummary",
    "compute_evidence_hash",
    "compute_fp_sig_hash",
    "compute_receipt_hash",
    "evaluate_all_gates",
    "init_schema",
    "lookup_auto_suppression",
    "record_kill_receipt",
    "run_cog4_pipeline",
    "verify_chain",
]

__version__ = "1.0.0"
