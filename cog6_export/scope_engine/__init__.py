"""Canonical scope engine, now owned by Cog 6 (S1 consolidation).

S1: one eligibility decision, one home. The Cog2 JSON gate is canonical;
this package's gate.py:evaluate_scope is its single Cog6-facing entry.
The typed evaluators (wordfence.py/patchstack.py), dict-policy evaluators
(wordfence_policy.py/patchstack_policy.py), orphan json_policy.py and
hints.py were deleted -- they duplicated the Cog2 gate and diverged on
unknown handling (the installs-collapse cliff). models.py DTOs, router.py
(exclusivity), ledger.py, taxonomy.py and the submission builders are
kept unchanged. The single Cog2->scope alias table lives in
policies/constants.py:COG2_TO_SCOPE_ALIASES.
"""
from .models import Evaluation, Finding, Plugin, Reason, Researcher, finalize, now_iso
from .gate import CLEAR, PARK, REVIEW, TIERS, ScopeDecision, confirmation_priority, evaluate_scope, scope_hint
from .router import Policy, RouteDecision, route
from .ledger import Ledger, fingerprint
from .taxonomy import classify
from .patchstack_submission import PatchstackSubmission, build_patchstack_submission, make_evidence_zip
from .wordfence_submission import WordfenceSubmission, build_wordfence_submission

__all__ = [
    "Evaluation", "Finding", "Plugin", "Reason", "Researcher", "finalize", "now_iso",
    "evaluate_scope", "ScopeDecision", "scope_hint", "confirmation_priority",
    "TIERS", "CLEAR", "REVIEW", "PARK",
    "Policy", "RouteDecision", "route",
    "Ledger", "fingerprint",
    "classify",
    "PatchstackSubmission", "build_patchstack_submission", "make_evidence_zip",
    "WordfenceSubmission", "build_wordfence_submission",
]
