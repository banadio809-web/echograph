"""Canonical scope engine, now owned by Cog 6.

Merges the former standalone scope package (typed Finding/Plugin models,
router, ledger, hints), the former Cog 7 dict-based policy evaluators
(*_policy), and the submission builders. Cog 2 remains the plugin-level
eligibility gate; this package is the finding-level scope/router used at
export time. The old top-level scope package is retired.
"""

from .models import Evaluation, Finding, Plugin, Reason, Researcher, finalize, now_iso
from .patchstack import evaluate_patchstack, xp_estimate, zeroday_tier
from .wordfence import TIERS, evaluate_wordfence
from .router import Policy, RouteDecision, route
from .ledger import Ledger, fingerprint
from .hints import confirmation_priority, scope_hint
from .taxonomy import classify
from .patchstack_policy import evaluate_scope as evaluate_patchstack_policy, patchstack_xp
from .patchstack_submission import (
    PatchstackSubmission, build_patchstack_submission, make_evidence_zip,
)
from .wordfence_policy import evaluate_wordfence as evaluate_wordfence_policy
from .wordfence_policy import (
    evaluate_wordfence_researcher, in_wordfence_slowdown,
)
from .wordfence_submission import WordfenceSubmission, build_wordfence_submission

__all__ = [
    "Evaluation", "Finding", "Plugin", "Reason", "Researcher", "finalize", "now_iso",
    "evaluate_patchstack", "xp_estimate", "zeroday_tier",
    "TIERS", "evaluate_wordfence",
    "Policy", "RouteDecision", "route",
    "Ledger", "fingerprint",
    "confirmation_priority", "scope_hint", "classify",
    "evaluate_patchstack_policy", "patchstack_xp",
    "PatchstackSubmission", "build_patchstack_submission", "make_evidence_zip",
    "evaluate_wordfence_policy", "evaluate_wordfence_researcher", "in_wordfence_slowdown",
    "WordfenceSubmission", "build_wordfence_submission",
]
