"""Backward-compat shim. Quick-wins S8.10: prover logic lives in recipe.py.

Kept because cog6_export and tests import extract_recipe/judge from here.
Delete once callers migrate to .recipe.
"""
from .recipe import *  # noqa: F401,F403
from .recipe import (  # noqa: F401
    CLASS_ORACLE, BREAKOUT_STATES, ROLES, RequestRecipe, ProofResult,
    extract_recipe, judge, oracle_for_class, advance_step, PROOF_STEPS,
)
