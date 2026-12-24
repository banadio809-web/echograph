"""EchoGraph: obligation-driven differential provenance auditing.

Phase 0: contracts, schemas, store, receipts, safety governor.
"""
from .models import Hypothesis, ACTORS, CLASSES, STATES, OBLIGATIONS
from .receipts import make_receipt, validate_receipt, hash_input
from .safety import SafetyGovernor, ResourceCaps, SafetyError

__all__ = [
    "Hypothesis", "ACTORS", "CLASSES", "STATES", "OBLIGATIONS",
    "make_receipt", "validate_receipt", "hash_input",
    "SafetyGovernor", "ResourceCaps", "SafetyError",
]
__version__ = "0.1.0"
