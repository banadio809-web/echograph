"""EchoGraph: obligation-driven differential provenance auditing.

Phase 0: contracts, schemas, store, receipts, safety governor.
Phase 1: hypothesis compiler over normalized candidate records.
Phase 2: sandbox profiles, event emitter, snapshot isolation.

Compiler exports are lazy so running the compiler module does not
find it already imported through the package.
"""
from .models import Hypothesis, ACTORS, CLASSES, STATES, OBLIGATIONS
from .receipts import make_receipt, validate_receipt, hash_input
from .safety import SafetyGovernor, ResourceCaps, SafetyError
from .events import EventEmitter, validate_event, EVENT_KINDS
from .sandbox import (
    doctor, SeedSpec, SnapshotManager, StateSnapshotAdapter, ExecutionRunner)
from .tokens import make_token, probe_value, token_set
from .provenance import ProvenanceLedger, classify_site
from .oracles import sql_oracle, html_oracle, state_oracle
from .runner import derive_template, run_differential, select_hypothesis
from .replay import build_curl, replay_minimized

__all__ = [
    "Hypothesis", "ACTORS", "CLASSES", "STATES", "OBLIGATIONS",
    "make_receipt", "validate_receipt", "hash_input",
    "SafetyGovernor", "ResourceCaps", "SafetyError",
    "EventEmitter", "validate_event", "EVENT_KINDS",
    "doctor", "SeedSpec", "SnapshotManager", "StateSnapshotAdapter",
    "ExecutionRunner",
        "compile_candidates", "load_candidates", "load_policies",
    "make_token", "probe_value", "token_set",
    "ProvenanceLedger", "classify_site",
        "sql_oracle", "html_oracle", "state_oracle",
        "derive_template", "run_differential", "select_hypothesis",
    "build_curl", "replay_minimized",
]
__version__ = "0.3.0"


def __getattr__(name):
    if name in ("compile_candidates", "load_candidates", "load_policies"):
        from . import compiler
        return getattr(compiler, name)
    raise AttributeError(name)
