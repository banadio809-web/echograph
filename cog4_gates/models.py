"""Data models for Cog 4 static analysis and kill-gate evaluation."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

# ──────────────────────────────────────────────────────────────────────
# Tri-state sentinels (never collapse empty list / not_applicable / unknown)
# ──────────────────────────────────────────────────────────────────────

#: Known to be none (empty list).
EMPTY: list[str] = []

#: The field does not apply to this category.
NOT_APPLICABLE: str = "not_applicable"

#: The fact could not be resolved; candidate must park instead of being killed.
UNKNOWN: str = "unknown"


# ──────────────────────────────────────────────────────────────────────
# Literal enums for typed schema fields
# ──────────────────────────────────────────────────────────────────────

#: Taint context — shared across taint_in / taint_out / contexts_removed /
#: contexts_preserved. Special values: * = all, none = no taint, unknown = park.
TaintContext = str  # will be Literal in future; using str for backwards compat
AttackerRole = str

#: Halting mode — whether failure stops execution before the sink.
HaltingMode = str  # Literal["always_halts_on_failure", ...] — defined in gates.py


#: Dominance required — whether protection must cover every path to the sink.
DominanceRequired = str  # Literal["required_all_paths", ...] — defined in gates.py


#: Object binding required — exact value/object/user/action the protection must match.
BindingType = str  # Literal["same_value", "same_object_id", ...] — defined in gates.py


#: Park condition — unknowns that force review instead of kill or pass.
ParkCondition = str  # defined in gates.py


#: Fixture shape — test case required for this entry.
FixtureShape = str  # Literal["positive", "negative", "wrong_context", "unknown", ...]


#: Trap — false positive / false negative pattern.
Trap = str  # code: string_id, pattern: string, effect: false_positive | false_negative


#: Precondition struct type.
Precondition = dict[str, Any]  # {type, key, expected, evidence}


#: Evidence requirement struct type.
EvidenceRequirement = dict[str, Any]  # {type, subject, proof}


#: Kill evidence struct type.
KillEvidence = dict[str, Any]  # {type, subject, proof}


# ──────────────────────────────────────────────────────────────────────
# Core data model: CandidatePath
# ──────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class CandidatePath:
    """Normalized static-analysis candidate path stored in SQLite."""

    id: str
    class_id: str
    engine: str  # 'psalm' | 'opengrep' | 'builtin' | 'merged'
    canonical_file: str
    line: int
    source_node: str
    intermediates: list[str]
    sink_node: str
    snippet: str = ""
    context: str = ""
    hook: str = ""
    sig_hash: str = ""
    status: str = "OPEN"  # 'OPEN' | 'KILLED_GATE' | 'MERGED'
    metadata: dict[str, Any] = field(default_factory=dict)

    # ──── typed metadata fields (populated by Cog 3 / Cog 2) ────────
    attack_roles: list[AttackerRole] = field(default_factory=list)
    taint_in: list[TaintContext] = field(default_factory=lambda: [NOT_APPLICABLE])
    taint_out: list[TaintContext] = field(default_factory=lambda: [NOT_APPLICABLE])
    contexts_removed: list[TaintContext] = field(default_factory=list)
    contexts_preserved: list[TaintContext] = field(
        default_factory=lambda: [NOT_APPLICABLE]
    )
    halting: HaltingMode = field(default=NOT_APPLICABLE)
    dominance_required: DominanceRequired = field(default=NOT_APPLICABLE)
    object_binding_required: list[BindingType] = field(default_factory=list)
    preconditions: list[Precondition] = field(default_factory=list)
    kill_evidence: list[KillEvidence] = field(default_factory=list)
    park_conditions: list[ParkCondition] = field(default_factory=list)
    false_positive_traps: list[Trap] = field(default_factory=list)
    false_negative_traps: list[Trap] = field(default_factory=list)
    fixture_shapes: list[FixtureShape] = field(default_factory=list)

    # — Schema-version so future additions stay backward-compatible —
    schema_version: str = "1.0.0"

    def to_dict(self) -> dict[str, Any]:
        # Explicit dict for backwards compatibility — omit the new typed
        # metadata fields so old code that reads the JSON doesn't break.
        return {
            "id": self.id,
            "class_id": self.class_id,
            "engine": self.engine,
            "canonical_file": self.canonical_file,
            "line": self.line,
            "source_node": self.source_node,
            "intermediates": self.intermediates,
            "sink_node": self.sink_node,
            "snippet": self.snippet,
            "context": self.context,
            "hook": self.hook,
            "sig_hash": self.sig_hash,
            "status": self.status,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CandidatePath:
        """Deserialise from a dict, filling tri-state sentinels for missing fields."""
        # Canonical fields (required)
        cid = data.get("id", "")
        class_id = data.get("class_id", "")
        engine = data.get("engine", "")
        canonical_file = data.get("canonical_file", "")
        line = data.get("line", 0)
        source_node = data.get("source_node", "")
        intermediates = data.get("intermediates", [])
        sink_node = data.get("sink_node", "")
        snippet = data.get("snippet", "")
        context = data.get("context", "")
        hook = data.get("hook", "")
        sig_hash = data.get("sig_hash", "")
        status = data.get("status", "OPEN")

        # Typed metadata fields with tri-state sentinels
        attack_roles = data.get("attack_roles", [])
        taint_in = data.get("taint_in", ["unknown"])
        taint_out = data.get("taint_out", ["unknown"])
        contexts_removed = data.get("contexts_removed", [])
        contexts_preserved = data.get("contexts_preserved", ["unknown"])
        halting = data.get("halting", "not_applicable")
        dominance_required = data.get("dominance_required", "not_applicable")
        object_binding_required = data.get("object_binding_required", [])
        preconditions = data.get("preconditions", [])
        kill_evidence = data.get("kill_evidence", [])
        park_conditions = data.get("park_conditions", [])
        false_positive_traps = data.get("false_positive_traps", [])
        false_negative_traps = data.get("false_negative_traps", [])
        fixture_shapes = data.get("fixture_shapes", [])
        schema_version = data.get("schema_version", "1.0.0")

        return cls(
            id=cid,
            class_id=class_id,
            engine=engine,
            canonical_file=canonical_file,
            line=line,
            source_node=source_node,
            intermediates=intermediates,
            sink_node=sink_node,
            snippet=snippet,
            context=context,
            hook=hook,
            sig_hash=sig_hash,
            status=status,
            metadata={},
            attack_roles=attack_roles,
            taint_in=taint_in,
            taint_out=taint_out,
            contexts_removed=contexts_removed,
            contexts_preserved=contexts_preserved,
            halting=halting,
            dominance_required=dominance_required,
            object_binding_required=object_binding_required,
            preconditions=preconditions,
            kill_evidence=kill_evidence,
            park_conditions=park_conditions,
            false_positive_traps=false_positive_traps,
            false_negative_traps=false_negative_traps,
            fixture_shapes=fixture_shapes,
            schema_version=schema_version,
        )
@dataclass(frozen=True)
class GateDecision:
    """Outcome of running deterministic kill gates over a CandidatePath."""

    killed: bool
    gate_id: str = ""
    reason_code: str = ""
    detail: str = ""
    fp_sig_hash: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def keep_open(cls) -> GateDecision:
        return cls(killed=False)

    @classmethod
    def kill(
        cls,
        gate_id: str,
        reason_code: str,
        detail: str,
        fp_sig_hash: str = "",
        evidence: dict[str, Any] | None = None,
    ) -> GateDecision:
        return cls(
            killed=True,
            gate_id=gate_id,
            reason_code=reason_code,
            detail=detail,
            fp_sig_hash=fp_sig_hash,
            evidence=evidence or {},
        )


@dataclass
class PipelineSummary:
    """Structured summary JSON written by the Cog 4 CLI."""

    db_path: str
    workspace: str
    eligible_classes: list[str]
    engines_run: list[str]
    total_candidates: int
    open_count: int
    killed_count: int
    auto_suppressed_count: int
    kills_by_gate: dict[str, int]
    chain_status: str
    chain_length: int
    warnings: list[str] = field(default_factory=list)
    degradations: list[dict[str, Any]] = field(default_factory=list)
    engine_statuses: dict[str, str] = field(default_factory=dict)
    coverage_mode: str = "full_workspace"
    coverage_details: dict[str, Any] = field(default_factory=dict)
    cache_fingerprint: str = ""
    cache_invalidated: bool = False
    cache_invalidation_reason: str = ""
    cache_fingerprint_components: dict[str, str] = field(default_factory=dict)
    witness_count: int = 0
    witness_evidence: list[dict[str, Any]] = field(default_factory=list)
    graph_facts_count: int = 0
    guard_proof_count: int = 0
    guard_proof_dominating_count: int = 0
    taint_proof_attach_count: int = 0
    taint_regex_fallback_count: int = 0
    escaping_proof_attach_count: int = 0
    ssrf_gate: str = "off(evidence-only)"
    external_tool_versions: dict[str, str] = field(default_factory=dict)
    raw_analyzer_reports: dict[str, dict[str, Any]] = field(default_factory=dict)
    receipt_schema_version: str = "0.0"
    echograph_summary: dict[str, Any] = field(default_factory=dict)
    merged_duplicate_count: int = 0
    merged_duplicates: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
