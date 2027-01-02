"""Phase A tests: structured degradation recording for optional planes."""
from __future__ import annotations

from types import SimpleNamespace


from cog4_gates import degradation
from cog4_gates import proof_producers
from cog4_gates.degradation import (
    DetectorAnnotatorError,
    GraphOpenError,
    OptionalPlaneError,
    ProofPlaneError,
    get_degradations,
    record_degradation,
)
from cog4_gates.models import PipelineSummary


def test_typed_exception_hierarchy() -> None:
    assert issubclass(GraphOpenError, OptionalPlaneError)
    assert issubclass(ProofPlaneError, OptionalPlaneError)
    assert issubclass(DetectorAnnotatorError, OptionalPlaneError)


def test_record_degradation_structured_entry() -> None:
    log = degradation.DegradationLog()
    try:
        raise RuntimeError("boom")
    except RuntimeError as exc:
        log.record("test_component", exc)
    entries = log.to_list()
    assert len(entries) == 1
    entry = entries[0]
    assert entry["degraded"] is True
    assert entry["component"] == "test_component"
    assert entry["reason"] == "RuntimeError"
    assert entry["message"] == "boom"


def test_default_log_records_and_resets() -> None:
    degradation.DEGRADATION_LOG.reset()
    assert get_degradations() == []
    try:
        raise ValueError("x")
    except ValueError as exc:
        record_degradation("c", exc)
    entries = get_degradations()
    assert len(entries) == 1
    assert entries[0]["component"] == "c"
    assert entries[0]["reason"] == "ValueError"


def test_attach_proof_planes_records_producer_failure(monkeypatch) -> None:
    degradation.DEGRADATION_LOG.reset()

    def boom(candidate, *, graph_db=None):
        raise RuntimeError("producer exploded")

    monkeypatch.setattr(proof_producers, "produce_sanitizer_proof", boom)
    cand = SimpleNamespace(
        canonical_file="inc/file.php",
        line=1,
        metadata={},
        context="",
        snippet="",
        sink_node="",
        source_node="",
        attack_roles=[],
        is_crypto=False,
    )
    attached = proof_producers.attach_proof_planes(cand, workspace=None, graph_db=None)
    assert "sanitizer_proof" not in attached
    entries = get_degradations()
    assert any(e["component"] == "sanitizer_proof" for e in entries), entries


def test_pipeline_summary_has_degradations_field() -> None:
    summary = PipelineSummary(
        db_path="x",
        workspace="x",
        eligible_classes=[],
        engines_run=[],
        total_candidates=0,
        open_count=0,
        killed_count=0,
        auto_suppressed_count=0,
        kills_by_gate={},
        chain_status="",
        chain_length=0,
    )
    assert summary.degradations == []
