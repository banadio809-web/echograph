
"""S6: honest mock/real triage — single-source validation, loud shared warning,
executed-mode stamps, packet honesty, contracts-digest consumption, dead surface."""
import logging
from pathlib import Path

import pytest

from cog5_agent.contracts import contracts_digest_hash, format_contracts_digest, load_wp_helper_contracts
from cog6_export.models import SurvivorFinding, WorkspaceManifest
from cog6_export.packets import PatchstackPacketBuilder, WordfencePacketBuilder
from cog6_export.dedupe import DedupeResult, DedupeVerdict
from wp_audit_harness.pipeline import (
    TRIAGE_MODES, PipelineConfig, stamp_survivor_provenance,
    validate_triage_mode, warn_if_mock_triage,
)


def _finding(mode):
    return SurvivorFinding(
        finding_id="F-1", plugin_slug="demo", version="1.0.0",
        file_path="demo.php", line_start=1, line_end=2, sink_type="sqli",
        missing_control="missing_wpdb_prepare", auth_context="Unauthenticated",
        cwe_candidate="CWE-89", code_slice="<?php $wpdb->query($q);",
        vulnerability_type="SQLI", impact_summary="SQL injection.",
        triage_mode=mode, reachability_evaluated=(mode != "mock"),
    )


def _manifest():
    return WorkspaceManifest(workspace_id="ws-1", archive_sha256="abc", wp_target_version="6.0", repo_url="https://example.invalid/demo")


def _dedupe():
    return DedupeResult(
        finding_id="F-1",
        verdict=DedupeVerdict.CLEAR,
        stamp="",
        re_audit_watch="",
        matches=(),
        connector_gaps=(),
        connector_statuses={},
        checked_offline=True,
    )


# 1. validation single-source
def test_s6_valid_modes_exactly_mock_adapter_real():
    assert set(TRIAGE_MODES) == {"mock", "adapter", "real"}
    for m in ("mock", "adapter", "real"):
        assert validate_triage_mode(m) == m


def test_s6_invalid_mode_names_value_and_choices():
    with pytest.raises(ValueError) as ei:
        validate_triage_mode("bogus")
    msg = str(ei.value)
    assert "bogus" in msg and "mock" in msg and "adapter" in msg and "real" in msg


def test_s6_pipeline_config_rejects_invalid_mode(tmp_path):
    with pytest.raises(ValueError):
        PipelineConfig(out_dir=tmp_path, plugin_dir=tmp_path, triage_mode="nope")


def test_s6_batch_config_rejects_invalid_mode_and_warns_mock(tmp_path, caplog):
    from wp_audit_harness.batch import BatchConfig
    with pytest.raises(ValueError):
        BatchConfig(out_dir=tmp_path, cache_dir=tmp_path, queue=[], triage_mode="nope")
    with caplog.at_level(logging.WARNING):
        BatchConfig(out_dir=tmp_path, cache_dir=tmp_path, queue=[], triage_mode="mock")
    assert "MOCK IN EFFECT" in caplog.text


# 2. shared warning helper
def test_s6_warn_marker_only_for_mock(caplog):
    with caplog.at_level(logging.WARNING):
        m = warn_if_mock_triage("mock", surface="test")
    assert m["triage_mode"] == "mock" and "must not be treated as real" in m["mock_warning"]
    assert "MOCK IN EFFECT" in caplog.text
    for mode in ("real", "adapter"):
        r = warn_if_mock_triage(mode, surface="test")
        assert r["mock_warning"] is None


def test_s6_cli_choices_include_adapter():
    from wp_audit_harness.__main__ import build_parser
    p = build_parser()
    assert p.parse_args(["--plugin-dir", ".", "--triage-mode", "adapter"]).triage_mode == "adapter"
    with pytest.raises(SystemExit):
        p.parse_args(["--plugin-dir", ".", "--triage-mode", "bogus"])


def test_s6_mcp_enums_include_adapter():
    src = Path("wp_audit_harness/mcp_server.py").read_text(encoding="utf-8")
    assert '"mock", "real"' not in src
    assert "TRIAGE_MODES_SORTED" in src


# 3. executed-mode stamp semantics
def test_s6_stamp_overwrites_adapter_claim_with_executed_mode():
    rows = stamp_survivor_provenance(
        [{"triage_mode": "real", "reachability_evaluated": True}],
        triage_mode="mock", config_fingerprint="fp", engine_set=[],
    )
    assert rows[0]["triage_mode"] == "mock"
    assert rows[0]["reachability_evaluated"] is False


# 4. packets honest
def test_s6_mock_packet_stamped_and_warned():
    f = _finding("mock")
    for pkt in (
        WordfencePacketBuilder().build(f, _manifest(), _dedupe()),
        PatchstackPacketBuilder().build(f, _manifest(), _dedupe()),
    ):
        assert pkt["triage_mode"] == "mock"
        assert any("MOCK_TRIAGE" in w for w in pkt["warnings"])


def test_s6_real_packet_stamped_no_mock_warning():
    f = _finding("real")
    pkt = WordfencePacketBuilder().build(f, _manifest(), _dedupe())
    assert pkt["triage_mode"] == "real" and pkt["warnings"] == []


def test_s6_mock_never_submission_ready(monkeypatch):
    import cog6_export.__main__ as m
    from cog6_export.log_helpers import submission_ready
    # The CLI delegates to the single source of truth...
    src = Path(m.__file__).read_text(encoding="utf-8")
    assert "submission_ready(pkt)" in src
    # ...which refuses mock triage even when the packet is otherwise ready,
    # and refuses any packet whose packet_ready is not True.
    base = {"plugin_slug": "p", "version": "1.0", "vuln_class": "xss",
            "file_path": "p.php", "remediation": "fix it",
            "dedupe_status": "clear", "packet_ready": True,
            "triage_mode": "mock"}
    assert submission_ready(base) is False
    assert submission_ready({**base, "triage_mode": "real"}) is True
    assert submission_ready({**base, "triage_mode": "real", "packet_ready": False}) is False


# 5. contracts digest consumed as deterministic stamp
def test_s6_contracts_digest_hash_deterministic():
    c = load_wp_helper_contracts()
    assert contracts_digest_hash(c) == contracts_digest_hash(c)
    assert contracts_digest_hash(c) == __import__("hashlib").sha256(format_contracts_digest(c).encode()).hexdigest()


def test_s6_loop_stamps_digest_hash_on_result():
    src = Path("cog5_agent/loop.py").read_text(encoding="utf-8")
    assert "contracts_digest_hash" in src
    assert "propose_symbols(helper_candidates)" in src
    assert "triage_path(summary, slice_result)" in src


# 6. dead surface gone
def test_s6_dead_surface_absent():
    import cog5_agent.loop as loop
    import cog5_agent.primitives as prim
    import cog5_agent.real_adapter as ra
    assert not hasattr(ra.RealTriageAdapter, "deep_triage")
    assert not hasattr(prim.Cog5Primitives, "query_data_flow")
    assert not hasattr(loop.Cog5Loop, "contracts_digest_threaded")  # sanity: no shim names needed
    import cog5_agent.reachability as reach
    assert not hasattr(reach, "verify_proof_path")
    assert not Path("cog5_agent/log_helpers.py").exists()
    assert Path("cog6_export/log_helpers.py").exists()
    for name in ("deep_triage", "verify_proof_path", "query_data_flow"):
        assert name not in Path("cog5_agent/loop.py").read_text(encoding="utf-8")
