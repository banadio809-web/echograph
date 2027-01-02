from __future__ import annotations

import json
import hashlib
import sqlite3
import os as _os

from cog4_gates import pipeline as cog4_pipeline
from cog4_gates.models import CandidatePath
from cog3_graph.db import CodeGraphDB
from cog5_agent.db import connect_db as connect_cog5_db
from wp_audit_harness.pipeline import bridge_cog4_open_paths_to_cog5_db


def test_fingerprint_change_forces_full_sweep_and_reopens_killed_candidates(tmp_path, monkeypatch):
    workspace = tmp_path / "plugin"
    workspace.mkdir()
    (workspace / "plugin.php").write_text(
        "<?php\nunserialize($_GET['payload']);\n",
        encoding="utf-8",
    )
    eligibility = tmp_path / "eligibility.json"
    eligibility.write_text(json.dumps({"eligible_classes": ["object_injection"]}), encoding="utf-8")
    db_path = tmp_path / "gates.db"

    baseline = cog4_pipeline.run_cog4_pipeline(
        db_path=db_path,
        workspace=workspace,
        eligibility_path=eligibility,
        use_psalm=False,
        use_opengrep=False,
        use_builtin=False,
        use_cpg=False,
    )
    assert baseline.cache_invalidated

    connection = sqlite3.connect(db_path)
    connection.execute(
        """
        INSERT INTO candidate_paths (
            id, class_id, engine, canonical_file, line, source_node,
            intermediates, sink_node, snippet, context, hook, sig_hash, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'KILLED')
        """,
        (
            "candidate-old-kill",
            "object_injection",
            "builtin",
            "plugin.php",
            2,
            "$_GET['payload']",
            "[]",
            "unserialize($_GET['payload'])",
            "unserialize($_GET['payload']);",
            "unserialize($_GET['payload']);",
            "",
            "old-signature",
        ),
    )
    connection.commit()
    connection.close()

    original_components = cog4_pipeline._fingerprint_components

    def changed_components(*args, **kwargs):
        return {**original_components(*args, **kwargs), "test_semantic_version": "changed"}

    monkeypatch.setattr(cog4_pipeline, "_fingerprint_components", changed_components)
    scan_scopes = []

    def no_candidates(workspace, *, eligible_classes, rel_files, wordfence_decjan_mode, php_texts=None):
        scan_scopes.append(rel_files)
        return []

    monkeypatch.setattr(cog4_pipeline, "scan_workspace_builtin", no_candidates)
    updated = cog4_pipeline.run_cog4_pipeline(
        db_path=db_path,
        workspace=workspace,
        eligibility_path=eligibility,
        use_psalm=False,
        use_opengrep=False,
        use_builtin=True,
        use_cpg=False,
        rel_files=[],
    )

    assert updated.cache_invalidated
    assert updated.coverage_mode == "full_workspace_cache_invalidation"
    assert scan_scopes == [None]
    connection = sqlite3.connect(db_path)
    try:
        status = connection.execute(
            "SELECT status FROM candidate_paths WHERE id = ?", ("candidate-old-kill",)
        ).fetchone()[0]
    finally:
        connection.close()
    assert status == "OPEN"


def test_phpstan_diagnostics_are_aggregated_as_witnesses_not_gate_candidates(tmp_path, monkeypatch):
    workspace = tmp_path / "plugin"
    workspace.mkdir()
    (workspace / "plugin.php").write_text("<?php\n", encoding="utf-8")
    eligibility = tmp_path / "eligibility.json"
    eligibility.write_text(json.dumps({"eligible_classes": ["xss"]}), encoding="utf-8")
    witness = CandidatePath(
        id="phpstan_witness_1",
        class_id="type_witness",
        engine="phpstan",
        canonical_file="plugin.php",
        line=1,
        source_node="static_type_analysis",
        intermediates=[],
        sink_node="return.type",
        snippet="Method returns mixed; expected int.",
        context="",
        metadata={"identifier": "return.type", "authoritative": False},
    )
    monkeypatch.setattr(cog4_pipeline, "run_phpstan", lambda *args, **kwargs: ([witness], []))

    result = cog4_pipeline.run_cog4_pipeline(
        db_path=tmp_path / "witness.db",
        workspace=workspace,
        eligibility_path=eligibility,
        use_psalm=False,
        use_opengrep=False,
        use_phpstan=True,
        use_builtin=False,
        use_cpg=False,
    )

    assert result.engine_statuses["phpstan"] == "completed_with_witnesses"
    assert result.witness_count == 1
    assert result.witness_evidence[0]["authoritative"] is False
    assert result.total_candidates == 0
    assert result.killed_count == 0


def test_cog3_facts_reach_cog4_candidates_as_non_authoritative_metadata(tmp_path, monkeypatch):
    workspace = tmp_path / "plugin"
    workspace.mkdir()
    (workspace / "plugin.php").write_text("<?php\necho $_GET['x'];\n", encoding="utf-8")
    eligibility = tmp_path / "eligibility.json"
    eligibility.write_text(json.dumps({"eligible_classes": ["xss"]}), encoding="utf-8")
    graph_db = tmp_path / "graph.db"
    with CodeGraphDB(graph_db) as graph:
        file_id = graph.upsert_file("plugin.php", "source-hash", "ast-hash")
        symbol_id = graph.upsert_symbol(file_id, "Plugin::render", "method", 1, 2, "ast-hash")
        for fact_type, object_name in (("request_source", "$_GET"), ("security_sink", "echo")):
            graph.upsert_semantic_fact(
                file_id=file_id,
                symbol_id=symbol_id,
                fact_type=fact_type,
                subject="Plugin::render",
                object_name=object_name,
                line=2,
                source_hash="source-hash",
                evidence={"authority": "candidate_only", "fixture": True},
            )
    candidate = CandidatePath(
        id="graph-backed-xss",
        class_id="xss",
        engine="builtin",
        canonical_file="plugin.php",
        line=2,
        source_node="$_GET['x']",
        intermediates=[],
        sink_node="echo $_GET['x'];",
        snippet="echo $_GET['x'];",
        context="echo $_GET['x'];",
    )
    monkeypatch.setattr(cog4_pipeline, "scan_workspace_builtin", lambda *args, **kwargs: [candidate])

    result = cog4_pipeline.run_cog4_pipeline(
        db_path=tmp_path / "gates.db",
        workspace=workspace,
        eligibility_path=eligibility,
        graph_db_path=graph_db,
        use_psalm=False,
        use_opengrep=False,
        use_phpstan=False,
        use_builtin=True,
        use_cpg=False,
    )

    assert result.graph_facts_count == 2
    gate_connection = sqlite3.connect(tmp_path / "gates.db")
    try:
        metadata_raw = gate_connection.execute(
            "SELECT metadata_json FROM candidate_paths WHERE id = ?", (candidate.id,)
        ).fetchone()[0]
    finally:
        gate_connection.close()
    metadata = json.loads(metadata_raw)
    facts = metadata["graph_facts"]
    assert {fact["fact_type"] for fact in facts} == {"request_source", "security_sink"}
    assert all(fact["authority"] == "candidate_only" for fact in facts)

    cog5_db = tmp_path / "agent.db"
    assert bridge_cog4_open_paths_to_cog5_db(
        cog4_db_path=tmp_path / "gates.db",
        cog5_db_path=cog5_db,
        plugin_slug="semantic-fixture",
        plugin_version="1.0.0",
        source_hash="fixture-archive-hash",
        cog3_db_path=graph_db,
    ) == 1
    cog5_connection = connect_cog5_db(cog5_db)
    try:
        annotations = json.loads(
            cog5_connection.execute(
                "SELECT annotations_json FROM candidate_paths WHERE path_id = ?",
                ("p_" + hashlib.sha256(candidate.id.encode()).hexdigest()[:12],),
            ).fetchone()[0]
        )
    finally:
        cog5_connection.close()
    assert annotations["semantic_facts"]
    assert all(fact["authority"] == "candidate_only" for fact in annotations["semantic_facts"])
# ---- S3 tests appended ----

def _fp(tmp_path, env=None):
    elig = tmp_path / "eligibility.json"
    elig.write_text(json.dumps({"eligible_classes": ["ssrf"]}), encoding="utf-8")
    saved = {k: _os.environ.get(k) for k in (env or ())}
    for k in (env or {}):
        _os.environ.pop(k, None)
    try:
        return cog4_pipeline._fingerprint_components(
            elig,
            use_psalm=False,
            use_opengrep=False,
            use_phpstan=False,
            use_php_worker=False,
            use_builtin=False,
            use_cpg=False,
            upstream_fingerprint="x",
            wordfence_decjan_mode=False,
            tool_versions={},
        )
    finally:
        for k, v in saved.items():
            if v is None:
                _os.environ.pop(k, None)
            else:
                _os.environ[k] = v

def test_s3_fingerprint_enumerates_all_energy_flags(tmp_path, monkeypatch):
    from wp_audit_harness.scan_modes import KNOWN_ENV_FLAGS
    base = _fp(tmp_path)
    assert base["fingerprint_schema_version"] == "cog4-fingerprint-v3"
    # Behavior-changing modules are fingerprinted (stale-kill guard).
    for _k in ("taint_map_sha256", "escaping_state_sha256", "value_domain_sha256",
               "ssrf_gate_sha256", "sql_context_sha256", "models_sha256",
               "proof_producers_sha256", "cog4_tree_sha256"):
        assert _k in base, _k
    for flag in KNOWN_ENV_FLAGS["cog4"]:
        assert f"{flag}_enabled" in base, flag
    for flag in KNOWN_ENV_FLAGS["cog3"]:
        assert f"{flag}_enabled" in base, flag
    # default-off opt-ins flip on, default-on opt-outs flip off
    for flag in (
        "WP_AUDIT_PRIVILEGE_CROSSING",
        "WP_AUDIT_SSRF_GATE",
        "WP_AUDIT_TEMPLATE_ENGINE",
        "WP_AUDIT_MOTHERDUCK",
        "WP_AUDIT_HOOK_MEDIATED_SUMMARIES",
        "WP_AUDIT_ZIP_STREAM_SIEVE_AST_CACHE",
    ):
        monkeypatch.setenv(flag, "1")
        assert _fp(tmp_path)[f"{flag}_enabled"] == "1", flag
    for flag in ("WP_AUDIT_TAINT_MAP_TRIE", "WP_AUDIT_ESCAPING_STATE", "WP_AUDIT_GUARD_DOMINANCE_PROVER"):
        monkeypatch.setenv(flag, "0")
        assert _fp(tmp_path)[f"{flag}_enabled"] == "0", flag

def test_s3_ssrf_summary_stamp_off_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("WP_AUDIT_SSRF_GATE", raising=False)
    ws = tmp_path / "p"
    ws.mkdir()
    (ws / "p.php").write_text("<?php\nwp_remote_get(\x27https://example.com/\x27);\n", encoding="utf-8")
    elig = tmp_path / "eligibility.json"
    elig.write_text(json.dumps({"eligible_classes": ["ssrf"]}), encoding="utf-8")
    r = cog4_pipeline.run_cog4_pipeline(
        db_path=tmp_path / "g.db",
        workspace=ws,
        eligibility_path=elig,
        use_psalm=False,
        use_opengrep=False,
        use_phpstan=False,
        use_php_worker=False,
        use_builtin=False,
        use_cpg=False,
    )
    assert r.ssrf_gate == "off(evidence-only)"
    assert r.coverage_details["ssrf_gate"] == "off(evidence-only)"
    monkeypatch.setenv("WP_AUDIT_SSRF_GATE", "1")
    assert _fp(tmp_path)["WP_AUDIT_SSRF_GATE" + "_enabled"] == "1"
    assert cog4_pipeline._ssrf_gate_on() is True

def test_s3_regex_fallback_proof_does_not_kill():
    from cog4_gates.gates import _taint_map_kill_proof, evaluate_all_gates
    from cog4_gates.models import CandidatePath
    c = CandidatePath(
        id="c9",
        class_id="arbitrary_options_update",
        engine="builtin",
        canonical_file="p.php",
        line=1,
        source_node="x",
        intermediates=[],
        sink_node="update_option($k,$v)",
        metadata={
            "taint_map_proof": {
                "candidate_id": "c9",
                "verdict": "proven_untainted",
                "provenance": "cog4_taint_map_regex_fallback",
                "key_taint_mask": 0,
                "value_taint_mask": 0,
                "key_vulnerable": False,
                "value_vulnerable": False,
            }
        },
    )
    assert _taint_map_kill_proof(c) == {}
    assert evaluate_all_gates(c).killed is False

