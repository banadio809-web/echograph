from __future__ import annotations

import sqlite3
from types import SimpleNamespace

from cog4_gates.proof_producers import attach_proof_planes, produce_sanitizer_proof


def _cand(**kw):
    base = dict(
        canonical_file="inc/file.php",
        line=10,
        class_id="sql_injection",
        context='$id = $_GET["id"]; $q = "SELECT * FROM t WHERE id=" . absint($id);',
        snippet="absint($id)",
        sink_node="wpdb->query",
        source_node="$_GET[id]",
        metadata={},
        attack_roles=["administrator"],
    )
    base.update(kw)
    return SimpleNamespace(**base)


def test_proof_is_labeled_uncertain_without_graph():
    cand = _cand()
    proof = produce_sanitizer_proof(cand, graph_db=None)
    assert proof is not None
    assert proof["graph_backed"] is False
    assert proof["uncertain"] is True
    assert proof["coverage_note"]
    assert proof["citations"][0]["file"] == "inc/file.php"
    assert "graph" not in proof["citations"][0]


def test_proof_becomes_graph_backed_when_symbol_citation_resolves():
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE symbols (id INTEGER PRIMARY KEY, symbol_name TEXT, symbol_type TEXT, file TEXT, line_start INTEGER, line_end INTEGER)"
    )
    conn.execute(
        "CREATE TABLE call_edges (id INTEGER PRIMARY KEY, caller_symbol_id INTEGER, callee_symbol_id INTEGER, call_site_line INTEGER, callee_name TEXT)"
    )
    conn.execute(
        "INSERT INTO symbols(id,symbol_name,symbol_type,file,line_start,line_end) VALUES (1,'handler','function','inc/file.php',1,20)"
    )
    conn.execute(
        "INSERT INTO call_edges(id,caller_symbol_id,callee_symbol_id,call_site_line,callee_name) VALUES (7,1,2,10,'wpdb->query')"
    )
    conn.commit()
    graph_db = SimpleNamespace(conn=conn)
    cand = _cand()
    proof = produce_sanitizer_proof(cand, graph_db=graph_db)
    assert proof is not None
    assert proof["graph_backed"] is True
    assert proof["uncertain"] is False
    assert proof["citations"][0]["graph"]["node"]["id"] == 1
    assert proof["citations"][0]["graph"]["edge"]["id"] == 7


def test_attach_proof_planes_accepts_graph_db_and_labels_uncertain():
    cand = _cand()
    attached = attach_proof_planes(cand, workspace=None, graph_db=None)
    # sanitizer proof should attach for this candidate
    assert "sanitizer_proof" in attached
    sp = cand.metadata["sanitizer_proof"]
    assert sp["uncertain"] is True
    assert sp["graph_backed"] is False
