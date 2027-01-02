"""Unified conditional flow: gate matrix + dupe exclusion (no live WP)."""
from __future__ import annotations


class _FakeVerdict:
    def __init__(self, status):
        self.status = status


class _FakeChecker:
    def __init__(self, mapping):
        self.mapping = mapping

    def check(self, query):
        key = getattr(query, "slug", None), getattr(query, "vuln_class", None)
        val = self.mapping.get(key, "UNKNOWN")
        if val == "RAISE":
            raise RuntimeError("checker boom")
        return _FakeVerdict(val)


def test_gate_no_candidates():
    from wp_audit_harness.pipeline import echospider_gate
    v = echospider_gate(0, set())
    assert v["action"] == "skip"
    assert v["reason"] == "SKIPPED_NO_CANDIDATES"
    assert v["candidates_live"] == 0


def test_gate_all_dupe_skips():
    from wp_audit_harness.pipeline import echospider_gate
    v = echospider_gate(3, {"a", "b", "c"})
    assert v["action"] == "skip"
    assert v["reason"] == "SKIPPED_ALL_CANDIDATES_DUPE"
    assert v["candidates_live"] == 0
    assert v["dupe_count"] == 3


def test_gate_mixed_runs():
    from wp_audit_harness.pipeline import echospider_gate
    v = echospider_gate(3, {"a"})
    assert v["action"] == "run"
    assert v["candidates_live"] == 2


def test_dedupe_ids_only_duplicate_counts():
    from wp_audit_harness.pipeline import _dedupe_dupe_candidate_ids

    class Q:
        def __init__(self, slug, vuln_class):
            self.slug = slug
            self.vuln_class = vuln_class

    checker = _FakeChecker({
        ("p", "xss"): "DUPLICATE",
        ("p", "sqli"): "CLEAR",
        ("p", "lfi"): "UNKNOWN",
        ("p", "boom"): "RAISE",
    })
    dupe_ids, counts = _dedupe_dupe_candidate_ids(checker, [
        ("c1", Q("p", "xss")), ("c2", Q("p", "sqli")),
        ("c3", Q("p", "lfi")), ("c4", Q("p", "boom")),
    ])
    assert dupe_ids == {"c1"}
    assert counts == {"CLEAR": 1, "DUPLICATE": 1, "UNKNOWN": 2}


def test_spider_join_excludes_dupes(tmp_path):
    import sqlite3
    from cog7_seven.echospider_pipeline import EchoSpiderConfig, run_echospider_pipeline
    db = tmp_path / "gates.db"
    conn = sqlite3.connect(str(db))
    conn.execute(
        "CREATE TABLE candidate_paths (id TEXT, class_id TEXT, canonical_file TEXT, "
        "line INTEGER, source_node TEXT, sink_node TEXT, hook TEXT, metadata_json TEXT, "
        "status TEXT)"
    )
    conn.executemany("INSERT INTO candidate_paths VALUES (?,?,?,?,?,?,?,?,?)", [
        ("dup1", "xss", "a.php", 10, "GET x", "echo", "init", "{}", "OPEN"),
        ("keep1", "xss", "b.php", 20, "GET y", "echo", "init", "{}", "OPEN"),
    ])
    conn.commit()
    conn.close()
    cfg = EchoSpiderConfig(
        plugin_slug="p",
        plugin_version="1.0",
        out_dir=tmp_path / "out",
        cog4_db_path=db,
        exclude_candidate_ids=frozenset({"dup1"}),
        roles=("anonymous",),
    )
    result = run_echospider_pipeline(cfg)
    assert result.summary.get("excluded_dupe_candidates", 0) == 1
    assert result.summary.get("cog4_candidates") == 1
