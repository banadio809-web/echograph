"""analysis.scores read-back tests (audit P1-10).

Scores are written via MergeDaemon (the only read-write owner), then read
back through the new read-only helpers in cog3_graph.duckdb_store.
"""
import duckdb
import pytest

from cog3_graph.duckdb_store import (
    MergeDaemon,
    load_scores,
    load_scores_from_connection,
)

pytestmark = pytest.mark.skipif(
    not hasattr(duckdb, "connect"), reason="duckdb unavailable"
)


_ROWS = [
    ("fp-a", "model-2026-01", 0.40, 0.9, 100.0, 0.1, 2.0, 1.0, 4.0),
    ("fp-a", "model-2026-02", 0.75, 0.9, 150.0, 0.2, 3.0, 1.0, 9.5),
    ("fp-b", "model-2026-01", 0.10, 0.5, 50.0, 0.0, 1.0, 1.0, 2.25),
    # ev_per_slot NULL -> p_valid fallback.
    ("fp-c", "model-2026-01", 0.33, 0.5, 50.0, 0.0, 1.0, 1.0, None),
    # Fully-NULL score columns -> skipped, never a bogus 0.0.
    ("fp-d", "model-2026-01", None, None, None, None, None, None, None),
]


@pytest.fixture()
def scored_db(tmp_path):
    """Write scores via MergeDaemon, then CLOSE it: DuckDB forbids opening
    the same file read-only while a read-write connection holds it (which is
    exactly why production readers use published snapshots)."""
    db = tmp_path / "echograph.duckdb"
    daemon = MergeDaemon(db)
    daemon.conn.executemany(
        "INSERT INTO analysis.scores VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", _ROWS
    )
    daemon.close()
    return db


@pytest.fixture()
def open_scored_daemon(tmp_path):
    db = tmp_path / "echograph.duckdb"
    daemon = MergeDaemon(db)
    daemon.conn.executemany(
        "INSERT INTO analysis.scores VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", _ROWS
    )
    try:
        yield daemon
    finally:
        daemon.close()


def test_load_scores_reads_latest_model_version(scored_db):
    db = scored_db
    scores = load_scores(db)
    assert scores["fp-a"] == pytest.approx(9.5)   # model-2026-02 wins over -01
    assert scores["fp-b"] == pytest.approx(2.25)
    assert scores["fp-c"] == pytest.approx(0.33)  # p_valid fallback
    assert "fp-d" not in scores


def test_load_scores_filters_fingerprints(scored_db):
    db = scored_db
    assert load_scores(db, ["fp-a", "missing"]) == {"fp-a": pytest.approx(9.5)}
    assert load_scores(db, []) == load_scores(db)  # empty filter = all rows


def test_load_scores_from_connection(open_scored_daemon):
    daemon = open_scored_daemon
    assert load_scores_from_connection(daemon.conn, ["fp-b"]) == {
        "fp-b": pytest.approx(2.25)
    }


def test_load_scores_missing_db_returns_empty(tmp_path):
    assert load_scores(tmp_path / "does-not-exist.duckdb") == {}
    assert load_scores(None) == {}


def test_load_scores_missing_table_returns_empty(tmp_path):
    db = tmp_path / "bare.duckdb"
    conn = duckdb.connect(str(db))
    conn.execute("CREATE TABLE unrelated (x INTEGER)")
    conn.close()
    assert load_scores(db) == {}
    # And it must not have created analysis.scores as a side effect.
    conn = duckdb.connect(str(db), read_only=True)
    try:
        tables = conn.execute(
            "SELECT count(*) FROM information_schema.tables WHERE table_name = 'scores'"
        ).fetchone()[0]
        assert tables == 0
    finally:
        conn.close()


def test_load_scores_is_read_only(scored_db):
    db = scored_db
    load_scores(db)
    conn = duckdb.connect(str(db), read_only=True)
    try:
        # Read-back added no rows and changed nothing.
        assert conn.execute("SELECT count(*) FROM analysis.scores").fetchone()[0] == 5
    finally:
        conn.close()
