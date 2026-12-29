"""Local-first DuckDB acceptance tests (attached reference):
1. replaying any batch twice changes nothing
2. bad shard hash -> quarantine, nothing merges
3. snapshot publish + pointer + hash-verified read-only open; rollback = old pointer
4. rebuild from shards reproduces the serving queue exactly
5. feedback export is the irreplaceable-input backup path
"""
import hashlib
import json
from pathlib import Path

import duckdb
import pytest

from cog3_graph.duckdb_store import (
    SCHEMA_VERSION,
    MergeDaemon,
    candidate_fingerprint,
    export_feedback,
    node_key,
    open_snapshot,
    sha256_file,
)

SLUG = "akismet"
ZIP_HASH = "a" * 64


def _parquet(conn, rows, cols, path: Path) -> dict:
    path.parent.mkdir(parents=True, exist_ok=True)
    ph = ", ".join("?" * len(cols))
    conn.execute("DROP TABLE IF EXISTS _w")
    conn.execute(f"CREATE TEMP TABLE _w ({', '.join(cols)})")
    conn.execute("DELETE FROM _w")
    conn.executemany(f"INSERT INTO _w VALUES ({ph})", rows)
    conn.execute(
        "COPY _w TO ? (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 122880)", [str(path)]
    )
    return {"row_count": len(rows), "sha256": sha256_file(path), "byte_size": path.stat().st_size}


def make_batch(base: Path, batch_id: str = "B-1") -> dict:
    """A worker-style batch: one plugin version, graph + frontier shards."""
    w = duckdb.connect()
    entry_nk = node_key(20, "function", "akismet_ajax_delete", "admin.php", "sig-entry")
    sink_nk = node_key(20, "function", "$wpdb->query", "admin.php", "sig-sink")
    frontier_id = hashlib.sha256(f"20|{entry_nk}|{sink_nk}".encode()).hexdigest()
    shards = []
    specs = [
        ("corpus.plugins", [(1, SLUG, "2026-01-01", "2026-03-01", 20)],
         ["plugin_id BIGINT", "slug VARCHAR", "first_seen_at TIMESTAMP", "last_seen_at TIMESTAMP", "current_stable_version_id BIGINT"]),
        ("corpus.plugin_versions", [(20, 1, SLUG, "1.10.0", "1.10.0", 20, "2026-02-01", "stable", ZIP_HASH, "rev20")],
         ["version_id BIGINT", "plugin_id BIGINT", "slug VARCHAR", "raw_version VARCHAR", "normalized_version VARCHAR", "release_seq BIGINT", "release_time TIMESTAMP", "channel VARCHAR", "zip_sha256 VARCHAR", "source_revision VARCHAR"]),
        ("corpus.install_observations", [(SLUG, "2026-03-01", 5000)],
         ["slug VARCHAR", "observed_at TIMESTAMP", "active_installs BIGINT"]),
        ("graph.nodes", [(entry_nk, 20, "function", "akismet_ajax_delete", "admin.php", 10, 20, "sig-entry", "public", 0, 1, False),
                          (sink_nk, 20, "function", "$wpdb->query", "admin.php", 30, 32, "sig-sink", "public", 3, 0, False)],
         ["node_key VARCHAR", "version_id BIGINT", "kind VARCHAR", "fqname VARCHAR", "file_path VARCHAR", "start_line BIGINT", "end_line BIGINT", "signature_hash VARCHAR", "visibility VARCHAR", "fan_in BIGINT", "fan_out BIGINT", "is_supernode BOOLEAN"]),
        ("graph.entry_points", [(20, "ajax_nopriv", "akismet_delete", 0, False, "nonce_ok", None, entry_nk)],
         ["version_id BIGINT", "entry_kind VARCHAR", "action_name VARCHAR", "auth_level BIGINT", "auth_unknown BOOLEAN", "nonce_evidence VARCHAR", "capability_evidence VARCHAR", "node_key VARCHAR"]),
        ("analysis.frontier", [(frontier_id, 20, 1, SLUG, "sql_injection", entry_nk, sink_nk, "sql", 0, False, 2, 1, 1, 1, False, False, 0, 0, f"[{entry_nk},{sink_nk}]", "whash", "1.0", SCHEMA_VERSION, 1)],
         ["frontier_id VARCHAR", "version_id BIGINT", "plugin_id BIGINT", "slug VARCHAR", "bug_class VARCHAR", "entry_node_key VARCHAR", "sink_node_key VARCHAR", "sink_kind VARCHAR", "auth_level BIGINT", "auth_unknown BOOLEAN", "min_depth BIGINT", "guard_mask BIGINT", "weak_guard_mask BIGINT", "sanitizer_rank BIGINT", "truncated_depth BOOLEAN", "truncated_frontier BOOLEAN", "pruned_supernode_count BIGINT", "path_count_capped BIGINT", "witness_path VARCHAR", "witness_hash VARCHAR", "analyzer_version VARCHAR", "schema_version BIGINT", "guard_registry_version BIGINT"]),
    ]
    for table, rows, cols in specs:
        name = table.replace(".", "_") + ".parquet"
        meta = _parquet(w, rows, cols, base / name)
        shards.append({"table": table, "path": name, **meta})
    w.close()
    return {
        "batch_id": batch_id, "schema_version": SCHEMA_VERSION,
        "analyzer_version": "1.0", "guard_registry_version": 1,
        "config_hash": "b" * 64, "input_zip_sha256": ZIP_HASH,
        "created_at": "2026-03-01T00:00:00Z", "plugin_slug": SLUG, "release_seq": 20,
        "shards": shards,
    }


@pytest.fixture()
def env(tmp_path):
    base = tmp_path / "shards"; base.mkdir()
    db = tmp_path / "db" / "echograph.duckdb"
    manifest = make_batch(base)
    with MergeDaemon(db) as daemon:
        assert daemon.merge_batch(manifest, base) == "merged"
        yield daemon, manifest, base, tmp_path


def test_replay_twice_changes_nothing(env):
    daemon, manifest, base, _ = env
    before = daemon.conn.execute("SELECT count(*) FROM analysis.frontier").fetchone()[0]
    assert daemon.merge_batch(manifest, base) == "merged"  # replay = no-op
    assert daemon.conn.execute("SELECT count(*) FROM analysis.frontier").fetchone()[0] == before
    assert daemon.conn.execute("SELECT count(*) FROM meta.batches").fetchone()[0] == 1


def test_bad_shard_hash_quarantines(env, tmp_path):
    daemon, manifest, base, _ = env
    evil = json.loads(json.dumps(manifest)); evil["batch_id"] = "B-EVIL"
    target = base / evil["shards"][0]["path"]
    target.write_bytes(target.read_bytes() + b"tamper")
    assert daemon.merge_batch(evil, base) == "quarantined"
    assert daemon.conn.execute(
        "SELECT count(*) FROM staging.quarantine WHERE batch_id='B-EVIL'"
    ).fetchone()[0] == 1


def test_candidate_and_serving_queue_derived(env):
    daemon, _, _, _ = env
    fp = candidate_fingerprint(SLUG, "sql_injection", "ajax_nopriv", "akismet_delete", "sql", "$wpdb->query")
    assert daemon.conn.execute(
        "SELECT slug, current_state FROM analysis.candidates WHERE fingerprint = ?", [fp]
    ).fetchone() == (SLUG, "open")
    q = daemon.conn.execute(
        "SELECT slug, bug_class, auth_level, active_installs FROM serving.candidate_queue"
    ).fetchall()
    assert q == [(SLUG, "sql_injection", 0, 5000)]


def test_snapshot_pointer_and_hash_verified_read(env, tmp_path):
    daemon, _, _, _ = env
    snaps = tmp_path / "snapshots"
    pointer = daemon.publish_snapshot(snaps, "2026_12_29_001")
    assert json.loads((snaps / "current.json").read_text())["snapshot_id"] == "2026_12_29_001"
    conn = open_snapshot(snaps)
    try:
        assert conn.execute("SELECT count(*) FROM serving.candidate_queue").fetchone()[0] == 1
        with pytest.raises(Exception):
            conn.execute("INSERT INTO meta.batches VALUES ('x','s',NULL,1,'pending','h',1,NULL,NULL,current_timestamp)")
    finally:
        conn.close()
    # Corrupt the snapshot file -> hash check refuses to open (old pointer stays valid).
    victim = snaps / pointer["file"]
    victim.write_bytes(victim.read_bytes() + b"x")
    with pytest.raises(RuntimeError):
        open_snapshot(snaps)


def test_rebuild_from_shards_reproduces_queue(env):
    daemon, manifest, base, _ = env
    live = daemon.conn.execute(
        "SELECT fingerprint, slug, bug_class, auth_level, active_installs "
        "FROM serving.candidate_queue ORDER BY fingerprint"
    ).fetchall()
    rebuilt = daemon.rebuild_from_shards(base, [manifest])
    try:
        again = rebuilt.conn.execute(
            "SELECT fingerprint, slug, bug_class, auth_level, active_installs "
            "FROM serving.candidate_queue ORDER BY fingerprint"
        ).fetchall()
    finally:
        rebuilt.close()
    assert again == live and live  # non-empty and identical


def test_feedback_export(env, tmp_path):
    daemon, _, _, _ = env
    daemon.conn.execute(
        "INSERT INTO feedback.labels VALUES ('L1', NULL, 'candidate', 'confirmed_sqli', 'alice', NULL, current_timestamp)"
    )
    hashes = export_feedback(daemon.conn, tmp_path / "feedback_export")
    assert set(hashes) == {"labels", "submissions", "outcomes", "triage_events"}
    assert all(len(v) == 64 for v in hashes.values())


def test_guard_registry_seeded(env):
    daemon, _, _, _ = env
    rows = daemon.conn.execute(
        "SELECT kind, strength_class FROM meta.guard_bits WHERE bit = 0"
    ).fetchone()
    assert rows == ("nonce_present", "weak")
    assert daemon.guard_registry_version() == 1
