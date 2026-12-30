"""EchoGraph local-first DuckDB core.

Authority model (attached reference):
- The LOCAL DuckDB file is the system of record. Exactly one process (the
  merge daemon) ever opens it read-write; workers emit immutable Parquet
  shards + manifests and never touch the database.
- Readers open published snapshots READ_ONLY via snapshots/current.json.
- MotherDuck is attached analytics/sharing only (see motherduck_attach in
  this module); cloud never writes back into corpus/feedback tables.
- Failure invariant: shards+manifests survive, the live DB is disposable,
  feedback exports are the one irreplaceable input.

Pinned to DuckDB 1.5.x. Shard contents are untrusted input: validated by
hash/schema/registry before merge, never interpolated into SQL text.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from pathlib import Path
from typing import Iterable, Optional, Sequence

import duckdb

HERE = Path(__file__).resolve().parent
SCHEMA_PATH = HERE / "duckdb_schema.sql"
CONTRACTS = HERE / "duckdb_contracts"
SCHEMA_VERSION = 1

# Tables a worker shard may target, with their natural (anti-join) keys.
SHARD_TABLES: dict[str, str] = {
    "corpus.plugins": "plugin_id",
    "corpus.plugin_versions": "version_id",
    "corpus.install_observations": "slug, observed_at",
    "corpus.files": "version_id, path",
    "graph.nodes": "node_key",
    "graph.edges": "version_id, src_node_key, dst_node_key, edge_kind, callsite_path, callsite_line",
    "graph.entry_points": "version_id, entry_kind, action_name",
    "graph.sources_sinks": "obs_id",
    "analysis.frontier": "frontier_id",
    "analysis.candidates": "fingerprint",
    "analysis.candidate_versions": "fingerprint, version_id, state",
    "analysis.scores": "fingerprint, model_version",
    "runtime.lab_runs": "run_id",
    "runtime.observations": "run_id, kind, subject, observed_at",
    "intel.advisories": "external_id",
    "intel.scope_snapshots": "slug, captured_at",
    "intel.payout_priors": "bug_class, auth_level, model_version",
    "feedback.labels": "event_id",
    "feedback.triage_events": "event_id",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def node_key(version_id: int, kind: str, fqname: str, file_path: str, signature_hash: str) -> str:
    """Deterministic node key: merges are idempotent without a central allocator."""
    return hashlib.sha256("\x1f".join(
        [str(version_id), kind, fqname, file_path, signature_hash]
    ).encode()).hexdigest()


def candidate_fingerprint(slug: str, bug_class: str, entry_kind: str,
                          normalized_action: str, sink_kind: str, sink_symbol: str) -> str:
    """fingerprint_spec v1: excludes version, line, node key, guard mask, auth level."""
    return hashlib.sha256("\x1f".join(
        [slug, bug_class, entry_kind, normalized_action, sink_kind, sink_symbol]
    ).encode()).hexdigest()


class MergeDaemon:
    """The ONLY process that opens the live DB read-write."""

    def __init__(self, db_path: str | Path, *, memory_limit: Optional[str] = None):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = duckdb.connect(str(self.db_path))
        if memory_limit:
            self.conn.execute(f"SET memory_limit = '{memory_limit}'")
        self.conn.execute("SET temp_directory = ?", [str(self.db_path.parent / ".duckdb_tmp")])
        self._apply_schema()
        self._seed_guard_registry()

    # -- schema / registries -------------------------------------------------
    def _apply_schema(self) -> None:
        self.conn.execute(SCHEMA_PATH.read_text(encoding="utf-8"))

    def _seed_guard_registry(self) -> None:
        reg = json.loads((CONTRACTS / "guard_registry.json").read_text(encoding="utf-8"))
        version = int(reg["registry_version"])
        self.conn.execute("DELETE FROM meta.guard_bits WHERE registry_version = ?", [version])
        for g in reg["guards"]:
            self.conn.execute(
                "INSERT INTO meta.guard_bits VALUES (?, ?, ?, ?, ?)",
                [int(g["bit"]), g["kind"], g["strength"], version, g.get("description", "")],
            )

    def guard_registry_version(self) -> int:
        return int(self.conn.execute(
            "SELECT COALESCE(MAX(registry_version), 0) FROM meta.guard_bits"
        ).fetchone()[0])

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "MergeDaemon":
        return self

    def __exit__(self, *exc) -> bool:
        self.close()
        return False

    # -- validation (zero-tolerance gates from the reference) ----------------
    def validate_manifest(self, manifest: dict, base_dir: Path) -> list[str]:
        """Return failure reasons; empty list means the batch may merge."""
        failures: list[str] = []
        if int(manifest.get("schema_version", -1)) != SCHEMA_VERSION:
            failures.append(f"schema_version mismatch: {manifest.get('schema_version')} != {SCHEMA_VERSION}")
        if int(manifest.get("guard_registry_version", -1)) != self.guard_registry_version():
            failures.append("guard_registry_version mismatch")
        seen_tables: set[str] = set()
        for shard in manifest.get("shards", []):
            table = shard["table"]
            if table not in SHARD_TABLES:
                failures.append(f"unknown shard table: {table}")
                continue
            seen_tables.add(table)
            path = base_dir / shard["path"]
            if not path.exists():
                failures.append(f"missing shard file: {path}")
                continue
            if sha256_file(path) != shard["sha256"]:
                failures.append(f"shard hash mismatch: {shard['path']}")
                continue
            rows = self.conn.execute(
                "SELECT count(*) FROM read_parquet(?)", [str(path)]
            ).fetchone()[0]
            if int(rows) != int(shard["row_count"]):
                failures.append(f"shard row_count mismatch: {shard['path']}")
        if not seen_tables:
            failures.append("manifest carries no valid shards")
        # Release-sequence monotonicity for this slug's history (if declared).
        slug, seq = manifest.get("plugin_slug"), manifest.get("release_seq")
        if slug is not None and seq is not None:
            clash = self.conn.execute(
                "SELECT raw_version, zip_sha256 FROM corpus.plugin_versions "
                "WHERE slug = ? AND release_seq = ?", [slug, int(seq)],
            ).fetchone()
            # Same (slug, seq) with a different zip is a sequence regression.
            if clash and manifest.get("input_zip_sha256") and clash[1] != manifest["input_zip_sha256"]:
                failures.append(f"release_seq regression for {slug}@{seq}")
        return failures

    def _quarantine(self, batch_id: str, slug: Optional[str], reason: str, detail: str = "") -> None:
        self.conn.execute(
            "INSERT INTO staging.quarantine VALUES (?, ?, ?, ?, current_timestamp)",
            [batch_id, slug, reason, detail],
        )
        self.conn.execute(
            "UPDATE meta.batches SET status = 'quarantined' WHERE batch_id = ?", [batch_id]
        )

    # -- merge (one batch = one transaction; anti-join inserts = replay-safe) -
    def merge_batch(self, manifest: dict, base_dir: Path) -> str:
        """Validate then merge a shard batch. Returns final batch status.

        Replaying an already-merged batch_id is a no-op (idempotent anti-joins
        on natural keys), per the acceptance test in the reference.
        """
        batch_id = manifest["batch_id"]
        existing = self.conn.execute(
            "SELECT status FROM meta.batches WHERE batch_id = ?", [batch_id]
        ).fetchone()
        if existing and existing[0] == "merged":
            return "merged"  # replay: no-op
        manifest_hash = hashlib.sha256(
            json.dumps(manifest, sort_keys=True).encode()
        ).hexdigest()
        self.conn.execute(
            "INSERT INTO meta.batches (batch_id, source, schema_version, status, manifest_hash, "
            "guard_registry_version) VALUES (?, ?, ?, 'validated', ?, ?) "
            "ON CONFLICT (batch_id) DO NOTHING",
            [batch_id, manifest.get("source", "worker"), SCHEMA_VERSION,
             manifest_hash, int(manifest.get("guard_registry_version", 0))],
        )
        failures = self.validate_manifest(manifest, base_dir)
        if failures:
            self._quarantine(batch_id, manifest.get("plugin_slug"),
                             "validation_failed", "; ".join(failures))
            return "quarantined"

        touched_slugs: set[str] = set()
        try:
            self.conn.execute("BEGIN TRANSACTION")
            for shard in manifest["shards"]:
                table = shard["table"]
                keys = SHARD_TABLES[table]
                path = str(base_dir / shard["path"])
                # Anti-join on natural keys: replays insert nothing twice.
                self.conn.execute(
                    f"INSERT INTO {table} SELECT s.* FROM read_parquet(?) s "
                    f"WHERE NOT EXISTS (SELECT 1 FROM {table} t WHERE "
                    + " AND ".join(f"t.{k.strip()} IS NOT DISTINCT FROM s.{k.strip()}"
                                   for k in keys.split(",")) + ")",
                    [path],
                )
                self.conn.execute(
                    "INSERT INTO meta.shard_manifest VALUES (?, ?, ?, ?, ?, 'inbox', NULL, ?, ?, current_timestamp) "
                    "ON CONFLICT (sha256) DO NOTHING",
                    [shard["sha256"], table, shard["path"], int(shard["row_count"]),
                     shard.get("byte_size"), batch_id, SCHEMA_VERSION],
                )
                if table == "analysis.frontier":
                    for (slug,) in self.conn.execute(
                        "SELECT DISTINCT slug FROM read_parquet(?)", [path]
                    ).fetchall():
                        touched_slugs.add(slug)
                if table == "corpus.plugin_versions":
                    for (slug,) in self.conn.execute(
                        "SELECT DISTINCT slug FROM read_parquet(?)", [path]
                    ).fetchall():
                        touched_slugs.add(slug)
            self._derive_candidates(touched_slugs)
            counts = self.conn.execute(
                "SELECT table_name, sum(row_count) FROM meta.shard_manifest "
                "WHERE batch_id = ? GROUP BY table_name", [batch_id],
            ).fetchall()
            self.conn.execute(
                "UPDATE meta.batches SET status = 'merged', merged_at = current_timestamp, "
                "row_counts_json = ? WHERE batch_id = ?",
                [json.dumps(dict(counts)), batch_id],
            )
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise
        return "merged"

    def _derive_candidates(self, slugs: Iterable[str]) -> None:
        """Frontier -> candidates + serving queue, touched slugs only.

        Anti-join semantics on candidate_versions keep first/last release_seq
        attached to the (version-independent) fingerprint.
        """
        for slug in slugs:
            rows = self.conn.execute(
                "SELECT DISTINCT slug, bug_class, sink_kind, entry_node_key, sink_node_key, version_id "
                "FROM analysis.frontier WHERE slug = ? AND bug_class IS NOT NULL", [slug],
            ).fetchall()
            for f_slug, bug_class, sink_kind, entry_nk, sink_nk, version_id in rows:
                entry = self.conn.execute(
                    "SELECT entry_kind, action_name FROM graph.entry_points ep "
                    "JOIN graph.nodes n ON n.node_key = ep.node_key "
                    "WHERE ep.version_id = ? AND ep.node_key = ? LIMIT 1",
                    [version_id, entry_nk],
                ).fetchone()
                if entry is None:
                    continue
                entry_kind, action = entry
                sink = self.conn.execute(
                    "SELECT fqname FROM graph.nodes WHERE node_key = ?", [sink_nk],
                ).fetchone()
                sink_symbol = sink[0] if sink else sink_nk
                fp = candidate_fingerprint(f_slug, bug_class, entry_kind, action, sink_kind, sink_symbol)
                seq = self.conn.execute(
                    "SELECT release_seq FROM corpus.plugin_versions WHERE version_id = ?",
                    [version_id],
                ).fetchone()
                release_seq = seq[0] if seq else None
                self.conn.execute(
                    "INSERT INTO analysis.candidates (fingerprint, slug, bug_class, entry_kind, "
                    "normalized_action, sink_kind, sink_symbol, first_release_seq, last_release_seq) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT (fingerprint) DO UPDATE SET "
                    "last_release_seq = GREATEST(candidates.last_release_seq, EXCLUDED.last_release_seq), "
                    "first_release_seq = LEAST(candidates.first_release_seq, EXCLUDED.first_release_seq)",
                    [fp, f_slug, bug_class, entry_kind, action.lower(), sink_kind, sink_symbol,
                     release_seq, release_seq],
                )
                self.conn.execute(
                    "INSERT INTO analysis.candidate_versions VALUES (?, ?, 'present', ?) "
                    "ON CONFLICT DO NOTHING",
                    [fp, version_id, entry_nk],
                )
        if slugs:
            self.refresh_serving_for_slugs(list(slugs))

    # -- derivation ------------------------------------------------------------
    def refresh_serving_for_slugs(self, slugs: Sequence[str]) -> None:
        """Rebuild queue rows + plugin_current for touched slugs (idempotent)."""
        for slug in slugs:
            self.conn.execute("DELETE FROM serving.candidate_queue WHERE slug = ?", [slug])
            self.conn.execute(
                "INSERT INTO serving.candidate_queue "
                "SELECT c.fingerprint, c.slug, c.bug_class, c.entry_kind, "
                "f.auth_level, f.guard_mask, f.weak_guard_mask, "
                "io.active_installs, io.observed_at, s.ev_per_slot, s.model_version, "
                "'open', current_timestamp "
                "FROM analysis.candidates c "
                "JOIN analysis.frontier f ON f.slug = c.slug AND f.bug_class = c.bug_class "
                "LEFT JOIN corpus.install_observations io "
                "  ON io.slug = c.slug AND io.observed_at = (SELECT MAX(observed_at) FROM corpus.install_observations WHERE slug = c.slug) "
                "LEFT JOIN analysis.scores s ON s.fingerprint = c.fingerprint "
                "WHERE c.slug = ? AND f.auth_level = (SELECT MIN(auth_level) FROM analysis.frontier WHERE slug = c.slug AND bug_class = c.bug_class)",
                [slug],
            )
            self.conn.execute(
                "INSERT INTO serving.plugin_current "
                "SELECT p.slug, p.current_stable_version_id, v.release_seq, io.active_installs, io.observed_at, current_timestamp "
                "FROM corpus.plugins p "
                "LEFT JOIN corpus.plugin_versions v ON v.version_id = p.current_stable_version_id "
                "LEFT JOIN corpus.install_observations io "
                "  ON io.slug = p.slug AND io.observed_at = (SELECT MAX(observed_at) FROM corpus.install_observations WHERE slug = p.slug) "
                "WHERE p.slug = ? "
                "ON CONFLICT (slug) DO UPDATE SET current_version_id = EXCLUDED.current_version_id, "
                "release_seq = EXCLUDED.release_seq, latest_installs = EXCLUDED.latest_installs, "
                "installs_observed_at = EXCLUDED.installs_observed_at, derived_at = EXCLUDED.derived_at",
                [slug],
            )

    # -- snapshot publish (verified copy + atomic pointer swap) ----------------
    def publish_snapshot(self, snapshots_dir: Path, snapshot_id: str) -> dict:
        """CHECKPOINT, copy to a temp name, verify read-only open + row counts,
        then atomically replace current.json. Readers never see a torn file."""
        snapshots_dir.mkdir(parents=True, exist_ok=True)
        self.conn.execute("CHECKPOINT")
        tmp_name = f".{snapshot_id}.tmp.duckdb"
        final_name = f"snapshot_{snapshot_id}.duckdb"
        # Windows-safe publish: export to a fresh file rather than copying a
        # live-open database (the reference's own format-upgrade mechanism).
        export_dir = snapshots_dir / f".{snapshot_id}.export"
        self.conn.execute(f"EXPORT DATABASE '{export_dir.as_posix()}' (FORMAT PARQUET)")
        probe_db = duckdb.connect(str(snapshots_dir / tmp_name))
        try:
            probe_db.execute(f"IMPORT DATABASE '{export_dir.as_posix()}'")
            probe_db.execute(SCHEMA_PATH.read_text(encoding='utf-8'))
        finally:
            probe_db.close()
        shutil.rmtree(export_dir, ignore_errors=True)
        # Verify: opens read-only and carries the expected core tables.
        probe = duckdb.connect(str(snapshots_dir / tmp_name), read_only=True)
        try:
            core = probe.execute(
                "SELECT count(*) FROM information_schema.tables WHERE table_schema IN "
                "('meta','corpus','graph','analysis','feedback','serving')"
            ).fetchone()[0]
            if int(core) < 20:
                raise RuntimeError(f"snapshot verification failed: only {core} core tables")
            probe.execute("SELECT count(*) FROM meta.batches")
        finally:
            probe.close()
        (snapshots_dir / tmp_name).rename(snapshots_dir / final_name)
        file_hash = sha256_file(snapshots_dir / final_name)
        merged = self.conn.execute(
            "SELECT max(merged_at) FROM meta.batches WHERE status = 'merged'"
        ).fetchone()[0]
        pointer = {
            "snapshot_id": snapshot_id,
            "file": final_name,
            "file_sha256": file_hash,
            "schema_version": SCHEMA_VERSION,
            "highest_merged_at": str(merged) if merged else None,
            "created_at": None,
        }
        pointer["created_at"] = self.conn.execute(
            "SELECT cast(current_timestamp AS VARCHAR)"
        ).fetchone()[0]
        tmp_ptr = snapshots_dir / ".current.json.tmp"
        tmp_ptr.write_text(json.dumps(pointer, indent=2), encoding="utf-8")
        tmp_ptr.replace(snapshots_dir / "current.json")
        return pointer

    # -- rebuild proof: replay compacted shards in batch order -----------------
    def rebuild_from_shards(self, shards_root: Path, manifests: Iterable[dict]) -> "MergeDaemon":
        """Build a fresh DB by replaying manifests whose shards are compacted
        (or any provided manifests) in order. Acceptance: serving queue must
        reproduce the live copy exactly (compared by callers/tests)."""
        rebuilt_path = Path(tempfile.mkdtemp(prefix="echograph_rebuild_")) / "rebuilt.duckdb"
        fresh = MergeDaemon(rebuilt_path)
        for manifest in sorted(manifests, key=lambda m: m.get("created_at", "")):
            fresh.merge_batch(manifest, shards_root)
        return fresh

    # -- MotherDuck attachment (analytics only; never a write-back path) -------
    def attach_cloud(self, intel_db: str = "md:echograph_intel") -> None:
        """Attach MotherDuck intel beside the local DB for dual-execution reads.

        Caller supplies credentials via environment (MOTHERDUCK_TOKEN); they
        never live in SQL files or the repo. Cloud tables are read here;
        replication TO cloud is one-way by batch watermark (replicate_to_cloud).
        """
        self.conn.execute(f"ATTACH '{intel_db}' AS intel_cloud (READ_ONLY)")


def open_snapshot(snapshots_dir: Path, *, readonly: bool = True) -> duckdb.DuckDBPyConnection:
    """Reader entry point: resolve current.json, verify hash, open read-only.

    Memory/spill discipline for ranking jobs lives at the caller:
    SET memory_limit / temp_directory before heavy queries.
    """
    pointer = json.loads((snapshots_dir / "current.json").read_text(encoding="utf-8"))
    path = snapshots_dir / pointer["file"]
    if sha256_file(path) != pointer["file_sha256"]:
        raise RuntimeError(f"snapshot {pointer['snapshot_id']} hash mismatch; refusing to open")
    return duckdb.connect(str(path), read_only=readonly)


# -- analysis.scores read-back (P1-10) ----------------------------------------
# analysis.scores (duckdb_schema.sql:125-130) is fingerprint-keyed with
# columns p_valid, p_in_scope, payout_prior, duplicate_risk, effort_hours,
# slot_cost, ev_per_slot and PK (fingerprint, model_version). MergeDaemon
# shards write it ("analysis.scores" in SHARD_TABLES) and refresh_serving_
# for_slugs LEFT JOINs it into serving.candidate_queue (duckdb_store.py:305-311),
# but no production code read it back into Cog5/Cog6 ordering: Cog5 candidate
# records carry no candidate_fingerprint (only path_id/vuln_class/auth/sink),
# cog5_agent/ranking.py consumes rank signals from annotations_json, and
# wp_audit_harness/pipeline.py never opens the local-first DB. These helpers
# are the read-back API; wiring them into Cog5 ranking needs a fingerprint
# join key on Cog5 records (owner: cog5_agent ranking work in flight), at
# which point a caller can pass load_scores(...) values as an annotation
# signal (e.g. annotations_json["duckdb_ev_per_slot"]) for ranking.py.
# Until that join key exists this is intentionally helper-only.

_SCORES_SQL_ALL = """
SELECT fingerprint, ev_per_slot, p_valid, model_version
FROM (
    SELECT fingerprint, ev_per_slot, p_valid, model_version,
           ROW_NUMBER() OVER (PARTITION BY fingerprint ORDER BY model_version DESC) AS rn
    FROM analysis.scores
) ranked
WHERE rn = 1
"""

_SCORES_SQL_FILTERED = """
SELECT fingerprint, ev_per_slot, p_valid, model_version
FROM (
    SELECT fingerprint, ev_per_slot, p_valid, model_version,
           ROW_NUMBER() OVER (PARTITION BY fingerprint ORDER BY model_version DESC) AS rn
    FROM analysis.scores
    WHERE fingerprint IN ({placeholders})
) ranked
WHERE rn = 1
"""


def _scores_from_rows(rows) -> dict[str, float]:
    out: dict[str, float] = {}
    for fingerprint, ev_per_slot, p_valid, _model_version in rows:
        # ev_per_slot is the serving-queue score; fall back to p_valid when a
        # model emitted probabilities but no EV, and skip fully-NULL rows.
        value = ev_per_slot if ev_per_slot is not None else p_valid
        if fingerprint is not None and value is not None:
            out[str(fingerprint)] = float(value)
    return out


def load_scores_from_connection(conn, fingerprints=None) -> dict[str, float]:
    """Read latest-model_version scores from an open DuckDB connection.

    Latest wins by model_version DESC (VARCHAR, so lexicographic --- callers
    should name versions so lexicographic order matches recency, e.g.
    zero-padded or dated versions). Returns {} when analysis.scores is
    absent. Score value is ev_per_slot, falling back to p_valid.
    """
    try:
        if fingerprints:
            wanted = [str(f) for f in fingerprints]
            out: dict[str, float] = {}
            # Placeholders only (values stay parameterized), chunked to
            # keep statement size bounded for large fingerprint sets.
            for start in range(0, len(wanted), 500):
                chunk = wanted[start:start + 500]
                sql = _SCORES_SQL_FILTERED.format(placeholders=", ".join("?" * len(chunk)))
                out.update(_scores_from_rows(conn.execute(sql, chunk).fetchall()))
            return out
        return _scores_from_rows(conn.execute(_SCORES_SQL_ALL).fetchall())
    except duckdb.Error:
        return {}  # missing table / unreadable DB shape: never break callers


def load_scores(db_path, fingerprints=None) -> dict[str, float]:
    """Read {fingerprint: score} from a local-first DuckDB file, read-only.

    Tolerant by contract: missing path, None, missing analysis.scores
    table, or an unreadable DB all return {} instead of raising, so
    Cog5/Cog6 ordering degrades to its existing signals when DuckDB is
    absent. Never creates or writes the DB (read_only=True).
    """
    if db_path is None:
        return {}
    path = Path(db_path)
    if not path.exists():
        return {}
    try:
        conn = duckdb.connect(str(path), read_only=True)
    except duckdb.Error:
        return {}
    try:
        return load_scores_from_connection(conn, fingerprints)
    finally:
        conn.close()


def export_feedback(conn: duckdb.DuckDBPyConnection, dest_dir: Path) -> dict:
    """Daily feedback export: the one irreplaceable input (see reference)."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    hashes: dict[str, str] = {}
    for table in ("labels", "submissions", "outcomes", "triage_events"):
        out = dest_dir / f"feedback_{table}.parquet"
        conn.execute(
            f"COPY (SELECT * FROM feedback.{table}) TO ? (FORMAT parquet, COMPRESSION zstd, COMPRESSION_LEVEL 3)",
            [str(out)],
        )
        hashes[table] = sha256_file(out)
    return hashes
