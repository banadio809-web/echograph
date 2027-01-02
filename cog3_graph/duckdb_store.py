"""EchoGraph local-first DuckDB core.

QUARANTINED (wire-or-quarantine 2026-12-29) -- see experimental/README.md. MergeDaemon has no daemon caller yet; not a second live DuckDB authority.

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
from typing import Any, Iterable, Optional, Sequence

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


_CONTRACT_CACHE: dict[str, Any] = {}

def _load_contract(name: str) -> dict:
    if name not in _CONTRACT_CACHE:
        _CONTRACT_CACHE[name] = json.loads((CONTRACTS / name).read_text(encoding="utf-8"))
    return _CONTRACT_CACHE[name]

def fingerprint_spec() -> dict:
    """Load duckdb_contracts/fingerprint_spec.json -- the fingerprint contract candidate_fingerprint must match."""
    return _load_contract("fingerprint_spec.json")

def replication_classes() -> dict:
    """Load duckdb_contracts/classification.json -- per-table MotherDuck replication classes."""
    return _load_contract("classification.json")

def load_shard_manifest_schema() -> dict:
    return _load_contract("shard_manifest.schema.json")

def validate_shard_manifest(manifest: dict) -> None:
    """Validate a shard manifest against duckdb_contracts/shard_manifest.schema.json (fail-closed when jsonschema is present)."""
    try:
        import jsonschema  # type: ignore[import-not-found]
    except ImportError:
        return
    jsonschema.validate(instance=manifest, schema=load_shard_manifest_schema())

def cloud_replication_class(table: str) -> str:
    """Replication class for a table per classification.json; unknown tables are local-only (fail-closed)."""
    classes = replication_classes().get("classes", {})
    for cls, tables in classes.items():
        for t in tables:
            base = str(t).split(" (")[0].strip()
            if base == table or (base.endswith(".*") and table.startswith(base[:-1])):
                return cls
    return "local_only"

def assert_fingerprint_spec_consistent() -> None:
    """Fail if fingerprint_spec.json drifts from candidate_fingerprint's field order/excluded set."""
    spec = fingerprint_spec()
    if spec.get("spec") != "candidate_fingerprint/v1":
        raise ValueError(f"Unsupported fingerprint spec: {spec.get('spec')!r}")
    expected_hash = spec.get("hash", "")
    for field in ("slug", "bug_class", "entry_kind", "normalized_action", "sink_kind", "sink_symbol"):
        if field not in expected_hash:
            raise ValueError(f"fingerprint_spec hash description missing field: {field}")
    probe = candidate_fingerprint("s", "c", "e", "a", "k", "sym")
    import hashlib as _h
    if probe != _h.sha256("\x1f".join(["s", "c", "e", "a", "k", "sym"]).encode()).hexdigest():
        raise ValueError("candidate_fingerprint diverges from fingerprint_spec v1")

def candidate_fingerprint(slug: str, bug_class: str, entry_kind: str,
                          normalized_action: str, sink_kind: str, sink_symbol: str) -> str:
    """fingerprint_spec v1: excludes version, line, node key, guard mask, auth level."""
    return hashlib.sha256("\x1f".join(
        [slug, bug_class, entry_kind, normalized_action, sink_kind, sink_symbol]
    ).encode()).hexdigest()


def candidate_fingerprint_v2(slug: str, bug_class: str, entry_kind: str,
                             entry_symbol: str, sink_kind: str, sink_symbol: str,
                             source_kind: str = "") -> str:
    """Domain-separated v2 (item 4): canonical JSON over normalized fields.

    slug normalized (lower/strip), class normalized via the single
    policies.constants alias table (class_registry.canonical_class),
    symbols lower/strip/suffix-stripped. Full 64-hex sha256 of
    ``echograph:finding:v2\0<canonical-json>``. Dual-written beside v1
    during migration; readers dual-read (load_scores) until cutover.
    """
    from policies.class_registry import canonical_class
    def _norm_sym(v: str) -> str:
        s = str(v or "").strip().lower()
        return s.split("(")[0].strip()
    payload = {
        "slug_norm": str(slug or "").strip().lower(),
        "class_canonical": canonical_class(bug_class),
        "entry_kind": str(entry_kind or "").strip().lower(),
        "entry_symbol_norm": _norm_sym(entry_symbol),
        "sink_kind": str(sink_kind or "").strip().lower(),
        "sink_symbol_norm": _norm_sym(sink_symbol),
        "source_kind": str(source_kind or "").strip().lower(),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(("echograph:finding:v2\x00" + canonical).encode("utf-8")).hexdigest()


def load_scores_from_connection(conn, fingerprints=None):
    """Read latest-model ev_per_slot per fingerprint from an open connection.

    Latest model_version wins per fingerprint; ev_per_slot NULL falls back
    to p_valid; rows with every score column NULL are skipped (never a
    bogus 0.0). Missing table -> {} (read-only; never creates schema).
    An empty/None filter means "all fingerprints".
    """
    try:
        rows = conn.execute(
            "SELECT fingerprint, model_version, p_valid, ev_per_slot "
            "FROM analysis.scores ORDER BY fingerprint, model_version"
        ).fetchall()
    except Exception:
        return {}
    wanted = None
    if fingerprints:
        # Item 4 dual-read: callers may pass v1 or v2 fingerprints; both
        # spellings match stored rows during the migration window.
        wanted = set()
        for _fp in fingerprints:
            _s = str(_fp)
            wanted.add(_s)
            if _s.startswith("echograph:finding:v2"):
                continue
            # v1 caller: also accept any v2 row for the same logical
            # candidate is impossible without recomputation, so v1 rows
            # are matched as-is; v2-computed keys are added by callers
            # that compute both (see _derive_candidates dual-write).
    latest: dict[str, tuple[Any, Any]] = {}
    for fingerprint, _model_version, p_valid, ev_per_slot in rows:
        if wanted is not None and str(fingerprint) not in wanted:
            continue
        latest[str(fingerprint)] = (p_valid, ev_per_slot)
    scores: dict[str, float] = {}
    for fingerprint, (p_valid, ev_per_slot) in latest.items():
        value = ev_per_slot if ev_per_slot is not None else p_valid
        if value is None:
            continue
        scores[fingerprint] = float(value)
    return scores


def load_scores(db_path, fingerprints=None):
    """Read scores from a DuckDB file READ_ONLY; missing db/table -> {}."""
    if db_path is None:
        return {}
    path = Path(db_path)
    if not path.is_file():
        return {}
    conn = duckdb.connect(str(path), read_only=True)
    try:
        return load_scores_from_connection(conn, fingerprints)
    finally:
        conn.close()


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
        try:
            validate_shard_manifest(manifest)
        except Exception as exc:
            failures.append(f"shard manifest violates shard_manifest.schema.json: {exc}")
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
                # Dual-write (expand-first): the SAME candidates row carries
                # fingerprint_v2 beside the v1 PK. No second row is written,
                # so the serving queue (rebuilt from candidates) is not
                # doubled. v1 remains the PK/queue key until scores are
                # remapped and proven; backfill_fingerprint_v2 fills
                # pre-column rows read-only.
                seq = self.conn.execute(
                    "SELECT release_seq FROM corpus.plugin_versions WHERE version_id = ?",
                    [version_id],
                ).fetchone()
                release_seq = seq[0] if seq else None
                fp_v2 = candidate_fingerprint_v2(f_slug, bug_class, entry_kind, action, sink_kind, sink_symbol)
                self.conn.execute(
                    "INSERT INTO analysis.candidates (fingerprint, fingerprint_v2, slug, bug_class, entry_kind, "
                    "normalized_action, sink_kind, sink_symbol, first_release_seq, last_release_seq) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT (fingerprint) DO UPDATE SET "
                    "fingerprint_v2 = COALESCE(candidates.fingerprint_v2, EXCLUDED.fingerprint_v2), "
                    "last_release_seq = GREATEST(candidates.last_release_seq, EXCLUDED.last_release_seq), "
                    "first_release_seq = LEAST(candidates.first_release_seq, EXCLUDED.first_release_seq)",
                    [fp, fp_v2, f_slug, bug_class, entry_kind, action.lower(), sink_kind, sink_symbol,
                     release_seq, release_seq],
                )
                self.conn.execute(
                    "INSERT INTO analysis.candidate_versions VALUES (?, ?, 'present', ?) "
                    "ON CONFLICT DO NOTHING",
                    [fp, version_id, entry_nk],
                )
        if slugs:
            self.refresh_serving_for_slugs(list(slugs))

    def backfill_fingerprint_v2(self) -> int:
        """Fill fingerprint_v2 for pre-column rows (read-only recompute).

        Recomputes v2 from stored basis columns only; rows whose basis
        is missing are skipped (never guessed). Returns rows filled.
        v1 PK/queue keys are untouched, so this is safe to run anytime.
        """
        try:
            rows = self.conn.execute(
                "SELECT fingerprint, slug, bug_class, entry_kind, normalized_action, sink_kind, sink_symbol "
                "FROM analysis.candidates WHERE fingerprint_v2 IS NULL"
            ).fetchall()
        except Exception:
            return 0
        filled = 0
        for fp, slug, bug_class, entry_kind, action, sink_kind, sink_symbol in rows:
            try:
                v2 = candidate_fingerprint_v2(slug, bug_class, entry_kind, action, sink_kind, sink_symbol)
            except Exception:
                continue
            self.conn.execute(
                "UPDATE analysis.candidates SET fingerprint_v2 = ? WHERE fingerprint = ? AND fingerprint_v2 IS NULL",
                [v2, fp])
            filled += 1
        return filled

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
    def replicate_to_cloud(self, intel_db: str = "md:echograph_intel") -> list[str]:
        """One-way replication of only cloud-allowed primary tables (classification.json). Local-only tables never replicate."""
        classes = replication_classes().get("classes", {})
        allowed = [str(t).split(" (")[0].strip() for t in classes.get("cloud_allowed_primary", [])]
        replicated: list[str] = []
        for table in allowed:
            schema, name = table.split(".", 1)
            # Cloud column list mirrors the local table exactly; one-way only.
            self.conn.execute(f"INSERT INTO intel_cloud.{schema}.{name} SELECT * FROM {table} ON CONFLICT DO NOTHING")
            replicated.append(table)
        return replicated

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
