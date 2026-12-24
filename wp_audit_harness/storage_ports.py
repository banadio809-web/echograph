"""Shared storage ports and per-run storage context for audit execution."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from .storage_adr import (
    DEFAULT_WPHARNESS_HOME,
    BlobReceipt,
    BlobStore,
    ControlDB,
    WPHarnessLayout,
    derive_idempotency_key,
    init_wpharness_home,
    normalize_slug,
    uuidv7_str,
)


class ControlPort(Protocol):
    def register_artifact_identity(
        self, *, sha256_hex: str, size_bytes: int, media_type: str = "application/zip"
    ) -> bytes: ...

    def observe_artifact(
        self,
        *,
        artifact_id: bytes,
        slug: str,
        version: str,
        source: str = "local",
        upstream_last_updated: str | None = None,
    ) -> None: ...


class BlobPort(Protocol):
    def put_file(
        self,
        src_path: Path,
        *,
        media_type: str = "application/octet-stream",
        role: str = "artifact",
        compression: str = "none",
    ) -> BlobReceipt: ...

    def put_bytes(
        self,
        data: bytes,
        *,
        media_type: str = "application/octet-stream",
        role: str = "artifact",
        compression: str = "none",
    ) -> BlobReceipt: ...


class GraphShardPort(Protocol):
    """Writable graph facts scoped to one producer run."""

    db_path: Path
    run_id_str: str
    artifact_id: bytes
    created_at: str

    def open_writer(self) -> Any: ...

    def record_cog4_evidence(self, source_db: Path) -> dict[str, int]: ...

    def record_cog5_evidence(self, source_db: Path) -> dict[str, int]: ...

    def finalize(self, run_status: str) -> dict[str, Any]: ...

    def export_to(self, destination: Path) -> Path: ...


class CorpusPort(Protocol):
    """Dataset staging and single-writer corpus ingestion contract."""

    def stage_rows(self, dataset: str, rows: list[dict[str, Any]], *, producer_run_id: str) -> Any: ...


@dataclass
class SQLiteGraphShard:
    """Per-run Cog 3 graph database plus namespaced canonical audit evidence."""

    db_path: Path
    completed_dir: Path
    run_id: bytes
    artifact_id: bytes
    artifact_sha256: str
    artifact_size_bytes: int
    slug: str
    version: str
    created_at: str
    blobs: BlobStore
    control: ControlDB
    finalized_receipt: dict[str, Any] | None = None

    @property
    def run_id_str(self) -> str:
        return uuidv7_str(self.run_id)

    @property
    def run_context(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id_str,
            "artifact_id": self.artifact_id,
            "artifact_sha256": self.artifact_sha256,
            "artifact_size_bytes": self.artifact_size_bytes,
            "slug": self.slug,
            "version": self.version,
            "created_at": self.created_at,
        }

    def open_writer(self) -> Any:
        from cog3_graph.db import CodeGraphDB

        return CodeGraphDB(self.db_path, run_context=self.run_context)

    def record_cog4_evidence(self, source_db: Path) -> dict[str, int]:
        from cog3_graph.db import CodeGraphDB
        from .storage_adr import derive_finding_fingerprint, derive_finding_occurrence_id, domain_hash

        source = sqlite3.connect(f"file:{Path(source_db).resolve().as_posix()}?mode=ro", uri=True)
        source.row_factory = sqlite3.Row
        counts = {"findings": 0, "gate_decisions": 0, "receipts": 0}
        try:
            candidates = source.execute(
                "SELECT id, class_id, engine, canonical_file, line, source_node, intermediates, sink_node, "
                "snippet, context, hook, sig_hash, metadata_json, status FROM candidate_paths ORDER BY id"
            ).fetchall()
            receipts = source.execute(
                "SELECT seq, candidate_id, gate_id, reason_code, fp_sig_hash, evidence_json, "
                "evidence_hash, prev_hash, receipt_hash FROM receipts ORDER BY seq"
            ).fetchall()
        finally:
            source.close()

        occurrence_by_candidate: dict[str, bytes] = {}
        with CodeGraphDB(self.db_path) as graph:
            for candidate in candidates:
                candidate_id = str(candidate["id"])
                class_id = str(candidate["class_id"])
                source_node = str(candidate["source_node"])
                sink_node = str(candidate["sink_node"])
                intermediates = str(candidate["intermediates"] or "[]")
                fingerprint = derive_finding_fingerprint(
                    self.slug, class_id, sink_node, source_node, class_id, intermediates
                )
                occurrence_id = derive_finding_occurrence_id(fingerprint, self.artifact_id)
                occurrence_by_candidate[candidate_id] = occurrence_id
                evidence = {
                    "engine": str(candidate["engine"]),
                    "snippet": str(candidate["snippet"] or ""),
                    "context": str(candidate["context"] or ""),
                    "hook": str(candidate["hook"] or ""),
                    "signature_hash": str(candidate["sig_hash"] or ""),
                    "metadata": json.loads(candidate["metadata_json"] or "{}"),
                }
                graph.conn.execute(
                    "INSERT INTO finding_occurrences(occurrence_id, finding_fingerprint, run_id, candidate_id, "
                    "slug, version, vuln_class, source_node, sink_node, file_path, line, status, evidence_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT DO UPDATE SET status = excluded.status, "
                    "evidence_json = excluded.evidence_json",
                    (
                        occurrence_id, fingerprint, self.run_id_str, candidate_id, self.slug, self.version,
                        class_id, source_node, sink_node, str(candidate["canonical_file"]), int(candidate["line"] or 0),
                        str(candidate["status"]), json.dumps(evidence, sort_keys=True, separators=(",", ":")),
                    ),
                )
                counts["findings"] += 1

            for receipt in receipts:
                candidate_id = str(receipt["candidate_id"])
                occurrence_id = occurrence_by_candidate.get(candidate_id)
                if occurrence_id is None:
                    continue
                receipt_hash = str(receipt["receipt_hash"])
                decision_id = domain_hash(
                    "gate_decision_id", self.run_id, candidate_id, str(receipt["gate_id"]), receipt_hash
                )
                payload = {
                    "reason_code": str(receipt["reason_code"]),
                    "fp_sig_hash": str(receipt["fp_sig_hash"]),
                    "evidence": json.loads(receipt["evidence_json"] or "{}"),
                }
                graph.conn.execute(
                    "INSERT OR IGNORE INTO gate_decisions(decision_id, occurrence_id, candidate_id, gate_id, "
                    "verdict, reason_code, evidence_hash, prev_hash, receipt_hash, evidence_json, created_at) "
                    "VALUES (?, ?, ?, ?, 'KILLED', ?, ?, ?, ?, ?, ?)",
                    (
                        decision_id, occurrence_id, candidate_id, str(receipt["gate_id"]),
                        str(receipt["reason_code"]), str(receipt["evidence_hash"]), str(receipt["prev_hash"]),
                        receipt_hash, json.dumps(payload, sort_keys=True, separators=(",", ":")), self.created_at,
                    ),
                )
                receipt_id = domain_hash("audit_receipt_id", self.run_id, "cog4", int(receipt["seq"]), receipt_hash)
                graph.conn.execute(
                    "INSERT OR IGNORE INTO audit_receipts(receipt_id, producer, local_id, run_id, occurrence_id, "
                    "prev_hash, receipt_hash, payload_json, created_at) VALUES (?, 'cog4', ?, ?, ?, ?, ?, ?, ?)",
                    (
                        receipt_id, str(receipt["seq"]), self.run_id_str, occurrence_id,
                        str(receipt["prev_hash"]), receipt_hash,
                        json.dumps(payload, sort_keys=True, separators=(",", ":")), self.created_at,
                    ),
                )
                counts["gate_decisions"] += 1
                counts["receipts"] += 1
            graph.conn.commit()
            graph.rebuild_fts()
        return counts

    def record_cog5_evidence(self, source_db: Path) -> dict[str, int]:
        from cog3_graph.db import CodeGraphDB
        from .storage_adr import domain_hash

        source = sqlite3.connect(f"file:{Path(source_db).resolve().as_posix()}?mode=ro", uri=True)
        source.row_factory = sqlite3.Row
        try:
            candidates = source.execute(
                "SELECT path_id, status, annotations_json, source_hash FROM candidate_paths ORDER BY path_id"
            ).fetchall()
            receipts = source.execute(
                "SELECT receipt_id, path_id, verdict, disproof_check, source_hash, citation_json, rationale, "
                "prev_hash, receipt_hash, created_at FROM receipts ORDER BY receipt_id"
            ).fetchall()
            survivors = source.execute(
                "SELECT record_id, path_id, payload_json, created_at FROM survivors ORDER BY record_id"
            ).fetchall()
        finally:
            source.close()

        counts = {"receipts": 0, "state_accesses": 0, "survivors": 0}
        with CodeGraphDB(self.db_path) as graph:
            for candidate in candidates:
                occurrence = graph.conn.execute(
                    "SELECT occurrence_id, evidence_json FROM finding_occurrences WHERE run_id = ? AND candidate_id = ?",
                    (self.run_id_str, str(candidate["path_id"])),
                ).fetchone()
                if occurrence is None:
                    continue
                current = json.loads(occurrence["evidence_json"] or "{}")
                current["cog5_annotations"] = json.loads(candidate["annotations_json"] or "{}")
                graph.conn.execute(
                    "UPDATE finding_occurrences SET status = ?, evidence_json = ? WHERE occurrence_id = ?",
                    (
                        str(candidate["status"]),
                        json.dumps(current, sort_keys=True, separators=(",", ":")),
                        bytes(occurrence["occurrence_id"]),
                    ),
                )

            for receipt in receipts:
                occurrence = graph.conn.execute(
                    "SELECT occurrence_id FROM finding_occurrences WHERE run_id = ? AND candidate_id = ?",
                    (self.run_id_str, str(receipt["path_id"])),
                ).fetchone()
                if occurrence is None:
                    continue
                occurrence_id = bytes(occurrence["occurrence_id"])
                citation = json.loads(receipt["citation_json"] or "{}")
                payload = {
                    "verdict": str(receipt["verdict"]),
                    "disproof_check": str(receipt["disproof_check"]),
                    "source_hash": str(receipt["source_hash"]),
                    "citation": citation,
                    "rationale": str(receipt["rationale"]),
                }
                receipt_hash = str(receipt["receipt_hash"])
                receipt_id = domain_hash("audit_receipt_id", self.run_id, "cog5", str(receipt["receipt_id"]), receipt_hash)
                graph.conn.execute(
                    "INSERT OR IGNORE INTO audit_receipts(receipt_id, producer, local_id, run_id, occurrence_id, "
                    "prev_hash, receipt_hash, payload_json, created_at) VALUES (?, 'cog5', ?, ?, ?, ?, ?, ?, ?)",
                    (
                        receipt_id, str(receipt["receipt_id"]), self.run_id_str, occurrence_id,
                        str(receipt["prev_hash"]), receipt_hash,
                        json.dumps(payload, sort_keys=True, separators=(",", ":")), str(receipt["created_at"]),
                    ),
                )
                citations = citation if isinstance(citation, list) else [citation]
                for item in citations:
                    if not isinstance(item, dict) or not item.get("file"):
                        continue
                    file_path = str(item["file"])
                    line = int(item.get("line", 0) or 0)
                    access_id = domain_hash(
                        "state_access_id", self.run_id, str(receipt["path_id"]), file_path, line, receipt_hash
                    )
                    graph.conn.execute(
                        "INSERT OR IGNORE INTO state_accesses(access_id, occurrence_id, path_id, file_path, line, "
                        "access_type, source_hash, evidence_json) VALUES (?, ?, ?, ?, ?, 'citation_read', ?, ?)",
                        (
                            access_id, occurrence_id, str(receipt["path_id"]), file_path, line,
                            str(receipt["source_hash"]),
                            json.dumps(item, sort_keys=True, separators=(",", ":")),
                        ),
                    )
                    counts["state_accesses"] += 1
                counts["receipts"] += 1

            for survivor in survivors:
                occurrence = graph.conn.execute(
                    "SELECT occurrence_id, evidence_json FROM finding_occurrences WHERE run_id = ? AND candidate_id = ?",
                    (self.run_id_str, str(survivor["path_id"])),
                ).fetchone()
                if occurrence is None:
                    continue
                current = json.loads(occurrence["evidence_json"] or "{}")
                current["survivor"] = json.loads(survivor["payload_json"] or "{}")
                graph.conn.execute(
                    "UPDATE finding_occurrences SET status = 'SURVIVOR', evidence_json = ? WHERE occurrence_id = ?",
                    (json.dumps(current, sort_keys=True, separators=(",", ":")), bytes(occurrence["occurrence_id"])),
                )
                counts["survivors"] += 1
            graph.conn.commit()
            graph.rebuild_fts()
        return counts

    def finalize(self, run_status: str) -> dict[str, Any]:
        from cog3_graph.db import CodeGraphDB
        from .storage_adr import finalize_graph_shard

        with CodeGraphDB(self.db_path) as graph:
            graph.set_run_status(self.run_id_str, run_status)
            graph.rebuild_fts()
        self.finalized_receipt = finalize_graph_shard(
            self.db_path,
            self.completed_dir,
            run_id_str=self.run_id_str,
            blob_store=self.blobs,
            control_db=self.control,
            run_id_bytes=self.run_id,
            compress=True,
            artifact_id=self.artifact_id,
            artifact_sha256=self.artifact_sha256,
            artifact_size_bytes=self.artifact_size_bytes,
            slug=self.slug,
            version=self.version,
            run_status=run_status,
        )
        return self.finalized_receipt

    def export_to(self, destination: Path) -> Path:
        import os

        source = Path(
            (self.finalized_receipt or {}).get("clean_path", self.db_path)
        )
        destination = Path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        temp_destination = destination.with_name(f".{destination.name}.{uuidv7_str()}.tmp")
        source_conn = sqlite3.connect(f"file:{source.resolve().as_posix()}?mode=ro", uri=True)
        target_conn = sqlite3.connect(str(temp_destination))
        try:
            source_conn.backup(target_conn)
        finally:
            target_conn.close()
            source_conn.close()
        os.replace(temp_destination, destination)
        return destination


def resolve_wpharness_home(home: Path | str | None = None) -> Path:
    """Resolve explicit home, environment override, then the ADR default."""
    configured = home if home is not None else os.environ.get("WPHARNESS_HOME")
    candidate = Path(configured) if configured is not None else DEFAULT_WPHARNESS_HOME
    return candidate.expanduser().resolve()


@dataclass
class StorageContext:
    """Shared control and blob ports for one audit run."""

    layout: WPHarnessLayout
    control: ControlDB
    blobs: BlobStore
    artifact_id: bytes | None = None
    artifact_sha256: str | None = None
    artifact_size_bytes: int | None = None
    run_id: bytes | None = None
    job_id: bytes | None = None
    worker_id: str | None = None
    source_kind: str | None = None
    source_blob_sha256: str | None = None
    active_stage: str | None = None
    graph_shard: SQLiteGraphShard | None = None
    graph_receipt: dict[str, Any] | None = None
    _started_job: bool = False
    _closed: bool = False
    _stage_lock: threading.RLock = field(default_factory=threading.RLock, repr=False)

    @classmethod
    def open(cls, home: Path | str | None = None) -> StorageContext:
        layout = init_wpharness_home(resolve_wpharness_home(home))
        control = ControlDB(layout.control_db)
        try:
            from .registry import RegistryStore

            RegistryStore.import_legacy_home(control, layout.home)
        except BaseException:
            control.close()
            raise
        return cls(layout=layout, control=control, blobs=BlobStore(layout.blob_root))

    def close(self) -> None:
        if not self._closed:
            self.control.close()
            self._closed = True

    def __enter__(self) -> StorageContext:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def store_source(self, source_path: Path | str) -> tuple[bytes, str, int, str]:
        """Persist an archive or a content-addressed source-tree snapshot."""
        path = Path(source_path).resolve(strict=True)
        receipts: list[tuple[BlobReceipt, str]] = []
        if path.is_file():
            receipt = self.blobs.put_file(path, media_type="application/zip", role="source_archive")
            sha256_hex = receipt.sha256
            size_bytes = receipt.size_bytes
            source_kind = "zip"
            self.source_blob_sha256 = receipt.sha256
            receipts.append((receipt, "source_archive"))
        elif path.is_dir():
            tree_digest = hashlib.sha256()
            file_records: list[dict[str, Any]] = []
            size_bytes = 0
            for item in sorted(path.rglob("*"), key=lambda entry: entry.relative_to(path).as_posix()):
                if item.is_symlink():
                    raise ValueError(f"Symlink rejected while snapshotting source tree: {item}")
                if not item.is_file():
                    continue
                relative = item.relative_to(path).as_posix()
                relative_bytes = relative.encode("utf-8")
                file_size = item.stat().st_size
                file_receipt = self.blobs.put_file(item, role="source_file")
                if file_receipt.size_bytes != file_size:
                    raise RuntimeError(f"Source changed while snapshotting: {item}")
                tree_digest.update(len(relative_bytes).to_bytes(8, "big"))
                tree_digest.update(relative_bytes)
                tree_digest.update(file_size.to_bytes(8, "big"))
                file_digest = hashlib.sha256()
                with item.open("rb") as handle:
                    for chunk in iter(lambda: handle.read(65_536), b""):
                        file_digest.update(chunk)
                        tree_digest.update(chunk)
                if file_digest.hexdigest() != file_receipt.sha256:
                    raise RuntimeError(f"Source changed while snapshotting: {item}")
                file_records.append(
                    {"path": relative, "sha256": file_receipt.sha256, "size_bytes": file_size}
                )
                size_bytes += file_size
                receipts.append((file_receipt, "source_file"))

            sha256_hex = tree_digest.hexdigest()
            manifest = json.dumps(
                {"schema_version": 1, "tree_sha256": sha256_hex, "files": file_records},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            manifest_receipt = self.blobs.put_bytes(
                manifest,
                media_type="application/vnd.wp-audit-harness.source-manifest+json",
                role="source_snapshot",
            )
            self.source_blob_sha256 = manifest_receipt.sha256
            receipts.append((manifest_receipt, "source_snapshot"))
            source_kind = "source_tree"
        else:
            raise ValueError(f"Source artifact is neither a file nor a directory: {path}")

        self.artifact_sha256 = sha256_hex
        self.artifact_size_bytes = size_bytes
        self.source_kind = source_kind
        self.artifact_id = self.control.register_artifact_identity(
            sha256_hex=sha256_hex,
            size_bytes=size_bytes,
            media_type="application/zip" if source_kind == "zip" else "application/vnd.wp-audit-harness.source-tree",
        )
        owner_id = self.artifact_id.hex()
        for receipt, role in receipts:
            if receipt.role != role:
                receipt = BlobReceipt(
                    sha256=receipt.sha256,
                    size_bytes=receipt.size_bytes,
                    media_type=receipt.media_type,
                    compression=receipt.compression,
                    storage_key=receipt.storage_key,
                    role=role,
                    verified=receipt.verified,
                    created_at_us=receipt.created_at_us,
                )
            self.control.register_blob(receipt, owner_type="artifact", owner_id=owner_id)
        return self.artifact_id, sha256_hex, size_bytes, source_kind

    def begin_run(
        self,
        *,
        source_path: Path | str,
        slug: str,
        version: str,
        config_hash: str,
        harness_version: str = "1.0.0",
        profile: str = "default",
        ruleset_version: str = "v1",
        graph_schema_version: str = "2",
        job_payload: dict[str, Any] | None = None,
    ) -> bytes:
        artifact_id, _, _, _ = self.store_source(source_path)
        idempotency_key = derive_idempotency_key(
            "audit",
            artifact_id,
            profile,
            harness_version,
            ruleset_version,
            graph_schema_version,
            config_hash,
        )
        self.job_id = self.control.create_job(
            "audit",
            artifact_id=artifact_id,
            idempotency_key=idempotency_key,
            payload=job_payload or {},
        )
        self.worker_id = f"wpharness:{os.getpid()}:{self.job_id.hex()}"
        if not self.control.start_job(self.job_id, self.worker_id):
            raise RuntimeError("An equivalent audit job already has an active lease.")
        self._started_job = True
        self.run_id = self.control.create_audit_run(
            artifact_id=artifact_id,
            slug=slug,
            version=version,
            harness_version=harness_version,
            config_hash=config_hash,
            profile=profile,
            ruleset_version=ruleset_version,
            graph_schema_version=graph_schema_version,
            idempotency_key=idempotency_key,
        )
        self.control.record_audit_run_event(
            self.run_id,
            stage=None,
            status="running",
            payload={"artifact_id": artifact_id.hex(), "job_id": uuidv7_str(self.job_id)},
        )
        return self.run_id

    def record_intake(
        self,
        *,
        slug: str,
        version: str,
        sha256_hex: str,
        source: str,
        upstream_last_updated: str | None = None,
    ) -> None:
        if self.artifact_id is None or self.artifact_sha256 is None:
            raise RuntimeError("Source identity must be prepared before recording intake.")
        if sha256_hex.lower() != self.artifact_sha256.lower():
            raise RuntimeError("Cog 1 source checksum does not match the pre-run artifact snapshot.")
        norm_slug = normalize_slug(slug)
        self.control.observe_artifact(
            artifact_id=self.artifact_id,
            slug=norm_slug,
            version=version,
            source=source,
            upstream_last_updated=upstream_last_updated,
        )
        artifact_id_hex = self.artifact_id.hex()
        self.control.append_outbox(
            aggregate_type="artifact",
            aggregate_id=artifact_id_hex,
            event_type="artifact.observed",
            payload={"slug": norm_slug, "version": version, "sha256": sha256_hex},
            idempotency_key=f"artifact:{artifact_id_hex}:observed:{norm_slug}:{version}",
        )
        if self.run_id is not None:
            self.control.update_audit_run_identity(self.run_id, slug=norm_slug, version=version)
            self.control.record_audit_run_event(
                self.run_id,
                stage="cog1",
                status="artifact_observed",
                payload={"slug": norm_slug, "version": version, "sha256": sha256_hex},
            )

    def record_stage(self, stage: str, status: str, payload: dict[str, Any] | None = None) -> None:
        if self.run_id is None:
            return
        with self._stage_lock:
            if status == "running":
                self.active_stage = stage
            self.control.record_audit_run_event(
                self.run_id,
                stage=stage,
                status=status,
                payload=payload,
            )
            if status != "running" and self.active_stage == stage:
                self.active_stage = None

    def graph_for_run(self) -> SQLiteGraphShard:
        if self.graph_shard is not None:
            return self.graph_shard
        if any(value is None for value in (self.run_id, self.artifact_id, self.artifact_sha256, self.artifact_size_bytes)):
            raise RuntimeError("An audit run and source artifact are required before opening a graph shard.")
        run = self.control.get_audit_run(self.run_id)
        if run is None:
            raise RuntimeError("Canonical audit-run record is missing for graph shard creation.")
        created_at = datetime.fromtimestamp(
            int(run["created_at"]) / 1_000_000, timezone.utc
        ).isoformat(timespec="microseconds").replace("+00:00", "Z")
        run_id_str = uuidv7_str(self.run_id)
        active_dir = self.layout.shards_active / run_id_str / uuidv7_str()
        active_dir.mkdir(parents=True, exist_ok=True)
        self.graph_shard = SQLiteGraphShard(
            db_path=active_dir / "graph.sqlite3",
            completed_dir=self.layout.shards_completed,
            run_id=self.run_id,
            artifact_id=self.artifact_id,
            artifact_sha256=self.artifact_sha256,
            artifact_size_bytes=self.artifact_size_bytes,
            slug=str(run["slug"]),
            version=str(run["version"]),
            created_at=created_at,
            blobs=self.blobs,
            control=self.control,
        )
        return self.graph_shard

    def finalize_graph(self, run_status: str) -> dict[str, Any] | None:
        if self.graph_shard is None:
            return None
        self.graph_receipt = self.graph_shard.finalize(run_status)
        return self.graph_receipt

    def finish_run(self, status: str) -> None:
        if self.run_id is None:
            return
        shard_sha256 = str(self.graph_receipt.get("stored_sha256")) if self.graph_receipt else None
        self.control.finish_audit_run(self.run_id, status=status, shard_blob_sha256=shard_sha256)
        if self.job_id is not None and self.worker_id is not None and self._started_job:
            self.control.complete_job(self.job_id, self.worker_id)
            self._started_job = False

    def fail_run(self, error: BaseException) -> None:
        if self.run_id is not None:
            if self.active_stage:
                self.record_stage(self.active_stage, "failed", {"error": str(error)[:500]})
            self.control.finish_audit_run(self.run_id, status="failed")
        if self.job_id is not None and self.worker_id is not None and self._started_job:
            self.control.fail_job(self.job_id, self.worker_id, str(error))
            self._started_job = False