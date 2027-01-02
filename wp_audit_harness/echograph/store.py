"""SQLite store and migrations (EG-002)."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import (
    Hypothesis, evidence_identity, normalize_plugin_slug,
    occurrence_identity, plugin_identity, report_identity,
    source_version_identity)

MIGRATIONS_DIR = Path(__file__).parent / "migrations"


def connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


class MigrationChecksumError(RuntimeError):
    """An applied eg migration's checksum does not match its file."""


def _migration_checksum(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _ensure_ledger_columns(conn: sqlite3.Connection) -> None:
    cols = {row[1] for row in conn.execute("PRAGMA table_info(eg_schema_migration)")}
    if not cols:
        return
    if "checksum" not in cols:
        conn.execute("ALTER TABLE eg_schema_migration ADD COLUMN checksum TEXT")
    if "checksum_backfilled" not in cols:
        conn.execute("ALTER TABLE eg_schema_migration ADD COLUMN checksum_backfilled INTEGER NOT NULL DEFAULT 0")


def apply_migrations(conn: sqlite3.Connection) -> list[str]:
    applied = []
    conn.execute(
        "CREATE TABLE IF NOT EXISTS eg_schema_migration ("
        "migration_id TEXT PRIMARY KEY, applied_at TEXT NOT NULL, "
        "checksum TEXT, checksum_backfilled INTEGER NOT NULL DEFAULT 0)")
    _ensure_ledger_columns(conn)
    paths = sorted(MIGRATIONS_DIR.glob("*.sql"))
    checksums = {path.name: _migration_checksum(path) for path in paths}
    # S7: verify-before-apply. Every already-applied migration must match
    # its current file checksum BEFORE any new migration runs. Rows from
    # before checksums existed are honestly stamped checksum_backfilled=1
    # (recorded as-is, labeled backfilled — never silently "verified" as
    # if they had been checksummed at apply time). A mismatch is a hard
    # failure: no new migration is applied on top of a tampered history.
    for path in paths:
        row = conn.execute(
            "SELECT checksum, checksum_backfilled FROM eg_schema_migration "
            "WHERE migration_id = ?", (path.name,)).fetchone()
        if row is None:
            continue
        recorded = row[0]
        if recorded is None:
            conn.execute(
                "UPDATE eg_schema_migration SET checksum = ?, checksum_backfilled = 1 "
                "WHERE migration_id = ?", (checksums[path.name], path.name))
        elif str(recorded) != checksums[path.name]:
            conn.commit()
            raise MigrationChecksumError(
                f"eg migration {path.name} checksum mismatch: recorded {recorded} "
                f"!= current file {checksums[path.name]}; refusing to apply new migrations.")
    for path in paths:
        exists = conn.execute(
            "SELECT 1 FROM eg_schema_migration WHERE migration_id = ?",
            (path.name,)).fetchone()
        if exists:
            continue
        conn.executescript(path.read_text(encoding="utf-8"))
        conn.execute(
            "INSERT INTO eg_schema_migration(migration_id, applied_at, checksum, checksum_backfilled) "
            "VALUES (?, ?, ?, 0)", (path.name, _now(), checksums[path.name]))
        applied.append(path.name)
    conn.commit()
    return applied


def eg_tables(conn: sqlite3.Connection) -> list[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' "
        "AND name LIKE 'eg_%' ORDER BY name").fetchall()
    return [row[0] for row in rows]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def _work_id(work_key: str) -> str:
    return "W-" + hashlib.sha256(work_key.encode("utf-8")).hexdigest()[:24]


class LifecycleStore:
    """Canonical identity and lineage store behind subsystem adapters."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        apply_migrations(self.conn)

    def tables(self) -> list[str]:
        return eg_tables(self.conn)

    def record_source(self, record: dict[str, Any]) -> dict[str, Any]:
        slug = normalize_plugin_slug(record.get("slug", ""))
        version = str(record.get("version") or "unknown").strip()
        source_sha256 = str(record.get("sha256") or
                            record.get("archive_sha256") or "").lower()
        if not source_sha256:
            raise ValueError("a source hash is required to record a source")
        plugin_id = plugin_identity(slug)
        source_id = source_version_identity(slug, version, source_sha256)
        now = _now()
        metadata = {
            key: record.get(key) for key in (
                "active_installs", "last_updated", "rating", "num_ratings",
                "download_link", "filename") if key in record}
        current = self.conn.execute(
            "SELECT source_version_id FROM eg_source_version "
            "WHERE plugin_id = ? AND is_current = 1", (plugin_id,)
        ).fetchone()
        previous_id = current[0] if current else None
        changed = previous_id != source_id

        self.conn.execute(
            "INSERT INTO eg_plugin(plugin_id, normalized_slug, display_slug, "
            "created_at, updated_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(plugin_id) DO UPDATE SET "
            "display_slug = excluded.display_slug, updated_at = excluded.updated_at",
            (plugin_id, slug, str(record.get("slug") or slug), now, now))

        if changed:
            self.conn.execute(
                "UPDATE eg_source_version SET is_current = 0 "
                "WHERE plugin_id = ? AND is_current = 1", (plugin_id,))
            stale_count = 0
            if previous_id:
                previous_occurrences = self.conn.execute(
                    "SELECT occurrence_id, status FROM eg_candidate_occurrence "
                    "WHERE source_version_id = ? AND status <> 'stale'",
                    (previous_id,)).fetchall()
                cursor = self.conn.execute(
                    "UPDATE eg_candidate_occurrence SET status = 'stale', "
                    "updated_at = ? WHERE source_version_id = ? "
                    "AND status <> 'stale'", (now, previous_id))
                stale_count = cursor.rowcount
                for occurrence in previous_occurrences:
                    self._event(
                        "candidate_occurrence", occurrence[0],
                        "source_invalidated",
                        {"previous_status": occurrence[1], "status": "stale",
                         "new_source_version_id": source_id})
            self._event(
                "plugin", plugin_id, "source_changed",
                {"previous_source_version_id": previous_id,
                 "source_version_id": source_id,
                 "stale_occurrences": stale_count})

        self.conn.execute(
            "INSERT INTO eg_source_version(source_version_id, plugin_id, "
            "version, source_sha256, metadata_json, fetch_status, "
            "archive_filename, is_current, first_seen_at, last_seen_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?) "
            "ON CONFLICT(source_version_id) DO UPDATE SET "
            "metadata_json = excluded.metadata_json, "
            "fetch_status = excluded.fetch_status, "
            "archive_filename = excluded.archive_filename, is_current = 1, "
            "last_seen_at = excluded.last_seen_at",
            (source_id, plugin_id, version, source_sha256, _json(metadata),
             str(record.get("status") or "unknown"),
             record.get("filename"), now, now))

        requeue = False
        if changed:
            work_key = "scan:" + source_id
            cursor = self.conn.execute(
                "INSERT OR IGNORE INTO eg_work_item(work_id, work_key, "
                "plugin_id, source_version_id, work_type, status, reason, "
                "created_at, updated_at) VALUES (?, ?, ?, ?, 'scan_plugin', "
                "'queued', 'source_changed', ?, ?)",
                (_work_id(work_key), work_key, plugin_id, source_id, now, now))
            requeue = cursor.rowcount == 1
        self.record_fetch(record, plugin_id=plugin_id,
                          source_version_id=source_id, created_at=now)
        self.conn.commit()
        return {
            "plugin_id": plugin_id,
            "source_version_id": source_id,
            "previous_source_version_id": previous_id,
            "changed": changed,
            "requeue": requeue,
        }

    def record_fetch(self, record: dict[str, Any], plugin_id: str | None = None,
                     source_version_id: str | None = None,
                     created_at: str | None = None) -> str:
        slug = normalize_plugin_slug(record.get("slug", ""))
        plugin_id = plugin_id or plugin_identity(slug)
        now = created_at or _now()
        self.conn.execute(
            "INSERT INTO eg_plugin(plugin_id, normalized_slug, display_slug, "
            "created_at, updated_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(plugin_id) DO UPDATE SET "
            "display_slug = excluded.display_slug, updated_at = excluded.updated_at",
            (plugin_id, slug, str(record.get("slug") or slug), now, now))
        fetch_id = "F-" + uuid.uuid4().hex
        self.conn.execute(
            "INSERT INTO eg_corpus_fetch(fetch_id, plugin_id, "
            "source_version_id, metadata_json, fetch_status, error, "
            "created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (fetch_id, plugin_id, source_version_id,
             _json({key: record.get(key) for key in (
                 "version", "active_installs", "last_updated", "filename",
                 "sha256") if key in record}),
             str(record.get("status") or "unknown"),
             record.get("error"), created_at or _now()))
        return fetch_id

    def record_candidate(self, candidate: Hypothesis | dict[str, Any],
                         source_version_id: str | None = None) -> str:
        data = candidate.to_dict() if isinstance(candidate, Hypothesis) \
            else dict(candidate)
        slug = normalize_plugin_slug(data.get("plugin_slug", ""))
        data["plugin_slug"] = slug
        source_id = source_version_id or data.get("source_version_id")
        if not source_id:
            source_id = source_version_identity(
                slug, str(data.get("plugin_version") or "unknown"),
                str(data.get("source_sha256") or ""))
        candidate_key = str(data.get("canonical_key") or
                            data.get("candidate_id") or
                            data.get("hypothesis_id") or "")
        if not candidate_key:
            raise ValueError("candidate needs a canonical or stable identity")
        occurrence_id = occurrence_identity(source_id, candidate_key)
        root_cause_id = str(data.get("root_cause_id") or
                            "RC-" + hashlib.sha256(
                                candidate_key.encode("utf-8")
                            ).hexdigest()[:24])
        plugin_id = plugin_identity(slug)
        source_row = self.conn.execute(
            "SELECT plugin_id FROM eg_source_version "
            "WHERE source_version_id = ?", (source_id,)).fetchone()
        if not source_row or source_row[0] != plugin_id:
            raise ValueError("candidate source version does not match plugin")
        now = _now()
        self.conn.execute(
            "INSERT INTO eg_root_cause(root_cause_id, fingerprint, "
            "status, created_at, updated_at) VALUES (?, ?, 'unreviewed', ?, ?) "
            "ON CONFLICT(root_cause_id) DO NOTHING",
            (root_cause_id, candidate_key, now, now))
        self.conn.execute(
            "INSERT INTO eg_candidate_occurrence(occurrence_id, "
            "source_version_id, plugin_id, hypothesis_id, candidate_key, "
            "root_cause_id, status, candidate_json, first_seen_at, "
            "last_seen_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 'candidate', "
            "?, ?, ?, ?) ON CONFLICT(source_version_id, candidate_key) "
            "DO UPDATE SET last_seen_at = excluded.last_seen_at, "
            "updated_at = excluded.updated_at",
            (occurrence_id, source_id, plugin_id,
             data.get("hypothesis_id") or data.get("candidate_id"),
             candidate_key, root_cause_id, _json(data), now, now, now))
        row = self.conn.execute(
            "SELECT occurrence_id FROM eg_candidate_occurrence "
            "WHERE source_version_id = ? AND candidate_key = ?",
            (source_id, candidate_key)).fetchone()
        self.conn.commit()
        return row[0]

    def record_obligation(self, occurrence_id: str, code: str,
                          status: str = "pending",
                          evidence_ref: str | None = None) -> str:
        obligation_id = "OB-" + hashlib.sha256(
            (occurrence_id + "|" + code).encode("utf-8")).hexdigest()[:24]
        previous = self.conn.execute(
            "SELECT status, evidence_ref FROM eg_obligation_identity "
            "WHERE occurrence_id = ? AND code = ?",
            (occurrence_id, code)).fetchone()
        if previous and tuple(previous) == (status, evidence_ref):
            return obligation_id
        now = _now()
        self.conn.execute(
            "INSERT INTO eg_obligation_identity(obligation_id, "
            "occurrence_id, code, status, evidence_ref, created_at, "
            "updated_at) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(occurrence_id, code) DO UPDATE SET "
            "status = excluded.status, evidence_ref = excluded.evidence_ref, "
            "updated_at = excluded.updated_at",
            (obligation_id, occurrence_id, code, status, evidence_ref, now, now))
        self._event("obligation", obligation_id, "status_changed",
                    {"status": status, "evidence_ref": evidence_ref})
        self.conn.commit()
        return obligation_id

    def record_evidence(self, occurrence_id: str, evidence_ref: str,
                        payload: dict[str, Any] | None = None) -> str:
        evidence_id = evidence_identity(occurrence_id, evidence_ref)
        self.conn.execute(
            "INSERT INTO eg_evidence(evidence_id, occurrence_id, "
            "evidence_ref, evidence_json, created_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(evidence_id) DO NOTHING",
            (evidence_id, occurrence_id, evidence_ref,
             _json(payload or {}), _now()))
        self.conn.commit()
        return evidence_id

    def record_report(self, root_cause_id: str, report_key: str,
                      status: str = "draft",
                      payload: dict[str, Any] | None = None) -> str:
        report_id = report_identity(root_cause_id, report_key)
        report_json = _json(payload or {})
        previous = self.conn.execute(
            "SELECT status, report_json FROM eg_report WHERE report_id = ?",
            (report_id,)).fetchone()
        if previous and tuple(previous) == (status, report_json):
            return report_id
        now = _now()
        self.conn.execute(
            "INSERT INTO eg_report(report_id, root_cause_id, "
            "external_report_key, status, report_json, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(report_id) DO UPDATE "
            "SET status = excluded.status, report_json = excluded.report_json, "
            "updated_at = excluded.updated_at",
            (report_id, root_cause_id, report_key, status,
             report_json, now, now))
        self._event("report", report_id, "status_changed",
                    {"status": status})
        self.conn.commit()
        return report_id

    def record_program_decision(self, occurrence_id: str,
                                decision: dict[str, Any]) -> str:
        source = self.conn.execute(
            "SELECT source_version_id FROM eg_candidate_occurrence "
            "WHERE occurrence_id = ?", (occurrence_id,)).fetchone()
        if not source:
            raise ValueError("unknown candidate occurrence")
        policy_version = str(decision.get("policy_version") or "")
        route = str(decision.get("decision") or "")
        if not policy_version or not route:
            raise ValueError("Cog 2 decision needs route and policy_version")
        payload = _json(decision)
        key = occurrence_id + "|" + policy_version + "|" + payload
        decision_id = "PD-" + hashlib.sha256(
            key.encode("utf-8")).hexdigest()[:24]
        self.conn.execute(
            "INSERT OR IGNORE INTO eg_program_decision(decision_id, "
            "occurrence_id, source_version_id, policy_version, route, "
            "decision_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (decision_id, occurrence_id, source[0], policy_version, route,
             payload, _now()))
        self.conn.commit()
        return decision_id

    def record_queue_score(self, occurrence_id: str,
                           record: dict[str, Any]) -> str:
        model_version = str(record.get("model_version") or "unknown")
        payload = _json(record)
        input_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        score_id = "QS-" + hashlib.sha256(
            (occurrence_id + "|" + model_version + "|" + input_hash)
            .encode("utf-8")).hexdigest()[:24]
        self.conn.execute(
            "INSERT OR IGNORE INTO eg_queue_score(score_id, occurrence_id, "
            "model_version, input_hash, score, record_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (score_id, occurrence_id, model_version, input_hash,
             record.get("score"), payload, _now()))
        self.conn.commit()
        return score_id

    def record_duplicate_signal(self, occurrence_id: str,
                                signal_type: str, external_ref: str,
                                evidence: dict[str, Any] | None = None,
                                status: str = "unreviewed") -> str:
        allowed = {"advisory", "patched_changelog", "submitted", "rejected",
                   "shared_component", "clone", "merged_into"}
        if signal_type not in allowed:
            raise ValueError("unsupported duplicate signal type")
        if not isinstance(external_ref, str) or not external_ref.strip():
            raise ValueError("duplicate signal needs an external reference")
        signal_id = "DS-" + hashlib.sha256(
            (occurrence_id + "|" + signal_type + "|" + external_ref)
            .encode("utf-8")).hexdigest()[:24]
        evidence_json = _json(evidence or {})
        previous = self.conn.execute(
            "SELECT status, evidence_json FROM eg_duplicate_signal "
            "WHERE occurrence_id = ? AND signal_type = ? AND external_ref = ?",
            (occurrence_id, signal_type, external_ref)).fetchone()
        if previous and tuple(previous) == (status, evidence_json):
            return signal_id
        self.conn.execute(
            "INSERT INTO eg_duplicate_signal(signal_id, occurrence_id, "
            "signal_type, external_ref, status, evidence_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(occurrence_id, "
            "signal_type, external_ref) DO UPDATE SET status = excluded.status, "
            "evidence_json = excluded.evidence_json",
            (signal_id, occurrence_id, signal_type, external_ref, status,
             evidence_json, _now()))
        self._event("candidate_occurrence", occurrence_id,
                    "duplicate_signal", {"signal_type": signal_type,
                                         "external_ref": external_ref,
                                         "status": status})
        self.conn.commit()
        return signal_id

    def record_root_cause_link(self, left_root_cause_id: str,
                               right_root_cause_id: str, relation: str,
                               evidence: dict[str, Any],
                               status: str = "proposed") -> str:
        if left_root_cause_id == right_root_cause_id:
            raise ValueError("a root-cause link requires distinct identities")
        if status not in {"proposed", "accepted", "rejected"}:
            raise ValueError("root-cause link status must be reviewable")
        left, right = sorted((left_root_cause_id, right_root_cause_id))
        link_id = "LNK-" + hashlib.sha256(
            (left + "|" + right + "|" + relation).encode("utf-8")
        ).hexdigest()[:24]
        evidence_json = _json(evidence)
        self.conn.execute(
            "INSERT INTO eg_root_cause_link(link_id, left_root_cause_id, "
            "right_root_cause_id, relation, status, evidence_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(left_root_cause_id, "
            "right_root_cause_id, relation) DO UPDATE SET "
            "status = excluded.status, evidence_json = excluded.evidence_json",
            (link_id, left, right, relation, status, evidence_json, _now()))
        self.conn.commit()
        return link_id

    def review_root_cause_link(self, link_id: str, status: str,
                               reason: str, actor: str, merged: bool = False,
                               merge_evidence: dict[str, Any] | None = None) -> None:
        if status not in {"accepted", "rejected"}:
            raise ValueError("root-cause link review must accept or reject")
        if not reason.strip() or not actor.strip():
            raise ValueError("root-cause link review requires a reason and actor")
        row = self.conn.execute(
            "SELECT left_root_cause_id, right_root_cause_id, status, evidence_json "
            "FROM eg_root_cause_link WHERE link_id = ?", (link_id,)
        ).fetchone()
        if not row:
            raise ValueError("unknown root-cause link")
        if row[2] == status and not merged:
            return
        now = _now()
        existing_evidence = {}
        try:
            existing_evidence = json.loads(row[3]) if len(row) > 3 and row[3] else {}
        except (TypeError, ValueError):
            existing_evidence = {}
        if not isinstance(existing_evidence, dict):
            existing_evidence = {}
        payload = {"link_id": link_id,
                   "related_root_cause_id": row[1],
                   "status": status,
                   "merged": bool(merged),
                   **(dict(merge_evidence) if merge_evidence else {})}
        if status != "accepted":
            payload["merged"] = False
        merged_evidence = {**existing_evidence, **payload,
                           "review_required": False}
        self.conn.execute(
            "UPDATE eg_root_cause_link SET status = ?, evidence_json = ? "
            "WHERE link_id = ?",
            (status, _json(merged_evidence), link_id))
        action_id = "RA-" + uuid.uuid4().hex
        self.conn.execute(
            "INSERT INTO eg_review_action(action_id, root_cause_id, action, "
            "actor, reason, payload_json, created_at) "
            "VALUES (?, ?, 'review_group_link', ?, ?, ?, ?)",
            (action_id, row[0], actor, reason, _json(payload), now))
        self._event("root_cause_link", link_id, "reviewed",
                    {**payload, "reason": reason, "actor": actor})
        self.conn.commit()

    def record_variant_lead(self, source_occurrence_id: str,
                            record: dict[str, Any]) -> str:
        source = self.conn.execute(
            "SELECT plugin_id, source_version_id, status FROM eg_candidate_occurrence "
            "WHERE occurrence_id = ?", (source_occurrence_id,)).fetchone()
        if not source:
            raise ValueError("variant lead source occurrence is unknown")
        if source[2] == "stale":
            raise ValueError("variant lead cannot use a stale source occurrence")
        target_slug = normalize_plugin_slug(
            record.get("target_plugin_slug") or record.get("plugin") or "")
        target_version = str(record.get("target_plugin_version") or
                             record.get("plugin_version") or "unknown")
        target_plugin_id = plugin_identity(target_slug)
        if not record.get("candidate_id") and not record.get("variant_id"):
            raise ValueError("variant lead needs a stable identity")
        variant_id = str(record.get("variant_id") or record["candidate_id"])
        variant_json = dict(record)
        variant_json.update({
            "variant_id": variant_id,
            "source_occurrence_id": source_occurrence_id,
            "source_version_id": source[1],
            "target_plugin_id": target_plugin_id,
            "target_plugin_slug": target_slug,
            "target_plugin_version": target_version,
            "verified": False,
            "proof_level": "similarity_lead",
        })
        existing = self.conn.execute(
            "SELECT variant_json FROM eg_variant_lead WHERE variant_id = ?",
            (variant_id,)).fetchone()
        if existing and existing[0] == _json(variant_json):
            return variant_id
        now = _now()
        self.conn.execute(
            "INSERT INTO eg_plugin(plugin_id, normalized_slug, display_slug, "
            "created_at, updated_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(plugin_id) DO NOTHING",
            (target_plugin_id, target_slug, target_slug, now, now))
        self.conn.execute(
            "INSERT INTO eg_variant_lead(variant_id, source_occurrence_id, "
            "source_version_id, target_plugin_id, target_plugin_version, "
            "variant_json, status, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, 'candidate', ?, ?) "
            "ON CONFLICT(variant_id) DO UPDATE SET "
            "variant_json = excluded.variant_json, "
            "updated_at = excluded.updated_at",
            (variant_id, source_occurrence_id, source[1], target_plugin_id,
             target_version, _json(variant_json), now, now))
        self._event("variant_lead", variant_id, "candidate_ingested",
                    {"source_occurrence_id": source_occurrence_id,
                     "target_plugin_id": target_plugin_id,
                     "proof_level": "similarity_lead"})
        self.conn.commit()
        return variant_id

    def review_variant_lead(self, variant_id: str, decision: str,
                            reason: str, actor: str) -> str:
        if decision not in {"accepted", "rejected"}:
            raise ValueError("variant review must accept or reject")
        if not reason.strip() or not actor.strip():
            raise ValueError("variant review requires a reason and actor")
        row = self.conn.execute(
            "SELECT target_plugin_id, target_plugin_version, variant_json "
            "FROM eg_variant_lead WHERE variant_id = ?", (variant_id,)
        ).fetchone()
        if not row:
            raise ValueError("unknown variant lead")
        status = "rejected"
        work_id = None
        if decision == "accepted":
            source = self.conn.execute(
                "SELECT source_version_id FROM eg_source_version "
                "WHERE plugin_id = ? AND version = ? AND is_current = 1 "
                "ORDER BY last_seen_at DESC LIMIT 1",
                (row[0], row[1])).fetchone()
            if source:
                status = "approved_for_scan"
                work_key = "variant-scan:" + variant_id + ":" + source[0]
                now = _now()
                work_id = _work_id(work_key)
                self.conn.execute(
                    "INSERT OR IGNORE INTO eg_work_item(work_id, work_key, "
                    "plugin_id, source_version_id, work_type, status, reason, "
                    "created_at, updated_at) VALUES (?, ?, ?, ?, 'scan_variant', "
                    "'queued', 'human_approved_variant_lead', ?, ?)",
                    (work_id, work_key, row[0], source[0], now, now))
            else:
                status = "awaiting_source"
        now = _now()
        self.conn.execute(
            "UPDATE eg_variant_lead SET status = ?, review_reason = ?, "
            "reviewed_by = ?, updated_at = ? WHERE variant_id = ?",
            (status, reason, actor, now, variant_id))
        self._event("variant_lead", variant_id, "human_reviewed",
                    {"decision": decision, "status": status,
                     "reason": reason, "actor": actor,
                     "scan_work_id": work_id})
        self.conn.commit()
        return status

    def record_review_action(self, root_cause_id: str, action: str,
                             reason: str, actor: str,
                             assignee: str | None = None,
                             snooze_until: str | None = None) -> str:
        states = {"assign": "assigned", "snooze": "snoozed",
                  "reject": "rejected", "promote": "promoted"}
        if action not in states:
            raise ValueError("unsupported review action")
        if not reason.strip() or not actor.strip():
            raise ValueError("review action requires a reason and actor")
        if action == "assign" and not (assignee and assignee.strip()):
            raise ValueError("assign action requires an assignee")
        if action == "snooze":
            if not snooze_until:
                raise ValueError("snooze action requires an until timestamp")
            try:
                datetime.fromisoformat(snooze_until.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError("snooze_until must be ISO-8601") from exc
        action_id = "RA-" + uuid.uuid4().hex
        now = _now()
        current = self.conn.execute(
            "SELECT assignee, snooze_until FROM eg_review_queue "
            "WHERE root_cause_id = ?", (root_cause_id,)).fetchone()
        current_assignee = current[0] if current else None
        current_snooze = current[1] if current else None
        next_assignee = (assignee if action == "assign" else
                         current_assignee if action in ("snooze", "reject",
                                                        "promote") else None)
        next_snooze = (snooze_until if action == "snooze" else None)
        payload = {"assignee": next_assignee,
                   "snooze_until": next_snooze,
                   "previous_snooze_until": current_snooze}
        self.conn.execute(
            "INSERT INTO eg_review_queue(root_cause_id, state, assignee, "
            "snooze_until, reason, updated_at) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(root_cause_id) DO UPDATE SET state = excluded.state, "
            "assignee = excluded.assignee, snooze_until = excluded.snooze_until, "
            "reason = excluded.reason, updated_at = excluded.updated_at",
            (root_cause_id, states[action], next_assignee, next_snooze,
             reason, now))
        self.conn.execute(
            "INSERT INTO eg_review_action(action_id, root_cause_id, action, "
            "actor, reason, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (action_id, root_cause_id, action, actor, reason,
             _json(payload), now))
        self._event("root_cause", root_cause_id, "review_action",
                    {"action": action, "actor": actor, "reason": reason,
                     **payload})
        self.conn.commit()
        return action_id

    def record_group_action(self, root_cause_id: str,
                            related_root_cause_id: str,
                            reason: str, actor: str) -> str:
        if not reason.strip() or not actor.strip():
            raise ValueError("group action requires a reason and actor")
        action_id = "RA-" + uuid.uuid4().hex
        now = _now()
        payload = {"related_root_cause_id": related_root_cause_id,
                   "merged": False}
        self.conn.execute(
            "INSERT INTO eg_review_action(action_id, root_cause_id, action, "
            "actor, reason, payload_json, created_at) "
            "VALUES (?, ?, 'group', ?, ?, ?, ?)",
            (action_id, root_cause_id, actor, reason, _json(payload), now))
        self._event("root_cause", root_cause_id, "group_proposed",
                    {"related_root_cause_id": related_root_cause_id,
                     "reason": reason, "actor": actor})
        self.conn.commit()
        return action_id

    def record_report_selection(self, root_cause_id: str, plugin_id: str,
                                selection: str, reason: str,
                                actor: str) -> str:
        if selection not in {"selected", "hold", "not_selected"}:
            raise ValueError("unsupported per-plugin report selection")
        if not reason.strip() or not actor.strip():
            raise ValueError("report selection requires a reason and actor")
        selection_id = "RS-" + hashlib.sha256(
            (root_cause_id + "|" + plugin_id).encode("utf-8")
        ).hexdigest()[:24]
        previous = self.conn.execute(
            "SELECT selection, reason, actor FROM eg_report_selection "
            "WHERE root_cause_id = ? AND plugin_id = ?",
            (root_cause_id, plugin_id)).fetchone()
        if previous and tuple(previous) == (selection, reason, actor):
            return selection_id
        now = _now()
        self.conn.execute(
            "INSERT INTO eg_report_selection(selection_id, root_cause_id, "
            "plugin_id, selection, reason, actor, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(root_cause_id, "
            "plugin_id) DO UPDATE SET selection = excluded.selection, "
            "reason = excluded.reason, actor = excluded.actor, "
            "updated_at = excluded.updated_at",
            (selection_id, root_cause_id, plugin_id, selection, reason,
             actor, now, now))
        self._event("report_selection", selection_id, "selection_changed",
                    {"selection": selection, "reason": reason,
                     "actor": actor})
        self.conn.commit()
        return selection_id

    def record_receipt(self, receipt: dict[str, Any]) -> None:
        self.conn.execute(
            "INSERT INTO eg_adapter_receipt(receipt_id, adapter, "
            "adapter_version, input_hash, status, duration_ms, artifacts_json, "
            "errors_json, evidence_refs_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(receipt_id) DO NOTHING",
            (receipt["receipt_id"], receipt.get("adapter", "unknown"),
             receipt.get("adapter_version", "unknown"),
             receipt.get("input_hash", ""), receipt.get("status", "unknown"),
             int(receipt.get("duration_ms") or 0),
             _json(receipt.get("artifacts") or []),
             _json(receipt.get("errors") or []),
             _json(receipt.get("evidence_refs") or []),
             receipt.get("created_at") or _now()))
        self.conn.commit()

    def ingest_jsonl(self, path: str | Path,
                     source_version_id: str | None = None) -> list[str]:
        occurrences = []
        with Path(path).open(encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(
                        f"invalid JSONL at line {line_number}: {exc}") from exc
                occurrences.append(self.record_candidate(
                    record, source_version_id=source_version_id))
        return occurrences

    def occurrence_status(self, occurrence_id: str) -> str | None:
        row = self.conn.execute(
            "SELECT status FROM eg_candidate_occurrence "
            "WHERE occurrence_id = ?", (occurrence_id,)).fetchone()
        return row[0] if row else None

    def record_version_range(self, slug: str, introduced: str | None = None, fixed_in: str | None = None, source_ref: str | None = None) -> str:
        slug_norm = normalize_plugin_slug(slug)
        plugin_id = plugin_identity(slug_norm)
        range_id = "VR-" + hashlib.sha256(f"{plugin_id}|{introduced or ''}|{fixed_in or ''}".encode()).hexdigest()[:24]
        now = _now()
        self.conn.execute("INSERT INTO eg_plugin(plugin_id, normalized_slug, display_slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(plugin_id) DO NOTHING", (plugin_id, slug_norm, slug, now, now))
        self.conn.execute("INSERT INTO eg_version_range(range_id, plugin_id, normalized_slug, introduced, fixed_in, source_ref, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(plugin_id, introduced, fixed_in) DO UPDATE SET source_ref=excluded.source_ref, updated_at=excluded.updated_at", (range_id, plugin_id, slug_norm, introduced, fixed_in, source_ref, now, now))
        self.conn.commit()
        return range_id

    def range_for_slug(self, slug: str) -> list[dict[str, Any]]:
        try:
            slug_norm = normalize_plugin_slug(slug)
        except Exception:
            slug_norm = slug
        rows = self.conn.execute("SELECT range_id, plugin_id, normalized_slug, introduced, fixed_in, source_ref, created_at, updated_at FROM eg_version_range WHERE normalized_slug=? ORDER BY introduced, fixed_in", (slug_norm,)).fetchall()
        return [dict(r) for r in rows]
    def pending_work_count(self) -> int:
        return self.conn.execute(
            "SELECT COUNT(*) FROM eg_work_item WHERE status = 'queued'"
        ).fetchone()[0]

    def _event(self, entity_type: str, entity_id: str, event_type: str,
               payload: dict[str, Any]) -> None:
        self.conn.execute(
            "INSERT INTO eg_lifecycle_event(event_id, entity_type, entity_id, "
            "event_type, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("EV-" + uuid.uuid4().hex, entity_type, entity_id, event_type,
             _json(payload), _now()))
