"""SQLite Code Graph database layer for Cog 3."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections import deque
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote

GENESIS_HASH = "0" * 64
SCHEMA_PATH = Path(__file__).with_name("schema.sql")


def compute_evidence_hash(
    path_id: int,
    gate_id: str,
    verdict: str,
    reason: str,
    prev_hash: str,
) -> str:
    """Compute SHA-256 link for the append-only receipts chain."""
    payload = f"{path_id}|{gate_id}|{verdict}|{reason}|{prev_hash}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class CodeGraphDB:
    """Thin, deterministic SQLite wrapper implementing the Cog 3 schema."""

    def __init__(
        self,
        db_path: str | Path,
        readonly: bool = False,
        run_context: dict[str, Any] | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.readonly = readonly
        self.run_context = run_context
        if readonly:
            uri = f"file:{quote(str(self.db_path.resolve()))}?mode=ro"
            self.conn = sqlite3.connect(uri, uri=True)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA foreign_keys = ON;")
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self.conn = sqlite3.connect(str(self.db_path))
            self.conn.row_factory = sqlite3.Row
            self.init_schema()
            if run_context is not None:
                self.record_run_manifest(run_context)

    @classmethod
    def open_readonly(cls, db_path: str | Path) -> "CodeGraphDB":
        """Open code_graph.db in strict read-only URI mode (Cog 5 contract)."""
        return cls(db_path, readonly=True)

    def init_schema(self) -> None:
        """Apply schema.sql and enforce WAL + foreign_keys pragmas."""
        if self.readonly:
            raise PermissionError("Cannot initialize schema on a read-only database.")
        ddl = SCHEMA_PATH.read_text(encoding="utf-8")
        self.conn.executescript(ddl)
        for table, columns in {
            "files": {"stable_id": "BLOB", "artifact_id": "BLOB"},
            "symbols": {"stable_id": "BLOB", "artifact_id": "BLOB"},
            "entry_points": {"stable_id": "BLOB", "artifact_id": "BLOB"},
        }.items():
            existing = {str(row[1]) for row in self.conn.execute(f"PRAGMA table_info({table})")}
            for name, column_type in columns.items():
                if name not in existing:
                    self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {column_type}")
        self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_files_stable_id "
            "ON files(stable_id) WHERE stable_id IS NOT NULL"
        )
        self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_symbols_stable_id "
            "ON symbols(stable_id) WHERE stable_id IS NOT NULL"
        )
        self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_entry_points_stable_id "
            "ON entry_points(stable_id) WHERE stable_id IS NOT NULL"
        )
        self.conn.execute("PRAGMA foreign_keys = ON;")
        self.conn.execute("PRAGMA journal_mode = WAL;")
        self.conn.execute("PRAGMA synchronous = NORMAL;")
        self.conn.execute("PRAGMA temp_store = MEMORY;")
        self.conn.execute("PRAGMA cache_size = -64000;")
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def record_run_manifest(self, context: dict[str, Any]) -> None:
        manifest = {
            "schema_version": 2,
            "run_id": context["run_id"],
            "artifact_id": bytes(context["artifact_id"]).hex(),
            "artifact_sha256": str(context["artifact_sha256"]),
            "artifact_size_bytes": int(context["artifact_size_bytes"]),
            "slug": str(context["slug"]),
            "version": str(context["version"]),
            "created_at": str(context["created_at"]),
        }
        self.conn.execute(
            "INSERT INTO graph_runs(run_id, artifact_id, artifact_sha256, artifact_size_bytes, "
            "slug, version, status, created_at, manifest_json) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?) "
            "ON CONFLICT(run_id) DO UPDATE SET artifact_id = excluded.artifact_id, "
            "artifact_sha256 = excluded.artifact_sha256, artifact_size_bytes = excluded.artifact_size_bytes, "
            "slug = excluded.slug, version = excluded.version, status = 'active', manifest_json = excluded.manifest_json",
            (
                manifest["run_id"],
                context["artifact_id"],
                manifest["artifact_sha256"],
                manifest["artifact_size_bytes"],
                manifest["slug"],
                manifest["version"],
                manifest["created_at"],
                json.dumps(manifest, sort_keys=True, separators=(",", ":")),
            ),
        )

    def set_run_status(self, run_id: str, status: str) -> None:
        self.conn.execute("UPDATE graph_runs SET status = ? WHERE run_id = ?", (status, run_id))

    def sync_stable_entity_ids(self, run_id: str, artifact_id: bytes) -> dict[str, int]:
        from wp_audit_harness.storage_adr import (
            derive_entrypoint_id,
            derive_file_id,
            derive_symbol_id,
            domain_hash,
        )

        counts = {"files": 0, "symbols": 0, "entry_points": 0}
        files = self.conn.execute("SELECT id, path, content_hash FROM files ORDER BY path").fetchall()
        for row in files:
            stable_id = derive_file_id(artifact_id, str(row["path"]), str(row["content_hash"]))
            self.conn.execute(
                "UPDATE files SET stable_id = ?, artifact_id = ? WHERE id = ?",
                (stable_id, artifact_id, int(row["id"])),
            )
            self._record_provenance(
                "file", stable_id, run_id, artifact_id, str(row["content_hash"]), str(row["path"]), {}
            )
            counts["files"] += 1

        symbols = self.conn.execute(
            "SELECT s.id, s.file_id, s.fqname, s.type, s.start_line, f.path, f.content_hash "
            "FROM symbols s JOIN files f ON f.id = s.file_id ORDER BY f.path, s.fqname, s.start_line"
        ).fetchall()
        for row in symbols:
            stable_id = derive_symbol_id(
                artifact_id,
                str(row["type"]),
                str(row["fqname"]),
                f"{row['path']}:{int(row['start_line'])}",
            )
            self.conn.execute(
                "UPDATE symbols SET stable_id = ?, artifact_id = ? WHERE id = ?",
                (stable_id, artifact_id, int(row["id"])),
            )
            self._record_provenance(
                "symbol", stable_id, run_id, artifact_id, str(row["content_hash"]), str(row["path"]),
                {"fqname": str(row["fqname"]), "line": int(row["start_line"])},
            )
            counts["symbols"] += 1

        entries = self.conn.execute(
            "SELECT e.id, e.hook_type, e.hook_name, e.callback_symbol_id, e.auth_context, "
            "e.source_hash, s.stable_id AS callback_stable_id FROM entry_points e "
            "LEFT JOIN symbols s ON s.id = e.callback_symbol_id ORDER BY e.hook_type, e.hook_name, e.id"
        ).fetchall()
        # Two rows for the same hook+callback but different source_hashes derive
        # the same stable_id (source_hash is excluded from derive_entrypoint_id),
        # violating idx_entry_points_stable_id. Collapse them first (report §5.3
        # robustness): keep the first row, remap its call edges, drop the rest.
        seen_stable: dict[bytes, int] = {}
        deduped = []
        for row in entries:
            if row["callback_stable_id"] is not None:
                _sid = derive_entrypoint_id(
                    artifact_id, str(row["hook_type"]), str(row["hook_name"]),
                    bytes(row["callback_stable_id"]),
                )
            else:
                _sid = domain_hash(
                    "entrypoint_id", artifact_id, str(row["hook_type"]),
                    str(row["hook_name"]), str(row["source_hash"]),
                )
            if _sid in seen_stable:
                keep_id = seen_stable[_sid]
                # Remap any child rows that reference the duplicate before deleting it
                # (entry_point_calls does not exist in this schema; do so generically).
                for _child in self.conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%entry_point%' AND name != 'entry_points'"
                ).fetchall():
                    _cols = [c["name"] for c in self.conn.execute(f"PRAGMA table_info({_child['name']})").fetchall()]
                    if "entry_point_id" in _cols:
                        self.conn.execute(
                            f"UPDATE {_child['name']} SET entry_point_id = ? WHERE entry_point_id = ?",
                            (keep_id, int(row["id"])),
                        )
                self.conn.execute("DELETE FROM entry_points WHERE id = ?", (int(row["id"]),))
            else:
                seen_stable[_sid] = int(row["id"])
                deduped.append(row)
        entries = deduped
        for row in entries:
            if row["callback_stable_id"] is not None:
                stable_id = derive_entrypoint_id(
                    artifact_id,
                    str(row["hook_type"]),
                    str(row["hook_name"]),
                    bytes(row["callback_stable_id"]),
                )
            else:
                stable_id = domain_hash(
                    "entrypoint_id", artifact_id, str(row["hook_type"]), str(row["hook_name"]), str(row["source_hash"])
                )
            self.conn.execute(
                "UPDATE entry_points SET stable_id = ?, artifact_id = ? WHERE id = ?",
                (stable_id, artifact_id, int(row["id"])),
            )
            self._record_provenance(
                "entry_point", stable_id, run_id, artifact_id, str(row["source_hash"]), "",
                {"hook_type": str(row["hook_type"]), "hook_name": str(row["hook_name"]), "auth_context": str(row["auth_context"])},
            )
            counts["entry_points"] += 1
        self.conn.commit()
        return counts

    def _record_provenance(
        self,
        entity_type: str,
        entity_id: bytes,
        run_id: str,
        artifact_id: bytes,
        source_hash: str,
        source_path: str,
        metadata: dict[str, Any],
    ) -> None:
        self.conn.execute(
            "INSERT INTO graph_provenance(entity_type, entity_id, run_id, artifact_id, source_hash, source_path, metadata_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(entity_type, entity_id) DO UPDATE SET "
            "run_id = excluded.run_id, artifact_id = excluded.artifact_id, source_hash = excluded.source_hash, "
            "source_path = excluded.source_path, metadata_json = excluded.metadata_json",
            (
                entity_type,
                entity_id,
                run_id,
                artifact_id,
                source_hash,
                source_path,
                json.dumps(metadata, sort_keys=True, separators=(",", ":")),
            ),
        )

    def rebuild_fts(self) -> int:
        if self.readonly:
            raise PermissionError("Cannot rebuild FTS on a read-only database.")
        self.conn.execute("DELETE FROM graph_fts")
        rows: list[tuple[str, str, str]] = []
        rows.extend(
            (bytes(row["stable_id"]).hex(), "symbol", f"{row['fqname']} {row['type']} {row['role_tag']}")
            for row in self.conn.execute(
                "SELECT stable_id, fqname, type, role_tag FROM symbols WHERE stable_id IS NOT NULL"
            )
        )
        rows.extend(
            (bytes(row["stable_id"]).hex(), "file", str(row["path"]))
            for row in self.conn.execute("SELECT stable_id, path FROM files WHERE stable_id IS NOT NULL")
        )
        rows.extend(
            (bytes(row["occurrence_id"]).hex(), "finding", f"{row['vuln_class']} {row['sink_node']} {row['file_path']}")
            for row in self.conn.execute(
                "SELECT occurrence_id, vuln_class, sink_node, file_path FROM finding_occurrences"
            )
        )
        self.conn.executemany(
            "INSERT INTO graph_fts(entity_id, entity_type, content) VALUES (?, ?, ?)", rows
        )
        self.conn.commit()
        return len(rows)

    def __enter__(self) -> "CodeGraphDB":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is None and not self.readonly:
            self.conn.commit()
        elif not self.readonly:
            self.conn.rollback()
        self.close()

    # ------------------------------------------------------------------
    # Plugins & Files
    # ------------------------------------------------------------------

    def upsert_plugin(
        self,
        slug: str,
        version: str,
        zip_sha256: str,
        indexed_at: Optional[str] = None,
    ) -> None:
        ts = indexed_at or (
            str(self.run_context["created_at"])
            if self.run_context is not None
            else datetime.now(timezone.utc).isoformat()
        )
        self.conn.execute(
            """
            INSERT INTO plugins (slug, version, zip_sha256, indexed_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(slug) DO UPDATE SET
              version = excluded.version,
              zip_sha256 = excluded.zip_sha256,
              indexed_at = excluded.indexed_at
            """,
            (slug, version, zip_sha256, ts),
        )

    def get_file_row(self, rel_path: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT id, path, content_hash, ast_hash FROM files WHERE path = ?",
            (rel_path,),
        ).fetchone()

    def get_all_files(self) -> Dict[str, sqlite3.Row]:
        rows = self.conn.execute(
            "SELECT id, path, content_hash, ast_hash FROM files"
        ).fetchall()
        return {row["path"]: row for row in rows}

    def get_index_metadata(self, key: str) -> Optional[str]:
        row = self.conn.execute(
            "SELECT value FROM index_metadata WHERE key = ?", (key,)
        ).fetchone()
        return str(row["value"]) if row is not None else None

    def set_index_metadata(self, key: str, value: str) -> None:
        if self.readonly:
            raise PermissionError("Cannot update index metadata in read-only mode.")
        self.conn.execute(
            """
            INSERT INTO index_metadata (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (key, value),
        )

    def upsert_file(self, rel_path: str, content_hash: str, ast_hash: str) -> int:
        cur = self.conn.execute(
            """
            INSERT INTO files (path, content_hash, ast_hash)
            VALUES (?, ?, ?)
            ON CONFLICT(path) DO UPDATE SET
              content_hash = excluded.content_hash,
              ast_hash = excluded.ast_hash
            """,
            (rel_path, content_hash, ast_hash),
        )
        row = self.conn.execute(
            "SELECT id FROM files WHERE path = ?", (rel_path,)
        ).fetchone()
        assert row is not None
        return int(row["id"]) if row["id"] is not None else int(cur.lastrowid)

    def delete_file_symbols_and_edges(self, file_id: int) -> None:
        """Remove symbols (and cascaded outgoing edges + entry_points refs) for a file."""
        # Remove entry_points whose callback belonged strictly to symbols in this file
        # before deleting the symbols so stale hooks are replaced cleanly.
        self.conn.execute(
            """
            DELETE FROM entry_points
            WHERE callback_symbol_id IN (
              SELECT id FROM symbols WHERE file_id = ?
            )
            """,
            (file_id,),
        )
        self.conn.execute("DELETE FROM include_edges WHERE file_id = ?", (file_id,))
        self.conn.execute("DELETE FROM symbols WHERE file_id = ?", (file_id,))

    def purge_missing_files(self, active_paths: Set[str]) -> List[str]:
        """Delete files no longer present in included_php_files[]."""
        removed: List[str] = []
        for path, row in self.get_all_files().items():
            if path not in active_paths:
                self.delete_file_symbols_and_edges(int(row["id"]))
                self.conn.execute("DELETE FROM files WHERE id = ?", (int(row["id"]),))
                removed.append(path)
        return sorted(removed)

    # ------------------------------------------------------------------
    # Symbols, Entry Points, Call Edges
    # ------------------------------------------------------------------

    def upsert_symbol(
        self,
        file_id: int,
        fqname: str,
        sym_type: str,
        start_line: int,
        end_line: int,
        ast_hash: str,
        role_tag: str = "none",
        confidence: float = 0.0,
    ) -> int:
        self.conn.execute(
            """
            INSERT INTO symbols (
              file_id, fqname, type, role_tag, start_line, end_line, ast_hash, confidence
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(file_id, fqname, start_line) DO UPDATE SET
              type = excluded.type,
              role_tag = excluded.role_tag,
              end_line = excluded.end_line,
              ast_hash = excluded.ast_hash,
              confidence = excluded.confidence
            """,
            (
                file_id,
                fqname,
                sym_type,
                role_tag,
                int(start_line),
                int(end_line),
                ast_hash,
                max(0.0, min(1.0, float(confidence))),
            ),
        )
        row = self.conn.execute(
            "SELECT id FROM symbols WHERE file_id = ? AND fqname = ? AND start_line = ?",
            (file_id, fqname, int(start_line)),
        ).fetchone()
        assert row is not None
        return int(row["id"])

    def find_symbol_id_by_fqname(self, fqname: str) -> Optional[int]:
        row = self.conn.execute(
            "SELECT id FROM symbols WHERE fqname = ? ORDER BY id ASC LIMIT 1",
            (fqname,),
        ).fetchone()
        return int(row["id"]) if row else None

    def upsert_entry_point(
        self,
        hook_type: str,
        hook_name: str,
        callback_symbol_id: Optional[int],
        auth_context: str,
        permission_callback: Optional[str],
        source_hash: str,
    ) -> int:
        # Handle NULL callback_symbol_id cleanly since SQLite UNIQUE treats NULLs as distinct.
        if callback_symbol_id is None:
            existing = self.conn.execute(
                """
                SELECT id FROM entry_points
                WHERE hook_type = ? AND hook_name = ? AND callback_symbol_id IS NULL
                  AND source_hash = ?
                """,
                (hook_type, hook_name, source_hash),
            ).fetchone()
            if existing:
                self.conn.execute(
                    """
                    UPDATE entry_points
                    SET auth_context = ?, permission_callback = ?
                    WHERE id = ?
                    """,
                    (auth_context, permission_callback, int(existing["id"])),
                )
                return int(existing["id"])

        cur = self.conn.execute(
            """
            INSERT INTO entry_points (
              hook_type, hook_name, callback_symbol_id, auth_context,
              permission_callback, source_hash
            )
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(hook_type, hook_name, callback_symbol_id, source_hash) DO UPDATE SET
              auth_context = excluded.auth_context,
              permission_callback = excluded.permission_callback
            """,
            (
                hook_type,
                hook_name,
                callback_symbol_id,
                auth_context,
                permission_callback,
                source_hash,
            ),
        )
        if callback_symbol_id is None:
            return int(cur.lastrowid)
        row = self.conn.execute(
            """
            SELECT id FROM entry_points
            WHERE hook_type = ? AND hook_name = ? AND callback_symbol_id = ?
              AND source_hash = ?
            """,
            (hook_type, hook_name, callback_symbol_id, source_hash),
        ).fetchone()
        assert row is not None
        return int(row["id"])

    def insert_call_edge(
        self,
        caller_symbol_id: int,
        callee_symbol_id: Optional[int],
        callsite_line: int,
        is_dynamic_unresolved: bool = False,
    ) -> None:
        dyn = 1 if is_dynamic_unresolved else 0
        if callee_symbol_id is None:
            exists = self.conn.execute(
                """
                SELECT 1 FROM call_edges
                WHERE caller_symbol_id = ? AND callee_symbol_id IS NULL
                  AND callsite_line = ? AND is_dynamic_unresolved = ?
                LIMIT 1
                """,
                (caller_symbol_id, int(callsite_line), dyn),
            ).fetchone()
            if exists:
                return
        self.conn.execute(
            """
            INSERT OR IGNORE INTO call_edges (
              caller_symbol_id, callee_symbol_id, callsite_line, is_dynamic_unresolved
            )
            VALUES (?, ?, ?, ?)
            """,
            (caller_symbol_id, callee_symbol_id, int(callsite_line), dyn),
        )

    def insert_call_edges_bulk(
        self,
        edges: Sequence[Tuple[int, Optional[int], int, bool]],
    ) -> None:
        """Bulk-insert call edges inside the current transaction using executemany()."""
        resolved: List[Tuple[int, int, int, int]] = []
        unresolved: List[Tuple[int, int, int]] = []
        for caller_id, callee_id, line, is_dyn in edges:
            dyn = 1 if is_dyn else 0
            if callee_id is not None:
                resolved.append((int(caller_id), int(callee_id), int(line), dyn))
            else:
                unresolved.append((int(caller_id), int(line), dyn))
        if resolved:
            self.conn.executemany(
                """
                INSERT OR IGNORE INTO call_edges (
                  caller_symbol_id, callee_symbol_id, callsite_line, is_dynamic_unresolved
                )
                VALUES (?, ?, ?, ?)
                """,
                resolved,
            )
        if unresolved:
            existing = {
                (int(r[0]), int(r[1]), int(r[2]))
                for r in self.conn.execute(
                    "SELECT caller_symbol_id, callsite_line, is_dynamic_unresolved "
                    "FROM call_edges WHERE callee_symbol_id IS NULL"
                ).fetchall()
            }
            to_insert = [
                (c, None, ln, d)
                for (c, ln, d) in dict.fromkeys(unresolved)
                if (c, ln, d) not in existing
            ]
            if to_insert:
                self.conn.executemany(
                    """
                    INSERT OR IGNORE INTO call_edges (
                      caller_symbol_id, callee_symbol_id, callsite_line, is_dynamic_unresolved
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    to_insert,
                )

    def upsert_include_edge(
        self,
        *,
        file_id: int,
        line: int,
        operation: str,
        target_path: str | None,
        raw_expression: str,
        resolution_status: str,
        is_dynamic_unresolved: bool,
        source_hash: str,
    ) -> None:
        operations = {"include", "include_once", "require", "require_once", "include_unknown"}
        statuses = {
            "resolved_plugin_relative", "constant_relative_base_unknown", "unsafe_or_out_of_root",
            "dynamic_unresolved", "resolved_target_missing",
        }
        if operation not in operations or resolution_status not in statuses:
            raise ValueError("Invalid include-edge operation or resolution status.")
        if isinstance(line, bool) or not isinstance(line, int) or line < 1:
            raise ValueError("Include-edge line must be a positive integer.")
        if not isinstance(raw_expression, str) or len(raw_expression) > 1000:
            raise ValueError("Include-edge expression is missing or oversized.")
        if not isinstance(source_hash, str) or not re.fullmatch(r"[a-f0-9]{64}", source_hash):
            raise ValueError("Include-edge source_hash must be a lowercase SHA-256 digest.")
        if not isinstance(is_dynamic_unresolved, bool):
            raise ValueError("Include-edge unresolved flag must be a boolean.")
        if resolution_status in {"resolved_plugin_relative", "resolved_target_missing"}:
            if not isinstance(target_path, str) or not target_path or "\\" in target_path:
                raise ValueError("Resolved include target must be a normalized relative POSIX path.")
            target = PurePosixPath(target_path)
            if target.is_absolute() or ".." in target.parts:
                raise ValueError("Resolved include target escapes the plugin workspace.")
            expected_unresolved = False
        else:
            if target_path is not None:
                raise ValueError("Unresolved include targets must not persist a guessed path.")
            expected_unresolved = True
        if is_dynamic_unresolved != expected_unresolved:
            raise ValueError("Include-edge unresolved flag does not match resolution status.")
        self.conn.execute(
            """
            INSERT INTO include_edges (
              file_id, line, operation, target_path, raw_expression, resolution_status,
              is_dynamic_unresolved, source_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(file_id, line, operation, source_hash) DO UPDATE SET
              target_path = excluded.target_path,
              raw_expression = excluded.raw_expression,
              resolution_status = excluded.resolution_status,
              is_dynamic_unresolved = excluded.is_dynamic_unresolved
            """,
            (
                int(file_id), int(line), operation, target_path or "", raw_expression,
                resolution_status, 1 if is_dynamic_unresolved else 0, source_hash,
            ),
        )

    def insert_data_flow_edges_bulk(
        self,
        edges: Sequence[Tuple[int, str, str, int, bool, Optional[str]]],
    ) -> None:
        """Bulk-insert intra-procedural data flow edges."""
        if not edges:
            return
        params = [
            (int(sid), str(target), str(source), int(line), 1 if is_san else 0, san_fq)
            for sid, target, source, line, is_san, san_fq in edges
        ]
        self.conn.executemany(
            """
            INSERT INTO data_flow_edges (
              symbol_id, target_var, source_expr, line, is_sanitized, sanitizer_fqname
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            params,
        )

    def upsert_semantic_fact(
        self,
        *,
        file_id: int,
        symbol_id: int,
        fact_type: str,
        subject: str,
        object_name: str,
        line: int,
        source_hash: str,
        evidence: Dict[str, Any],
        confidence: float = 0.8,
    ) -> None:
        if self.readonly:
            raise PermissionError("Cannot insert semantic facts in read-only mode.")
        self.conn.execute(
            """
            INSERT OR IGNORE INTO semantic_facts (
              file_id, symbol_id, fact_type, subject, object, line,
              source_hash, confidence, evidence_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                int(file_id),
                int(symbol_id),
                str(fact_type),
                str(subject),
                str(object_name),
                int(line),
                str(source_hash),
                max(0.0, min(1.0, float(confidence))),
                json.dumps(evidence, sort_keys=True, separators=(",", ":")),
            ),
        )

    def list_semantic_facts(
        self,
        *,
        fact_type: str | None = None,
        file_id: int | None = None,
    ) -> List[sqlite3.Row]:
        clauses: list[str] = []
        params: list[Any] = []
        if fact_type is not None:
            clauses.append("fact_type = ?")
            params.append(fact_type)
        if file_id is not None:
            clauses.append("file_id = ?")
            params.append(int(file_id))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return self.conn.execute(
            f"SELECT * FROM semantic_facts {where} ORDER BY file_id, line, id",
            params,
        ).fetchall()

    # ------------------------------------------------------------------
    # Candidate Paths & Hash-Chained Receipts
    # ------------------------------------------------------------------

    def insert_candidate_path(
        self,
        entry_id: int,
        sink_symbol_id: int,
        vuln_class: str,
        taint_var: str,
        path_nodes: Sequence[Any],
        status: str = "OPEN",
    ) -> int:
        cur = self.conn.execute(
            """
            INSERT INTO candidate_paths (
              entry_id, sink_symbol_id, vuln_class, taint_var, path_json, status
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                sink_symbol_id,
                vuln_class,
                taint_var,
                json.dumps(list(path_nodes), separators=(",", ":")),
                status,
            ),
        )
        return int(cur.lastrowid)

    def append_receipt(
        self,
        path_id: int,
        gate_id: str,
        verdict: str,
        reason: str,
        created_at: Optional[str] = None,
    ) -> Tuple[int, str]:
        row = self.conn.execute(
            "SELECT evidence_hash FROM receipts WHERE path_id = ? ORDER BY id DESC LIMIT 1",
            (path_id,),
        ).fetchone()
        prev_hash = str(row["evidence_hash"]) if row else GENESIS_HASH
        evidence_hash = compute_evidence_hash(path_id, gate_id, verdict, reason, prev_hash)
        ts = created_at or datetime.now(timezone.utc).isoformat()
        cur = self.conn.execute(
            """
            INSERT INTO receipts (
              path_id, gate_id, verdict, evidence_hash, prev_hash, reason, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (path_id, gate_id, verdict, evidence_hash, prev_hash, reason, ts),
        )
        return int(cur.lastrowid), evidence_hash

    def verify_receipt_chain(self, path_id: int) -> bool:
        rows = self.conn.execute(
            """
            SELECT path_id, gate_id, verdict, evidence_hash, prev_hash, reason
            FROM receipts
            WHERE path_id = ?
            ORDER BY id ASC
            """,
            (path_id,),
        ).fetchall()
        expected_prev = GENESIS_HASH
        for r in rows:
            if r["prev_hash"] != expected_prev:
                return False
            calc = compute_evidence_hash(
                int(r["path_id"]),
                str(r["gate_id"]),
                str(r["verdict"]),
                str(r["reason"]),
                str(r["prev_hash"]),
            )
            if calc != r["evidence_hash"]:
                return False
            expected_prev = str(r["evidence_hash"])
        return True

    # ------------------------------------------------------------------
    # Cog 5 Read-Only Primitives (Cycle-Safe)
    # ------------------------------------------------------------------

    def get_symbol(self, fqname: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute(
            """
            SELECT s.*, f.path AS file_path
            FROM symbols s
            JOIN files f ON f.id = s.file_id
            WHERE s.fqname = ?
            LIMIT 1
            """,
            (fqname,),
        ).fetchone()
        return dict(row) if row else None

    def list_entry_points(self, hook_type: Optional[str] = None) -> List[Dict[str, Any]]:
        if hook_type:
            rows = self.conn.execute(
                """
                SELECT e.*, s.fqname AS callback_fqname
                FROM entry_points e
                LEFT JOIN symbols s ON s.id = e.callback_symbol_id
                WHERE e.hook_type = ?
                ORDER BY e.id ASC
                """,
                (hook_type,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT e.*, s.fqname AS callback_fqname
                FROM entry_points e
                LEFT JOIN symbols s ON s.id = e.callback_symbol_id
                ORDER BY e.id ASC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def trace_callers(self, symbol_id: int, max_depth: int = 12) -> List[Dict[str, Any]]:
        """Cycle-safe reverse BFS over call_edges."""
        return self._bfs_edges(symbol_id, direction="callers", max_depth=max_depth)

    def trace_callees(self, symbol_id: int, max_depth: int = 12) -> List[Dict[str, Any]]:
        """Cycle-safe forward BFS over call_edges."""
        return self._bfs_edges(symbol_id, direction="callees", max_depth=max_depth)

    def _bfs_edges(
        self,
        start_symbol_id: int,
        direction: str,
        max_depth: int,
    ) -> List[Dict[str, Any]]:
        visited: Set[int] = {int(start_symbol_id)}
        queue: deque[Tuple[int, int]] = deque([(int(start_symbol_id), 0)])
        results: List[Dict[str, Any]] = []

        while queue:
            current_id, depth = queue.popleft()
            if depth >= max_depth:
                continue
            if direction == "callers":
                rows = self.conn.execute(
                    """
                    SELECT ce.caller_symbol_id AS neighbor_id,
                           ce.callsite_line,
                           ce.is_dynamic_unresolved,
                           s.fqname
                    FROM call_edges ce
                    JOIN symbols s ON s.id = ce.caller_symbol_id
                    WHERE ce.callee_symbol_id = ?
                    """,
                    (current_id,),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    """
                    SELECT ce.callee_symbol_id AS neighbor_id,
                           ce.callsite_line,
                           ce.is_dynamic_unresolved,
                           s.fqname
                    FROM call_edges ce
                    LEFT JOIN symbols s ON s.id = ce.callee_symbol_id
                    WHERE ce.caller_symbol_id = ?
                    """,
                    (current_id,),
                ).fetchall()

            for r in rows:
                nid = r["neighbor_id"]
                results.append(
                    {
                        "from_symbol_id": current_id,
                        "to_symbol_id": nid,
                        "fqname": r["fqname"],
                        "callsite_line": int(r["callsite_line"]),
                        "is_dynamic_unresolved": bool(r["is_dynamic_unresolved"]),
                        "depth": depth + 1,
                    }
                )
                if nid is not None and int(nid) not in visited:
                    visited.add(int(nid))
                    queue.append((int(nid), depth + 1))

        return results

    def get_receipt_chain(self, path_id: int) -> List[Dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM receipts WHERE path_id = ? ORDER BY id ASC",
            (path_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def table_counts(self, tables: Iterable[str]) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for t in tables:
            row = self.conn.execute(f"SELECT COUNT(*) AS c FROM {t}").fetchone()
            counts[t] = int(row["c"]) if row else 0
        return counts
