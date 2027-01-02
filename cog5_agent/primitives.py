"""The exact four SQLite-backed primitives exposed to the Cog 5 auditing loop."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .contracts import DEFAULT_SLICE_TOKEN_CAP, TokenBudgetTracker, estimate_tokens
from .db import compute_receipt_hash, latest_receipt_hash
from .schemas import (
    EMIT_FINDING_SCHEMA,
    EMIT_KILL_SCHEMA,
    QUERY_SURFACE_SCHEMA,
    REGISTER_SYMBOL_SCHEMA,
    SLICE_PATH_SCHEMA,
    SURVIVOR_FINDING_SCHEMA,
    validate_schema,
)


class PrimitiveError(RuntimeError):
    """Raised when a primitive call cannot be completed safely."""


class CitationError(PrimitiveError):
    """Raised when cited file/line/snippet fails anti-hallucination verification."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def strip_php_comments_preserve_lines(lines: list[str]) -> list[str]:
    """Strip PHP //, #, and /* ... */ comments while preserving 1-based line alignment."""
    out: list[str] = []
    in_block = False
    for line in lines:
        cleaned_chars: list[str] = []
        i = 0
        n = len(line)
        in_single = False
        in_double = False
        while i < n:
            ch = line[i]
            nxt = line[i + 1] if i + 1 < n else ""
            if in_block:
                if ch == "*" and nxt == "/":
                    in_block = False
                    i += 2
                    continue
                i += 1
                continue
            if in_single:
                cleaned_chars.append(ch)
                if ch == "\\" and nxt:
                    cleaned_chars.append(nxt)
                    i += 2
                    continue
                if ch == "'":
                    in_single = False
                i += 1
                continue
            if in_double:
                cleaned_chars.append(ch)
                if ch == "\\" and nxt:
                    cleaned_chars.append(nxt)
                    i += 2
                    continue
                if ch == '"':
                    in_double = False
                i += 1
                continue
            if ch == "'":
                in_single = True
                cleaned_chars.append(ch)
                i += 1
                continue
            if ch == '"':
                in_double = True
                cleaned_chars.append(ch)
                i += 1
                continue
            if ch == "/" and nxt == "*":
                in_block = True
                i += 2
                continue
            if ch == "/" and nxt == "/":
                break
            if ch == "#" and nxt != "[":  # preserve PHP 8 attributes #[...]
                break
            cleaned_chars.append(ch)
            i += 1
        out.append("".join(cleaned_chars).rstrip())
    return out


class Cog5Primitives:
    """Constrained SQLite + read-only PHP slicer interface (zero raw filesystem browsing)."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        workspace_dir: str | Path,
        *,
        slice_token_cap: int = DEFAULT_SLICE_TOKEN_CAP,
        budget_tracker: TokenBudgetTracker | None = None,
        dry_run: bool = False,
        read_only: bool = False,
    ) -> None:
        self.conn = conn
        self.workspace_dir = Path(workspace_dir).resolve()
        if not self.workspace_dir.is_dir():
            raise PrimitiveError(f"Workspace directory does not exist: {self.workspace_dir}")
        self.slice_token_cap = slice_token_cap
        self.budget_tracker = budget_tracker
        self.dry_run = dry_run
        self.conn.execute("PRAGMA busy_timeout=5000;")
        database_rows = self.conn.execute("PRAGMA database_list").fetchall()
        database_file = str(database_rows[0][2]) if database_rows else ""
        self.database_path = Path(database_file).resolve() if database_file else None
        if self.database_path is not None and not read_only:
            self.conn.execute("PRAGMA journal_mode=WAL;")
        # Active slice line ranges per path_id for anti-hallucination citation enforcement.
        self._active_slices: dict[str, dict[str, set[int]]] = {}
        self._lock = threading.Lock()

    def open_readonly(self) -> Cog5Primitives:
        """Create an isolated read-only primitive connection for one worker."""
        if self.database_path is None:
            raise PrimitiveError("Worker-local read-only connections require a file-backed SQLite database.")
        uri = self.database_path.as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=5000;")
        connection.execute("PRAGMA foreign_keys=ON;")
        connection.execute("PRAGMA query_only=ON;")
        return Cog5Primitives(
            connection,
            self.workspace_dir,
            slice_token_cap=self.slice_token_cap,
            budget_tracker=self.budget_tracker,
            dry_run=self.dry_run,
            read_only=True,
        )

    def open_writer(self) -> Cog5Primitives:
        """Create the single serialized writer connection used by the triage loop."""
        if self.database_path is None:
            raise PrimitiveError("A dedicated writer connection requires a file-backed SQLite database.")
        connection = sqlite3.connect(str(self.database_path), timeout=5.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=5000;")
        connection.execute("PRAGMA foreign_keys=ON;")
        return Cog5Primitives(
            connection,
            self.workspace_dir,
            slice_token_cap=self.slice_token_cap,
            budget_tracker=self.budget_tracker,
            dry_run=self.dry_run,
        )

    def set_active_slice(self, path_id: str, active_map: dict[str, set[int]]) -> None:
        with self._lock:
            self._active_slices[path_id] = {
                file_name: set(line_numbers) for file_name, line_numbers in active_map.items()
            }

    def _safe_resolve(self, rel_path: str) -> Path:
        if not rel_path or rel_path.startswith("/") or "\\" in rel_path:
            raise CitationError(f"Unsafe or non-relative file path rejected: {rel_path!r}")
        resolved = (self.workspace_dir / rel_path).resolve()
        if not resolved.is_relative_to(self.workspace_dir):
            raise CitationError(f"Path traversal rejected: {rel_path!r}")
        if not resolved.is_file():
            raise CitationError(f"Cited file does not exist in workspace: {rel_path!r}")
        return resolved

    def _read_lines(self, rel_path: str) -> list[str]:
        target = self._safe_resolve(rel_path)
        return target.read_text(encoding="utf-8", errors="replace").splitlines()

    def _verify_citation(self, file_rel: str, line_no: int, verbatim: str, *, path_id: str | None = None) -> None:
        lines = self._read_lines(file_rel)
        if line_no < 1 or line_no > len(lines):
            raise CitationError(
                f"Cited line out of range: {file_rel}:{line_no} (file has {len(lines)} lines)"
            )
        actual_line = lines[line_no - 1].strip()
        expected = verbatim.strip()
        if not expected or expected not in actual_line:
            raise CitationError(
                f"Citation mismatch at {file_rel}:{line_no}: expected substring {expected!r} "
                f"not found in actual line {actual_line!r}"
            )
        with self._lock:
            active_slice = self._active_slices.get(path_id) if path_id is not None else None
        if active_slice is not None:
            sliced_lines = active_slice.get(file_rel, set())
            if line_no not in sliced_lines:
                raise CitationError(
                    f"Cited line {file_rel}:{line_no} was not present in the active slice for {path_id}"
                )

    def _find_class_guard_range(self, lines: list[str], anchor_line: int) -> tuple[int, int] | None:
        """Locate enclosing class __construct() or guard method header if present above anchor_line."""
        class_line: int | None = None
        for idx in range(min(anchor_line, len(lines)) - 1, -1, -1):
            if re.match(r"^\s*(?:abstract\s+|final\s+)?class\s+\w+", lines[idx]):
                class_line = idx + 1
                break
        if class_line is None:
            return None
        for idx in range(class_line - 1, min(len(lines), class_line + 120)):
            if re.search(r"function\s+__construct\s*\(", lines[idx]):
                start = idx + 1
                depth = 0
                seen_brace = False
                for j in range(idx, min(len(lines), idx + 40)):
                    depth += lines[j].count("{") - lines[j].count("}")
                    if "{" in lines[j]:
                        seen_brace = True
                    if seen_brace and depth <= 0:
                        return start, j + 1
                return start, min(len(lines), start + 15)
        return None

    def _find_enclosing_method_range(self, lines: list[str], anchor_line: int) -> tuple[int, int] | None:
        """Return (start_line, end_line) of the PHP function/method enclosing anchor_line."""
        if not (1 <= anchor_line <= len(lines)):
            return None
        fn_idx: int | None = None
        for idx in range(anchor_line - 1, -1, -1):
            if re.search(r"\bfunction\s+\w+\s*\(", lines[idx]):
                fn_idx = idx
                break
        if fn_idx is None:
            return None
        depth = 0
        seen_brace = False
        for j in range(fn_idx, len(lines)):
            depth += lines[j].count("{") - lines[j].count("}")
            if "{" in lines[j]:
                seen_brace = True
            if seen_brace and depth <= 0:
                end_line = j + 1
                if fn_idx + 1 <= anchor_line <= end_line:
                    return fn_idx + 1, end_line
                return None
        return None

    def _extract_segment(self, role: str, rel_path: str, start: int, end: int) -> dict[str, Any]:
        raw_lines = self._read_lines(rel_path)
        clamped_start = max(1, start)
        clamped_end = min(len(raw_lines), end)
        cleaned = strip_php_comments_preserve_lines(raw_lines)
        code_lines: list[str] = []
        included_numbers: list[int] = []
        for line_no in range(clamped_start, clamped_end + 1):
            text = cleaned[line_no - 1]
            if not text.strip():
                continue
            code_lines.append(f"{line_no}| {text}")
            included_numbers.append(line_no)
        return {
            "role": role,
            "file": rel_path,
            "start_line": clamped_start,
            "end_line": clamped_end,
            "code": "\n".join(code_lines),
            "_line_numbers": included_numbers,
        }

    # ------------------------------------------------------------------
    # Primitive 1: query_surface(filter)
    # ------------------------------------------------------------------
    def query_surface(self, filter_params: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            validate_schema(filter_params, QUERY_SURFACE_SCHEMA)
            clauses = ["status = ?"]
            args: list[Any] = [filter_params["status"]]

            if "vuln_class" in filter_params:
                clauses.append("vuln_class = ?")
                args.append(filter_params["vuln_class"])
            if "auth_context" in filter_params:
                clauses.append("auth_context = ?")
                args.append(filter_params["auth_context"])

            cursor_keys = {"after_rank_score", "after_path_id"} & filter_params.keys()
            if cursor_keys and len(cursor_keys) != 2:
                raise PrimitiveError("after_rank_score and after_path_id must be supplied together.")
            if cursor_keys:
                clauses.append("(rank_score < ? OR (rank_score = ? AND path_id > ?))")
                rank_cursor = float(filter_params["after_rank_score"])
                args.extend((rank_cursor, rank_cursor, filter_params["after_path_id"]))

            where_sql = " AND ".join(clauses)
            total = int(
                self.conn.execute(f"SELECT COUNT(*) AS cnt FROM candidate_paths WHERE {where_sql}", args).fetchone()["cnt"]
            )
            rows = self.conn.execute(
                f"""
                SELECT path_id, entry_point, auth_context, sink_symbol, sink_file, vuln_class, rank_score, source_hash, annotations_json
                FROM candidate_paths
                WHERE {where_sql}
                ORDER BY rank_score DESC, path_id ASC
                LIMIT ? OFFSET ?
                """,
                [*args, filter_params["limit"], filter_params["offset"]],
            ).fetchall()

            formatted_rows = [
                {
                    "path_id": row["path_id"],
                    "entry_point": row["entry_point"],
                    "auth_context": row["auth_context"],
                    "sink_symbol": row["sink_symbol"],
                    "sink_file": row["sink_file"],
                    "vuln_class": row["vuln_class"],
                    "rank_score": float(row["rank_score"]),
                    "source_hash": row["source_hash"],
                    "annotations": json.loads(row["annotations_json"] or "{}"),
                }
                for row in rows
            ]
            return {"total_matching": total, "rows": formatted_rows}

    # ------------------------------------------------------------------
    # Primitive 2: slice_path(path_id, context_lines)
    # ------------------------------------------------------------------
    def slice_path(self, path_id: str, context_lines: int = 12) -> dict[str, Any]:
        payload = {"path_id": path_id, "context_lines": context_lines}
        validate_schema(payload, SLICE_PATH_SCHEMA)

        row = self.conn.execute("SELECT * FROM candidate_paths WHERE path_id = ?", (path_id,)).fetchone()
        if row is None:
            raise PrimitiveError(f"Unknown path_id: {path_id}")

        raw_segments: list[dict[str, Any]] = []
        seen_ranges: set[tuple[str, int, int]] = set()
        try:
            annotations = json.loads(row["annotations_json"] or "{}")
        except (json.JSONDecodeError, TypeError):
            annotations = {}
        if not isinstance(annotations, dict):
            annotations = {}
        worker_evidence = annotations.get("php_worker_evidence", {})
        worker_slice = worker_evidence.get("backward_slice", {}) if isinstance(worker_evidence, dict) else {}
        worker_slice_lines = worker_slice.get("lines", []) if isinstance(worker_slice, dict) else []
        worker_slice_used = False

        def _add_segment(role: str, file_rel: str, start: int, end: int) -> None:
            key = (file_rel, max(1, start), end)
            if key in seen_ranges:
                return
            seen_ranges.add(key)
            raw_segments.append(self._extract_segment(role, file_rel, start, end))

        entry_file = str(row["entry_file"])
        entry_line = int(row["entry_line"])
        sink_file = str(row["sink_file"])
        sink_line = int(row["sink_line"])

        if (
            isinstance(worker_evidence, dict)
            and worker_evidence.get("authority") == "candidate_only"
            and isinstance(worker_slice, dict)
            and worker_slice.get("status") in {"complete", "incomplete"}
            and isinstance(worker_slice_lines, list)
            and len(worker_slice_lines) <= 35
        ):
            for item in worker_slice_lines:
                if not isinstance(item, dict):
                    raise PrimitiveError("Malformed PHP worker backward-slice line.")
                file_rel = item.get("file")
                line_no = item.get("line")
                source_line = item.get("source_line")
                source_role = item.get("role")
                if (
                    not isinstance(file_rel, str)
                    or isinstance(line_no, bool)
                    or not isinstance(line_no, int)
                    or not isinstance(source_line, str)
                    or source_role not in {"signature", "sink", "dependency", "control", "continuation"}
                ):
                    raise PrimitiveError("Malformed PHP worker backward-slice citation.")
                self._verify_citation(file_rel, line_no, source_line)
                role = "sink" if source_role == "sink" else "entry_callback"
                raw_segments.append(
                    {
                        "role": role,
                        "file": file_rel,
                        "start_line": line_no,
                        "end_line": line_no,
                        "code": f"{line_no}| {source_line}",
                        "_line_numbers": [line_no],
                    }
                )
                worker_slice_used = True

        # Enclosing class guard / constructor if present
        entry_lines = self._read_lines(entry_file)
        ctor_range = self._find_class_guard_range(entry_lines, entry_line)
        if ctor_range is not None:
            _add_segment("class_guard", entry_file, ctor_range[0], ctor_range[1])
        # Capability constant definitions (const CAP = '...') so reachability
        # can resolve current_user_can(Class::CAP) to its literal.
        _const_re = re.compile(r"\bconst\s+([A-Z][A-Z0-9_]*)\s*=\s*['\"][^'\"]+['\"]")
        for _ci, _cline in enumerate(entry_lines, start=1):
            if _const_re.search(_cline):
                _add_segment("class_guard", entry_file, _ci, _ci)
        # Same for the sink file when it differs from the entry file.
        if sink_file != entry_file:
            try:
                _sink_lines = self._read_lines(sink_file)
            except Exception:
                _sink_lines = []
            for _ci, _cline in enumerate(_sink_lines, start=1):
                if _const_re.search(_cline):
                    _add_segment("class_guard", sink_file, _ci, _ci)
        # Capability constants are often defined on the main plugin class
        # in a root-level file (e.g. const OPT_COMMON_CAPABILITY in
        # sns-count-cache.php) while the guarded sink sits in includes/.
        # Add const-def lines from root-level PHP files (cached per
        # instance) so reachability can resolve Class::CAP references.
        _root_consts = getattr(self, "_root_const_defs", None)
        if _root_consts is None:
            _root_consts = []
            try:
                for _p in sorted(self.workspace_dir.glob("*.php"))[:25]:
                    _rel = _p.relative_to(self.workspace_dir).as_posix()
                    if _rel in (entry_file, sink_file):
                        continue
                    try:
                        _lines = self._read_lines(_rel)
                    except Exception:
                        continue
                    for _ci, _cline in enumerate(_lines, start=1):
                        if _const_re.search(_cline):
                            _root_consts.append((_rel, _ci))
            except Exception:
                _root_consts = []
            self._root_const_defs = _root_consts  # type: ignore[attr-defined]
        for _rel, _ci in _root_consts:
            if _rel not in (entry_file, sink_file):
                _add_segment("class_guard", _rel, _ci, _ci)

        # Entry callback window (clamped to enclosing method to exclude unrelated sibling methods)
        entry_start, entry_end = entry_line - context_lines, entry_line + context_lines
        entry_method = self._find_enclosing_method_range(entry_lines, entry_line)
        if entry_method is not None:
            entry_start = max(entry_start, entry_method[0])
            entry_end = min(entry_end, entry_method[1])
        if not worker_slice_used:
            _add_segment("entry_callback", entry_file, entry_start, entry_end)

        # Registration evidence: add_action('wp_ajax_...') /
        # register_rest_route(...) / add_shortcode(...) lines immediately
        # above the handler (or above the entry line when it is the sink
        # line) are the entry gate; without them reachability cannot
        # trace AJAX/REST/shortcode minimum role from the slice alone.
        anchor = entry_method[0] if entry_method is not None else entry_line
        reg_re = re.compile(
            r"\b(add_action|add_filter|register_rest_route|add_shortcode)\s*\("
        )
        for reg_line in range(1, min(anchor + 1, len(entry_lines) + 1)):
            if reg_re.search(entry_lines[reg_line - 1]):
                _add_segment("entry_registration", entry_file, reg_line, reg_line)
        # Also scan above the sink when entry and sink share a file but
        # the bridged entry line is the sink line itself.
        if sink_file == entry_file and sink_line != entry_line:
            sink_method = self._find_enclosing_method_range(entry_lines, sink_line)
            sink_anchor = sink_method[0] if sink_method is not None else sink_line
            for reg_line in range(1, min(sink_anchor + 1, len(entry_lines) + 1)):
                if reg_re.search(entry_lines[reg_line - 1]):
                    _add_segment("entry_registration", entry_file, reg_line, reg_line)

        # Intermediate wrapper nodes
        if not worker_slice_used:
            intermediates = json.loads(row["intermediate_nodes"] or "[]")
            for node in intermediates:
                if isinstance(node, dict) and node.get("file") and node.get("line"):
                    n_line = int(node["line"])
                    _add_segment("intermediate", str(node["file"]), n_line - max(2, context_lines // 2), n_line + max(2, context_lines // 2))

        # Sink line window (clamped to enclosing method to exclude unrelated sibling methods)
        sink_lines_raw = self._read_lines(sink_file)
        sink_start, sink_end = sink_line - context_lines, sink_line + context_lines
        sink_method = self._find_enclosing_method_range(sink_lines_raw, sink_line)
        if sink_method is not None:
            sink_start = max(sink_start, sink_method[0])
            sink_end = min(sink_end, sink_method[1])
        if not worker_slice_used:
            _add_segment("sink", sink_file, sink_start, sink_end)

        # Sink-first under the token cap: appended last, the sink was
        # amputated first when the budget broke -> REVIEW inflation.
        # Order sink segments ahead of context so trimming drops context.
        raw_segments.sort(key=lambda s: (0 if s.get("role") == "sink" else 1,))
        # Enforce hard per-slice token cap
        cap = self.slice_token_cap
        token_count = 0
        truncated = False
        final_segments: list[dict[str, Any]] = []
        active_map: dict[str, set[int]] = {}

        for seg in raw_segments:
            seg_tokens = estimate_tokens(seg["code"])
            line_nums = seg.pop("_line_numbers")
            if token_count + seg_tokens <= cap:
                final_segments.append(seg)
                token_count += seg_tokens
                active_map.setdefault(seg["file"], set()).update(line_nums)
                continue

            # Trim line-by-line to fit within the hard cap
            remaining_tokens = max(0, cap - token_count)
            truncated = True
            if remaining_tokens <= 4:
                break
            kept_lines: list[str] = []
            kept_nums: list[int] = []
            used_here = 0
            for text_line, lno in zip(seg["code"].splitlines(), line_nums):
                cost = estimate_tokens(text_line + "\n")
                if used_here + cost > remaining_tokens:
                    break
                kept_lines.append(text_line)
                kept_nums.append(lno)
                used_here += cost
            if kept_lines:
                seg["code"] = "\n".join(kept_lines)
                seg["start_line"] = kept_nums[0]
                seg["end_line"] = kept_nums[-1]
                final_segments.append(seg)
                token_count += used_here
                active_map.setdefault(seg["file"], set()).update(kept_nums)
            break

        self.set_active_slice(path_id, active_map)
        if self.budget_tracker is not None and token_count > 0:
            self.budget_tracker.charge(token_count, context=f"slice_path:{path_id}")

        return {
            "path_id": path_id,
            "source_hash": str(row["source_hash"]),
            "token_count": token_count,
            "token_cap": cap,
            "truncated": truncated,
            "backward_slice": {
                "status": worker_slice.get("status") if worker_slice_used else "not_available",
                "reason": worker_slice.get("reason") if worker_slice_used else None,
                "used": worker_slice_used,
            },
            "segments": final_segments,
        }

    def defer_path(self, path_id: str) -> None:
        """Persist a budget-deferred status through the serialized writer."""
        if self.dry_run:
            return
        with self._lock:
            self.conn.execute(
                "UPDATE candidate_paths SET status = 'DEFERRED' WHERE path_id = ? AND status = 'OPEN'",
                (path_id,),
            )
            self.conn.commit()

    # ------------------------------------------------------------------
    # Primitive 3: register_symbol(fqname, role, evidence_line, confidence)
    # ------------------------------------------------------------------
    def register_symbol(
        self,
        fqname: str,
        role: str,
        evidence_line: dict[str, Any],
        confidence: float,
    ) -> dict[str, Any]:
        payload = {
            "fqname": fqname,
            "role": role,
            "evidence_line": evidence_line,
            "confidence": confidence,
        }
        validate_schema(payload, REGISTER_SYMBOL_SCHEMA)

        # Anti-hallucination check on evidence_line
        self._verify_citation(
            evidence_line["file"],
            int(evidence_line["line"]),
            evidence_line["snippet"],
            path_id=None,
        )

        sym_hash = hashlib.sha256(fqname.encode("utf-8")).hexdigest()[:6]
        symbol_id = f"sym_{sym_hash}"
        short_name = fqname.split("::")[-1].split("\\")[-1].lstrip("$")
        now = _utc_now()

        if not self.dry_run:
            self.conn.execute(
                """
                INSERT INTO symbols (symbol_id, fqname, role, file, line, snippet, confidence, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(fqname) DO UPDATE SET
                    role = excluded.role,
                    file = excluded.file,
                    line = excluded.line,
                    snippet = excluded.snippet,
                    confidence = excluded.confidence,
                    updated_at = excluded.updated_at
                """,
                (
                    symbol_id,
                    fqname,
                    role,
                    evidence_line["file"],
                    int(evidence_line["line"]),
                    evidence_line["snippet"],
                    float(confidence),
                    now,
                ),
            )

        # Propagate and auto-annotate remaining OPEN paths calling this symbol
        edge_callers = {
            str(r["caller_fqname"])
            for r in self.conn.execute(
                "SELECT caller_fqname FROM call_edges WHERE callee_fqname = ? OR callee_fqname LIKE ?",
                (fqname, f"%{short_name}"),
            ).fetchall()
        }
        open_paths = self.conn.execute(
            "SELECT path_id, entry_point, sink_symbol, intermediate_nodes, annotations_json "
            "FROM candidate_paths WHERE status = 'OPEN'"
        ).fetchall()

        affected = 0
        for row in open_paths:
            haystack = " ".join(
                [
                    str(row["entry_point"]),
                    str(row["sink_symbol"]),
                    str(row["intermediate_nodes"]),
                ]
            )
            matches_symbol = (fqname in haystack) or (short_name and short_name in haystack)
            matches_edge = any(caller in haystack for caller in edge_callers)
            if not (matches_symbol or matches_edge):
                continue

            affected += 1
            if not self.dry_run:
                annotations = json.loads(row["annotations_json"] or "{}")
                tags = annotations.setdefault("resolved_symbols", {})
                tags[fqname] = {
                    "symbol_id": symbol_id,
                    "role": role,
                    "confidence": float(confidence),
                    "annotated_at": now,
                }
                if role == "guard":
                    annotations["has_custom_guard"] = True
                elif role == "nonce_only":
                    annotations["has_nonce_only"] = True
                elif role == "sanitizer":
                    annotations["has_custom_sanitizer"] = True
                elif role == "sink":
                    annotations["has_custom_sink"] = True
                self.conn.execute(
                    "UPDATE candidate_paths SET annotations_json = ? WHERE path_id = ?",
                    (json.dumps(annotations, sort_keys=True), row["path_id"]),
                )

        if not self.dry_run:
            self.conn.commit()

        return {
            "symbol_id": symbol_id,
            "fqname": fqname,
            "role": role,
            "persisted": not self.dry_run,
            "affected_open_paths": affected,
            "auto_annotated_paths": affected if not self.dry_run else 0,
        }

    # ------------------------------------------------------------------
    # Primitive 4a: emit_finding(json)
    # ------------------------------------------------------------------
    def emit_finding(self, payload: dict[str, Any]) -> dict[str, Any]:
        validate_schema(payload, EMIT_FINDING_SCHEMA)
        path_id = payload["path_id"]
        row = self.conn.execute("SELECT * FROM candidate_paths WHERE path_id = ?", (path_id,)).fetchone()
        if row is None:
            raise PrimitiveError(f"Unknown path_id: {path_id}")
        if row["status"] != "OPEN":
            raise PrimitiveError(f"Path {path_id} is not OPEN (current status: {row['status']})")

        # Anti-hallucination guard: every citation must match real workspace file & active slice
        for citation in payload["citations"]:
            self._verify_citation(
                citation["file"],
                int(citation["line"]),
                citation["verbatim"],
                path_id=path_id,
            )

        annotations = json.loads(row["annotations_json"] or "{}")
        resolved_sym_ids = [
            entry["symbol_id"]
            for entry in annotations.get("resolved_symbols", {}).values()
            if isinstance(entry, dict) and entry.get("symbol_id")
        ]

        survivor_record: dict[str, Any] = {
            "schema_version": "1.0",
            "plugin_slug": str(row["plugin_slug"]),
            "plugin_version": str(row["plugin_version"]),
            "path_id": path_id,
            "source_hash": str(row["source_hash"]),
            "entry_point": str(row["entry_point"]),
            "sink_symbol": str(row["sink_symbol"]),
            "vuln_class": payload["vuln_class"],
            "auth_context": payload["auth_context"],
            "confidence": float(payload["confidence"]),
            "disproof_checks": payload["disproof_checks"],
            "verified_citations": payload["citations"],
            "resolved_symbols": sorted(set(resolved_sym_ids)),
            "rationale": payload["rationale"],
        }
        # Item 6: carry dynamic/lab verdict fields into the survivor record
        # so Cog6 packets can consume lab receipts instead of rendering TODOs.
        for _k in ("hypothesis_id", "dynamic_verdict", "lab_receipt", "poc_text", "poc_environment"):
            if payload.get(_k) is not None:
                survivor_record[_k] = payload[_k]
        if "dynamic_verdict" not in survivor_record and annotations.get("echograph_dynamic_verdict"):
            survivor_record["dynamic_verdict"] = str(annotations.get("echograph_dynamic_verdict")).lower()
        if "hypothesis_id" not in survivor_record and annotations.get("hypothesis_id"):
            survivor_record["hypothesis_id"] = str(annotations.get("hypothesis_id"))
        if "lab_receipt" not in survivor_record and annotations.get("echograph_lab_receipt") is not None:
            survivor_record["lab_receipt"] = annotations.get("echograph_lab_receipt")
        validate_schema(survivor_record, SURVIVOR_FINDING_SCHEMA)

        record_id = f"surv_{hashlib.sha256(path_id.encode('utf-8')).hexdigest()[:8]}"
        if not self.dry_run:
            now = _utc_now()
            self.conn.execute(
                "INSERT OR REPLACE INTO survivors (record_id, path_id, payload_json, created_at) VALUES (?, ?, ?, ?)",
                (record_id, path_id, json.dumps(survivor_record, sort_keys=True), now),
            )
            self.conn.execute(
                "UPDATE candidate_paths SET status = 'SURVIVOR' WHERE path_id = ?",
                (path_id,),
            )
            self.conn.commit()

        return {
            "accepted": True,
            "path_id": path_id,
            "status": "SURVIVOR",
            "record_id": record_id,
            "survivor_record": survivor_record,
        }

    # ------------------------------------------------------------------
    # Primitive 4b: emit_kill(json)
    # ------------------------------------------------------------------
    def emit_kill(self, payload: dict[str, Any]) -> dict[str, Any]:
        validate_schema(payload, EMIT_KILL_SCHEMA)
        path_id = payload["path_id"]
        row = self.conn.execute("SELECT * FROM candidate_paths WHERE path_id = ?", (path_id,)).fetchone()
        if row is None:
            raise PrimitiveError(f"Unknown path_id: {path_id}")
        if row["status"] != "OPEN":
            raise PrimitiveError(f"Path {path_id} is not OPEN (current status: {row['status']})")

        # Anti-hallucination guard on kill citation
        citation = payload["citation"]
        self._verify_citation(
            citation["file"],
            int(citation["line"]),
            citation["verbatim"],
            path_id=path_id,
        )

        prev_hash = latest_receipt_hash(self.conn)
        receipt_hash = compute_receipt_hash(
            prev_hash=prev_hash,
            path_id=path_id,
            verdict=payload["verdict"],
            disproof_check=payload["disproof_check"],
            source_hash=str(row["source_hash"]),
            citation=citation,
            rationale=payload["rationale"],
        )

        if not self.dry_run:
            now = _utc_now()
            self.conn.execute(
                """
                INSERT INTO receipts (
                    path_id, verdict, disproof_check, source_hash,
                    citation_json, rationale, prev_hash, receipt_hash, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    path_id,
                    payload["verdict"],
                    payload["disproof_check"],
                    str(row["source_hash"]),
                    json.dumps(citation, sort_keys=True),
                    payload["rationale"],
                    prev_hash,
                    receipt_hash,
                    now,
                ),
            )
            self.conn.execute(
                "UPDATE candidate_paths SET status = 'DISPROVED' WHERE path_id = ?",
                (path_id,),
            )
            self.conn.commit()

        return {
            "accepted": True,
            "path_id": path_id,
            "status": "DISPROVED",
            "prev_hash": prev_hash,
            "receipt_hash": receipt_hash,
        }
