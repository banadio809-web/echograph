"""Three-step Cog 5 execution loop: Symbol Resolution -> Disproof-First Triage -> Persistence."""

from __future__ import annotations

import json
import concurrent.futures
import inspect
import queue
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .contracts import (
    BudgetExceededError,
    RetryExecutor,
    contracts_digest_hash,
    format_contracts_digest,
    load_wp_helper_contracts,
)
from .db import latest_receipt_hash
from .pattern_adapter import TriageAdapter
from .primitives import Cog5Primitives, PrimitiveError
from .ranking import rescore_open_paths


@dataclass
class RunResult:
    """Summary returned after executing all three Cog 5 passes."""

    symbols_registered: int = 0
    paths_inspected: int = 0
    survivors_count: int = 0
    disproved_count: int = 0
    deferred_count: int = 0
    review_count: int = 0  # parked fail-closed (unknown/duplicate/ineligible), path stays OPEN
    errors_count: int = 0
    tokens_used: int = 0
    retries_used: int = 0
    receipt_chain_tip: str = ""
    contracts_digest_hash: str = ""
    survivor_records: list[dict[str, Any]] = field(default_factory=list)
    review_records: list[dict[str, Any]] = field(default_factory=list)
    deferred_records: list[dict[str, Any]] = field(default_factory=list)  # budget-deferred, for review queue
    error_records: list[dict[str, str]] = field(default_factory=list)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "symbols_registered": self.symbols_registered,
            "paths_inspected": self.paths_inspected,
            "survivors_count": self.survivors_count,
            "disproved_count": self.disproved_count,
            "deferred_count": self.deferred_count,
            "deferred_records": list(self.deferred_records),
            "review_count": self.review_count,
            "errors_count": self.errors_count,
            "tokens_used": self.tokens_used,
            "retries_used": self.retries_used,
            "receipt_chain_tip": self.receipt_chain_tip,
            "contracts_digest": self.contracts_digest_hash,
            "error_records": list(self.error_records),
        }


class Cog5Loop:
    """Orchestrates Step A (symbol resolution), Step B (disproof-first triage), Step C (persistence)."""

    def __init__(
        self,
        primitives: Cog5Primitives,
        adapter: TriageAdapter,
        *,
        context_lines: int = 12,
        page_size: int = 25,
        max_retries: int = 2,
        graph_port: Any | None = None,
    ) -> None:
        self.primitives = primitives
        self.adapter = adapter
        self.context_lines = context_lines
        self.page_size = min(50, max(1, page_size))
        self.retry_executor = RetryExecutor(max_retries=max_retries)
        self.graph_port = graph_port
        self.contracts = load_wp_helper_contracts()
        self.contracts_digest = format_contracts_digest(self.contracts)
        # S6: consumed only as a provenance hash stamped on results, never threaded to adapters.
        self.contracts_digest_hash = contracts_digest_hash(self.contracts)

    def _collect_helper_candidates(self) -> list[dict[str, Any]]:
        """Read base controller/trait/helper metadata from SQLite `files` and `call_edges`."""
        candidates: list[dict[str, Any]] = []
        rows = self.primitives.conn.execute(
            "SELECT path FROM files WHERE role IN ('base_controller', 'trait', 'helper', 'wrapper') ORDER BY path ASC"
        ).fetchall()
        for row in rows:
            rel_path = str(row["path"])
            try:
                lines = self.primitives._read_lines(rel_path)
            except PrimitiveError:
                continue
            current_class = Path(rel_path).stem
            for idx, line in enumerate(lines, start=1):
                cls_match = re.match(r"^\s*(?:abstract\s+|final\s+)?(?:class|trait)\s+(\w+)", line)
                if cls_match:
                    current_class = cls_match.group(1)
                fn_match = re.search(r"function\s+(\w+)\s*\(", line)
                if not fn_match:
                    continue
                method_name = fn_match.group(1)
                # Peek up to 8 lines inside the method body for key guard/nonce/sanitizer/sink patterns
                body_window = lines[idx - 1 : min(len(lines), idx + 8)]
                evidence_line = idx
                evidence_snippet = line.strip()
                for offset, body_line in enumerate(body_window):
                    stripped = body_line.strip()
                    if any(
                        token in stripped
                        for token in (
                            "current_user_can(",
                            "check_ajax_referer(",
                            "wp_verify_nonce(",
                            "absint(",
                            "intval(",
                            "sanitize_",
                            "$wpdb->query(",
                        )
                    ):
                        evidence_line = idx + offset
                        evidence_snippet = stripped
                        break
                candidates.append(
                    {
                        "fqname": f"{current_class}::{method_name}",
                        "file": rel_path,
                        "line": evidence_line,
                        "snippet": evidence_snippet,
                    }
                )
        return candidates

    def _analyze_candidate(self, summary: dict[str, Any], *, use_reader_connection: bool) -> dict[str, Any]:
        path_id = str(summary["path_id"])
        reader = self.primitives.open_readonly() if use_reader_connection else self.primitives
        owns_reader = reader is not self.primitives
        retries = RetryExecutor(max_retries=self.retry_executor.max_retries)
        slice_result: dict[str, Any] | None = None
        try:
            slice_result = reader.slice_path(path_id, context_lines=self.context_lines)

            def execute_verdict(_attempt: int) -> dict[str, Any]:
                try:
                    _nparams = len(inspect.signature(self.adapter.triage_path).parameters)
                except (TypeError, ValueError):
                    _nparams = 2
                if _nparams > 2:
                    decision = self.adapter.triage_path(summary, slice_result, self.contracts_digest)
                else:
                    decision = self.adapter.triage_path(summary, slice_result)
                if not isinstance(decision, dict):
                    raise PrimitiveError("Triage adapter returned a non-object decision.")
                return decision

            decision = retries.run(execute_verdict)
            return {
                "kind": "verdict",
                "path_id": path_id,
                "decision": decision,
                "active_slice": reader._active_slices.get(path_id, {}),
                "inspected": True,
                "retries": retries.retry_count,
            }
        except BudgetExceededError as exc:
            return {"kind": "deferred", "path_id": path_id, "inspected": False, "retries": retries.retry_count, "reason": str(exc)[:500], "summary": summary}
        except Exception as exc:
            if type(exc).__name__ == "TriageReviewRequired":
                return {
                    "kind": "review",
                    "path_id": str(getattr(exc, "path_id", path_id)),
                    "disposition": getattr(exc, "disposition", "REVIEW"),
                    "reasons": list(getattr(exc, "reasons", [str(exc)])),
                    "inspected": slice_result is not None,
                    "retries": retries.retry_count,
                }
            return {
                "kind": "error",
                "path_id": path_id,
                "error_type": type(exc).__name__,
                "error": str(exc)[:500],
                "inspected": slice_result is not None,
                "retries": retries.retry_count,
            }
        finally:
            if owns_reader:
                reader.conn.close()

    @staticmethod
    def _persist_outcome(writer: Cog5Primitives, outcome: dict[str, Any]) -> dict[str, Any]:
        path_id = str(outcome["path_id"])
        if outcome["kind"] == "deferred":
            writer.defer_path(path_id)
            return {"kind": "deferred", "path_id": path_id}
        writer.set_active_slice(path_id, outcome.get("active_slice", {}))
        decision = outcome["decision"]
        tool = decision.get("tool")
        payload = decision.get("payload", {})
        if tool == "emit_finding":
            result = writer.emit_finding(payload)
        elif tool == "emit_kill":
            result = writer.emit_kill(payload)
        else:
            raise PrimitiveError(f"Unsupported terminal tool decision: {tool!r}")
        return {"kind": "verdict", "path_id": path_id, "result": result}

    def _writer_worker(
        self,
        write_queue: queue.Queue[dict[str, Any] | None],
        write_results: queue.Queue[dict[str, Any]],
        ready: queue.Queue[Exception | None],
    ) -> None:
        try:
            writer = self.primitives.open_writer()
        except Exception as exc:
            ready.put(exc)
            return
        ready.put(None)
        while True:
            outcome = write_queue.get()
            if outcome is None:
                write_queue.task_done()
                break
            try:
                write_results.put(self._persist_outcome(writer, outcome))
            except Exception as exc:
                write_results.put(
                    {
                        "kind": "error",
                        "path_id": str(outcome.get("path_id", "")),
                        "error_type": type(exc).__name__,
                        "error": str(exc)[:500],
                    }
                )
            finally:
                write_queue.task_done()
        writer.conn.close()

    def run(self) -> RunResult:
        result = RunResult(contracts_digest_hash=self.contracts_digest_hash)

        # Rescore OPEN paths from all available signals before triage so
        # paging/order reflect real priority, not the bridged binary rank.
        # Cog5-owned (the harness that assigned the binary ranks is out of
        # scope); no-op when every row lacks signals (legacy ranks kept).
        rescore_open_paths(self.primitives.conn)

        # Step A: Adaptive Symbol-Resolution Pass
        helper_candidates = self._collect_helper_candidates()
        if helper_candidates:
            proposals = self.adapter.propose_symbols(helper_candidates)
            for prop in proposals:
                try:
                    self.retry_executor.run(
                        lambda _attempt, p=prop: self.primitives.register_symbol(
                            fqname=p["fqname"],
                            role=p["role"],
                            evidence_line=p["evidence_line"],
                            confidence=p["confidence"],
                        )
                    )
                    result.symbols_registered += 1
                except Exception:
                    result.errors_count += 1

        # Step B & Step C: keyset-paged read-only analysis and one serialized writer.
        use_reader_connections = self.primitives.database_path is not None
        write_queue: queue.Queue[dict[str, Any] | None] = queue.Queue()
        write_results: queue.Queue[dict[str, Any]] = queue.Queue()
        writer_thread: threading.Thread | None = None
        if use_reader_connections:
            ready: queue.Queue[Exception | None] = queue.Queue(maxsize=1)
            writer_thread = threading.Thread(
                target=self._writer_worker,
                args=(write_queue, write_results, ready),
                name="cog5-sqlite-writer",
                daemon=True,
            )
            writer_thread.start()
            writer_error = ready.get()
            if writer_error is not None:
                writer_thread.join()
                raise writer_error

        cursor: tuple[float, str] | None = None
        try:
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=4 if use_reader_connections else 1
            ) as executor:
                while True:
                    query: dict[str, Any] = {
                        "status": "OPEN",
                        "limit": self.page_size,
                        "offset": 0,
                    }
                    if cursor is not None:
                        query["after_rank_score"], query["after_path_id"] = cursor
                    rows = self.primitives.query_surface(query)["rows"]
                    if not rows:
                        break
                    last = rows[-1]
                    cursor = (float(last["rank_score"]), str(last["path_id"]))

                    future_by_index = {
                        executor.submit(
                            self._analyze_candidate,
                            summary,
                            use_reader_connection=use_reader_connections,
                        ): index
                        for index, summary in enumerate(rows)
                    }
                    outcomes: dict[int, dict[str, Any]] = {}
                    for future in concurrent.futures.as_completed(future_by_index):
                        outcomes[future_by_index[future]] = future.result()

                    pending_writes = 0
                    for index in range(len(rows)):
                        outcome = outcomes[index]
                        result.paths_inspected += int(outcome.get("inspected", False))
                        result.retries_used += int(outcome.get("retries", 0))
                        if outcome["kind"] == "review":
                            result.review_count += 1
                            result.review_records.append(
                                {
                                    "path_id": outcome["path_id"],
                                    "disposition": outcome["disposition"],
                                    "reasons": outcome["reasons"],
                                }
                            )
                        elif outcome["kind"] == "error":
                            result.errors_count += 1
                            result.error_records.append(
                                {
                                    "path_id": str(outcome["path_id"]),
                                    "error_type": str(outcome.get("error_type", "Error")),
                                    "error": str(outcome.get("error", "")),
                                }
                            )
                        elif use_reader_connections:
                            write_queue.put(outcome)
                            pending_writes += 1
                        else:
                            try:
                                persisted = self._persist_outcome(self.primitives, outcome)
                            except Exception:
                                result.errors_count += 1
                                continue
                            self._record_persisted_result(result, persisted)

                    if use_reader_connections and pending_writes:
                        write_queue.join()
                        for _ in range(pending_writes):
                            self._record_persisted_result(result, write_results.get())
        finally:
            if writer_thread is not None:
                write_queue.put(None)
                write_queue.join()
                writer_thread.join()

        if self.primitives.budget_tracker is not None:
            result.tokens_used = self.primitives.budget_tracker.used_tokens
        result.retries_used += self.retry_executor.retry_count
        result.receipt_chain_tip = latest_receipt_hash(self.primitives.conn)
        if self.graph_port is not None and self.primitives.database_path is not None:
            self.graph_port.record_cog5_evidence(Path(self.primitives.database_path))
        return result

    @staticmethod
    def _record_persisted_result(result: RunResult, persisted: dict[str, Any]) -> None:
        if persisted.get("kind") == "error":
            result.errors_count += 1
            result.error_records.append(
                {
                    "path_id": str(persisted.get("path_id", "")),
                    "error_type": str(persisted.get("error_type", "Error")),
                    "error": str(persisted.get("error", "")),
                }
            )
        elif persisted.get("kind") == "deferred":
            result.deferred_count += 1
            result.deferred_records.append(_deferred_review_record(persisted))
        elif persisted.get("kind") == "verdict":
            verdict = persisted["result"]
            if verdict.get("status") == "SURVIVOR":
                result.survivors_count += 1
                result.survivor_records.append(verdict["survivor_record"])
            elif verdict.get("status") == "DISPROVED":
                result.disproved_count += 1


def _deferred_review_record(outcome: dict[str, Any]) -> dict[str, Any]:
    """Review-queue record for a budget-deferred path (never dropped).

    Carries identifying triage context from the query_surface summary so
    a human can re-queue the path; rank_score is the (rescored) value it
    carried when deferred. Status DEFERRED is persisted separately by
    ``Cog5Primitives.defer_path``.
    """
    summary = outcome.get("summary") if isinstance(outcome.get("summary"), dict) else {}
    return {
        "path_id": str(outcome.get("path_id", "")),
        "disposition": "DEFERRED",
        "reason": "budget_exceeded",
        "detail": str(outcome.get("reason", ""))[:500],
        "vuln_class": summary.get("vuln_class", ""),
        "auth_context": summary.get("auth_context", ""),
        "rank_score": summary.get("rank_score"),
        "entry_point": summary.get("entry_point", ""),
        "sink_symbol": summary.get("sink_symbol", ""),
        "sink_file": summary.get("sink_file", ""),
    }


def write_survivors(out_path: str | Path, records: list[dict[str, Any]]) -> None:
    """Persist verified SURVIVOR records as JSONL (.jsonl) or JSON array (.json) for Cog 6."""
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.suffix.lower() == ".json":
        target.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    else:
        with target.open("w", encoding="utf-8") as fh:
            for rec in records:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
