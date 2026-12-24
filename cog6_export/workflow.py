"""SQLite-backed human approval state machine and program circuit breakers."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from pathlib import Path
import sqlite3
from typing import Any


class WorkflowState(StrEnum):
    """Strict linear sign-off machine plus side/terminal hold states."""

    SURVIVOR = "SURVIVOR"
    DEDUPE_CLEAR = "DEDUPE_CLEAR"
    LOCAL_LAB_VERIFIED = "LOCAL_LAB_VERIFIED"
    PACKET_READY = "PACKET_READY"
    HUMAN_APPROVED = "HUMAN_APPROVED"
    SUBMITTED_MANUAL = "SUBMITTED_MANUAL"
    # Side / terminal hold states
    DO_NOT_SUBMIT = "DO-NOT-SUBMIT"
    DEDUPE_UNKNOWN = "DEDUPE_UNKNOWN"
    THROTTLE_BLOCKED = "THROTTLE_BLOCKED"


ALLOWED_TRANSITIONS: dict[WorkflowState, set[WorkflowState]] = {
    WorkflowState.SURVIVOR: {
        WorkflowState.DEDUPE_CLEAR,
        WorkflowState.DO_NOT_SUBMIT,
        WorkflowState.DEDUPE_UNKNOWN,
    },
    WorkflowState.DEDUPE_CLEAR: {
        WorkflowState.LOCAL_LAB_VERIFIED,
        WorkflowState.THROTTLE_BLOCKED,
    },
    WorkflowState.LOCAL_LAB_VERIFIED: {
        WorkflowState.PACKET_READY,
        WorkflowState.THROTTLE_BLOCKED,
    },
    WorkflowState.PACKET_READY: {
        WorkflowState.HUMAN_APPROVED,
        WorkflowState.THROTTLE_BLOCKED,
    },
    WorkflowState.HUMAN_APPROVED: {
        WorkflowState.SUBMITTED_MANUAL,
        WorkflowState.THROTTLE_BLOCKED,
    },
    WorkflowState.SUBMITTED_MANUAL: set(),
    WorkflowState.DO_NOT_SUBMIT: set(),
    WorkflowState.DEDUPE_UNKNOWN: {
        WorkflowState.DEDUPE_CLEAR,
        WorkflowState.DO_NOT_SUBMIT,
    },
    WorkflowState.THROTTLE_BLOCKED: {
        WorkflowState.PACKET_READY,
    },
}


class WorkflowTransitionError(RuntimeError):
    """Raised on illegal state skips or active throttle/rejection circuit breakers."""


@dataclass(frozen=True)
class ProgramLimits:
    """Hard program throttle and rejection-rate circuit-breaker thresholds."""

    wf_pending_cap: int = 10
    wf_fp_7d_limit: int = 5
    wf_ai_hallucinated_30d_ban: int = 2
    wf_ai_hallucinated_perm_ban: int = 4
    ps_min_reports_for_ratio: int = 10
    ps_rejection_ratio_limit: float = 0.50
    ps_ai_assumption_cooldown_days: int = 7


@dataclass(frozen=True)
class CircuitBreakerStatus:
    """Evaluation outcome for a single program's throttle/rejection rules."""

    program: str
    blocked: bool
    reasons: tuple[str, ...]
    cooldown_days: int = 0


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None = None) -> str:
    return (dt or _utc_now()).isoformat()


class WorkflowDB:
    """Persistent SQLite store for finding states, dedupe audit tags, and program metrics."""

    def __init__(self, db_path: Path | str, limits: ProgramLimits | None = None) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.limits = limits or ProgramLimits()
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> WorkflowDB:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS findings (
                finding_id TEXT PRIMARY KEY,
                plugin_slug TEXT NOT NULL,
                state TEXT NOT NULL,
                stamp TEXT NOT NULL DEFAULT '',
                re_audit_watch TEXT NOT NULL DEFAULT '',
                dedupe_verdict TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS state_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id TEXT NOT NULL,
                from_state TEXT,
                to_state TEXT NOT NULL,
                actor TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS submission_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                program TEXT NOT NULL,
                outcome TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def register_survivor(self, finding_id: str, plugin_slug: str) -> None:
        """Insert a new finding at initial SURVIVOR state if not already registered."""
        now = _iso()
        cur = self._conn.execute(
            "SELECT finding_id FROM findings WHERE finding_id = ?",
            (finding_id,),
        )
        if cur.fetchone() is not None:
            return
        self._conn.execute(
            """
            INSERT INTO findings (finding_id, plugin_slug, state, updated_at)
            VALUES (?, ?, ?, ?)
            """,
            (finding_id, plugin_slug, WorkflowState.SURVIVOR.value, now),
        )
        self._conn.execute(
            """
            INSERT INTO state_history (finding_id, from_state, to_state, actor, note, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (finding_id, None, WorkflowState.SURVIVOR.value, "cog5", "Registered static survivor", now),
        )
        self._conn.commit()

    def get_state(self, finding_id: str) -> WorkflowState:
        row = self._conn.execute(
            "SELECT state FROM findings WHERE finding_id = ?",
            (finding_id,),
        ).fetchone()
        if row is None:
            raise KeyError(f"Unknown finding_id: {finding_id}")
        return WorkflowState(row["state"])

    def get_record(self, finding_id: str) -> dict[str, Any]:
        row = self._conn.execute(
            "SELECT * FROM findings WHERE finding_id = ?",
            (finding_id,),
        ).fetchone()
        if row is None:
            raise KeyError(f"Unknown finding_id: {finding_id}")
        return dict(row)

    def transition(
        self,
        finding_id: str,
        target: WorkflowState,
        *,
        actor: str = "cog6",
        note: str = "",
        program: str | None = None,
        stamp: str | None = None,
        re_audit_watch: str | None = None,
        dedupe_verdict: str | None = None,
    ) -> WorkflowState:
        """Advance finding state strictly following ALLOWED_TRANSITIONS and circuit breakers."""
        current = self.get_state(finding_id)
        if target not in ALLOWED_TRANSITIONS[current]:
            raise WorkflowTransitionError(
                f"Illegal state transition for {finding_id}: {current.value} -> {target.value}"
            )

        if program and target in {WorkflowState.PACKET_READY, WorkflowState.HUMAN_APPROVED}:
            breaker = self.check_circuit_breaker(program)
            if breaker.blocked:
                raise WorkflowTransitionError(
                    f"Circuit breaker blocked {finding_id} for {program}: {'; '.join(breaker.reasons)}"
                )

        now = _iso()
        updates = ["state = ?", "updated_at = ?"]
        params: list[Any] = [target.value, now]
        if stamp is not None:
            updates.append("stamp = ?")
            params.append(stamp)
        if re_audit_watch is not None:
            updates.append("re_audit_watch = ?")
            params.append(re_audit_watch)
        if dedupe_verdict is not None:
            updates.append("dedupe_verdict = ?")
            params.append(dedupe_verdict)
        params.append(finding_id)

        self._conn.execute(f"UPDATE findings SET {', '.join(updates)} WHERE finding_id = ?", params)
        self._conn.execute(
            """
            INSERT INTO state_history (finding_id, from_state, to_state, actor, note, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (finding_id, current.value, target.value, actor, note, now),
        )
        self._conn.commit()
        return target

    def record_submission_event(
        self,
        program: str,
        outcome: str,
        *,
        occurred_at: datetime | None = None,
    ) -> None:
        """Record program submission outcome: pending|accepted|rejected|fp|ai_hallucinated|ai_assumption."""
        self._conn.execute(
            """
            INSERT INTO submission_events (program, outcome, created_at)
            VALUES (?, ?, ?)
            """,
            (program.lower(), outcome.lower(), _iso(occurred_at)),
        )
        self._conn.commit()

    def check_circuit_breaker(self, program: str, *, now: datetime | None = None) -> CircuitBreakerStatus:
        """Evaluate Wordfence and Patchstack throttle & rejection-rate circuit breakers."""
        prog = program.lower()
        ref_now = now or _utc_now()
        cutoff_7d = (ref_now - timedelta(days=7)).isoformat()
        reasons: list[str] = []
        cooldown = 0

        if prog == "wordfence":
            pending = self._count_events(prog, "pending")
            fp_7d = self._count_events(prog, "fp", since=cutoff_7d)
            ai_hall = self._count_events(prog, "ai_hallucinated")
            if pending >= self.limits.wf_pending_cap:
                reasons.append(f"Wordfence pending cap reached ({pending}/{self.limits.wf_pending_cap})")
            if fp_7d >= self.limits.wf_fp_7d_limit:
                reasons.append(f"Wordfence false-positive 7d throttle tripped ({fp_7d}/{self.limits.wf_fp_7d_limit})")
                cooldown = max(cooldown, 7)
            if ai_hall >= self.limits.wf_ai_hallucinated_perm_ban:
                reasons.append(
                    f"Wordfence permanent ban risk ({ai_hall} AI-hallucinated reports >= {self.limits.wf_ai_hallucinated_perm_ban})"
                )
                cooldown = max(cooldown, 3650)
            elif ai_hall >= self.limits.wf_ai_hallucinated_30d_ban:
                reasons.append(
                    f"Wordfence 30-day ban threshold reached ({ai_hall} AI-hallucinated reports >= {self.limits.wf_ai_hallucinated_30d_ban})"
                )
                cooldown = max(cooldown, 30)

        elif prog == "patchstack":
            accepted = self._count_events(prog, "accepted")
            rejected = self._count_events(prog, "rejected")
            total = accepted + rejected
            if total >= self.limits.ps_min_reports_for_ratio:
                ratio = rejected / total
                if ratio >= self.limits.ps_rejection_ratio_limit:
                    reasons.append(
                        f"Patchstack rejection-rate cooldown triggered ({rejected}/{total} = {ratio:.0%} >= 50%)"
                    )
                    cooldown = max(cooldown, 30)
            ai_assumption_recent = self._count_events(prog, "ai_assumption", since=cutoff_7d)
            if ai_assumption_recent > 0:
                reasons.append(
                    f"Patchstack 1-week AI-assumption cooldown active ({ai_assumption_recent} recent event(s))"
                )
                cooldown = max(cooldown, self.limits.ps_ai_assumption_cooldown_days)

        return CircuitBreakerStatus(
            program=prog,
            blocked=bool(reasons),
            reasons=tuple(reasons),
            cooldown_days=cooldown,
        )

    def _count_events(self, program: str, outcome: str, *, since: str | None = None) -> int:
        if since:
            row = self._conn.execute(
                """
                SELECT COUNT(*) AS c FROM submission_events
                WHERE program = ? AND outcome = ? AND created_at >= ?
                """,
                (program, outcome, since),
            ).fetchone()
        else:
            row = self._conn.execute(
                """
                SELECT COUNT(*) AS c FROM submission_events
                WHERE program = ? AND outcome = ?
                """,
                (program, outcome),
            ).fetchone()
        return int(row["c"]) if row else 0
