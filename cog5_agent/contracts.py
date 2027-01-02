"""WordPress helper contract truth table, token budget tracking, and deterministic retries."""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, TypeVar

from .schemas import DISPROOF_CHECK_NAMES, SchemaValidationError

T = TypeVar("T")

DISPROOF_CHECKS: tuple[str, ...] = DISPROOF_CHECK_NAMES
DEFAULT_SLICE_TOKEN_CAP = 2500
DEFAULT_PLUGIN_TOKEN_BUDGET = 20000
MAX_PLUGIN_TOKEN_BUDGET = 1_000_000
MAX_CONTEXT_LINES = 100
_CONTRACTS_PATH = Path(__file__).with_name("wp_helper_contracts.json")


class BudgetExceededError(RuntimeError):
    """Raised when a plugin auditing run exceeds its configured token budget."""


def estimate_tokens(text: str) -> int:
    """Deterministic chars-to-tokens estimate (approx 4 characters per token)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def load_wp_helper_contracts(path: Path | None = None) -> dict[str, Any]:
    """Load the compact WordPress core helper contract truth table."""
    target = path or _CONTRACTS_PATH
    with target.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return data


def format_contracts_digest(contracts: dict[str, Any] | None = None) -> str:
    """Render a compact single-block prompt digest of WordPress helper contracts."""
    data = contracts if contracts is not None else load_wp_helper_contracts()
    lines = ["WORDPRESS HELPER TRUTH TABLE (source: php-stubs/wordpress-stubs):"]
    for inv in data.get("invariants", []):
        lines.append(f"- INVARIANT: {inv}")
    for name, info in data.get("helpers", {}).items():
        flags = []
        if info.get("provides_authz"):
            flags.append("authz")
        if info.get("prevents_csrf"):
            flags.append("csrf")
        if info.get("prevents_sqli"):
            flags.append("sqli")
        if info.get("prevents_xss"):
            flags.append("xss")
        flag_str = ",".join(flags) if flags else "none"
        lines.append(f"- {name} [{info.get('category', 'helper')} | mitigates: {flag_str}]: {info.get('note', '')}")
    return "\n".join(lines)


def contracts_digest_hash(contracts: dict[str, Any] | None = None) -> str:
    """Stable provenance hash of the rendered contracts digest (S6 Option A: consumed as a stamp)."""
    return hashlib.sha256(format_contracts_digest(contracts).encode("utf-8")).hexdigest()


@dataclass
class TokenBudgetTracker:
    """Per-plugin deterministic token budget tracker."""

    max_tokens: int = DEFAULT_PLUGIN_TOKEN_BUDGET
    used_tokens: int = 0
    events: list[dict[str, Any]] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        if (
            type(self.max_tokens) is not int
            or not 1 <= self.max_tokens <= MAX_PLUGIN_TOKEN_BUDGET
        ):
            raise ValueError(
                f"max_tokens must be an integer between 1 and {MAX_PLUGIN_TOKEN_BUDGET}"
            )

    @property
    def remaining(self) -> int:
        with self._lock:
            return max(0, self.max_tokens - self.used_tokens)

    def can_afford(self, tokens: int) -> bool:
        with self._lock:
            return (self.used_tokens + max(0, tokens)) <= self.max_tokens

    def charge(self, tokens: int, context: str = "") -> int:
        cost = max(0, int(tokens))
        with self._lock:
            if self.used_tokens + cost > self.max_tokens:
                raise BudgetExceededError(
                    f"Token budget exceeded on '{context}': requested {cost}, "
                    f"used {self.used_tokens}, cap {self.max_tokens}"
                )
            self.used_tokens += cost
            self.events.append({"context": context, "tokens": cost, "total": self.used_tokens})
            return self.used_tokens


class RetryExecutor:
    """Deterministic retry wrapper for schema/validation errors."""

    def __init__(self, max_retries: int = 2) -> None:
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        self.max_retries = max_retries
        self.retry_count = 0

    def run(self, fn: Callable[[int], T], retryable: tuple[type[Exception], ...] = (SchemaValidationError,)) -> T:
        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                return fn(attempt)
            except retryable as exc:
                last_error = exc
                if attempt < self.max_retries:
                    self.retry_count += 1
                    continue
                raise
        assert last_error is not None  # pragma: no cover
        raise last_error
