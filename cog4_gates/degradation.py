"""Structured degradation recording for optional/fallback evidence planes.

Optional evidence planes (graph corroboration, proof producers, detector
annotators, taint/escaping planes) must never break the fail-closed kill
path, but coverage loss has to be observable. Every swallowed failure is
therefore recorded as a structured degradation entry
(``degraded/component/reason/message``) instead of being silently
dropped.

Typed exceptions exist for our own optional-plane code so callers can
distinguish "plane unavailable" (expected, recorded) from unexpected
bugs. Behavior (pass/continue) is unchanged; only observability changes.
"""
from __future__ import annotations

from typing import Any


class OptionalPlaneError(RuntimeError):
    """Base for errors from optional evidence plane code."""


class GraphOpenError(OptionalPlaneError):
    """Raised when the optional Cog 3 graph DB cannot be opened."""


class ProofPlaneError(OptionalPlaneError):
    """Raised when a proof plane producer fails."""


class DetectorAnnotatorError(OptionalPlaneError):
    """Raised when detector annotators cannot attach."""


def degradation_entry(component: str, exc: BaseException) -> dict[str, Any]:
    """Build a structured degradation record from a caught exception."""
    return {
        "degraded": True,
        "component": component,
        "reason": type(exc).__name__,
        "message": str(exc) or type(exc).__name__,
    }


class DegradationLog:
    """Append-only structured log of optional-plane degradations."""

    def __init__(self) -> None:
        self._entries: list[dict[str, Any]] = []

    def record(self, component: str, exc: BaseException) -> None:
        self._entries.append(degradation_entry(component, exc))

    def extend(self, entries: list[dict[str, Any]]) -> None:
        self._entries.extend(entries)

    def to_list(self) -> list[dict[str, Any]]:
        return list(self._entries)

    def reset(self) -> None:
        self._entries.clear()


#: Process-wide default log. Pipeline runs snapshot it (see
#: cog4_gates.pipeline.run_cog4_pipeline) so each run's summary only
#: reports degradations that happened during that run.
DEGRADATION_LOG = DegradationLog()


def record_degradation(component: str, exc: BaseException) -> None:
    """Record a degradation (component, exception) into the default log."""
    DEGRADATION_LOG.record(component, exc)


def get_degradations() -> list[dict[str, Any]]:
    """Return all recorded degradation entries (newest last)."""
    return DEGRADATION_LOG.to_list()
