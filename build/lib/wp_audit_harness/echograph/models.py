"""EchoGraph core models (Phase 0 contracts).

Stdlib only. These dataclasses mirror schema/echograph/*.schema.json.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from typing import Any

ACTORS = ("anonymous", "subscriber", "contributor", "author",
          "editor", "administrator", "cron", "cli")

CLASSES = ("sqli", "xss", "unauthorized_state_write", "csrf", "ssrf",
           "path_traversal", "file_inclusion", "command_injection",
           "unsafe_deserialization", "open_redirect", "header_injection")

STATES = ("proposed", "reachable", "controlled", "context_breaking",
          "proven", "refuted", "unreached", "blocked")

OBLIGATIONS = ("O1", "O2", "O3", "O4", "O5", "O6")

GUARD_EXPECTATIONS = ("capability", "nonce_only", "capability_and_nonce",
                      "permission_callback", "token",
                      "nonce_admin_only", "none_observed", "unknown")


@dataclass
class Hypothesis:
    hypothesis_id: str
    plugin_slug: str
    plugin_version: str
    source_sha256: str
    vuln_class: str
    entrypoint_kind: str
    entrypoint_id: str
    source_path: str
    actor: str
    sink_kind: str
    sink_site: str
    context: str
    guard_expectation: str = "unknown"
    state: str = "proposed"
    log_odds: float = 0.0
    prior: dict[str, Any] = field(default_factory=dict)
    static_path: tuple[str, ...] = ()
    storage_chain: tuple[str, ...] = ()
    genome_constraints: dict[str, Any] = field(default_factory=dict)
    manifest: dict[str, Any] = field(default_factory=dict)

    def validate(self) -> None:
        problems = []
        for name in ("hypothesis_id", "plugin_slug", "plugin_version",
                     "entrypoint_kind", "entrypoint_id", "source_path",
                     "sink_kind", "sink_site", "context"):
            if not str(getattr(self, name)).strip():
                problems.append(name + " must be non-empty")
        if self.actor not in ACTORS:
            problems.append("actor must be one of " + ", ".join(ACTORS))
        if self.vuln_class not in CLASSES:
            problems.append("vuln_class must be one of " + ", ".join(CLASSES))
        if self.state not in STATES:
            problems.append("state must be one of " + ", ".join(STATES))
        if self.guard_expectation not in GUARD_EXPECTATIONS:
            problems.append("guard_expectation is not a known value")
        if problems:
            raise ValueError("; ".join(problems[:8]))

    @property
    def canonical_key(self) -> str:
        parts = [self.plugin_slug, self.entrypoint_kind, self.entrypoint_id,
                 self.source_path, self.sink_site, self.context,
                 self.actor, ">".join(self.storage_chain)]
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        data = asdict(self)
        data["canonical_key"] = self.canonical_key
        return data
