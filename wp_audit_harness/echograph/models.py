"""EchoGraph core models (Phase 0 contracts).

Stdlib only. These dataclasses mirror schema/echograph/*.schema.json.
"""
from __future__ import annotations

import hashlib
import json
import re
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


def normalize_plugin_slug(slug: str) -> str:
    normalized = str(slug).strip().lower()
    if not normalized or not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", normalized):
        raise ValueError("plugin slug must be a normalized WordPress slug")
    return normalized


def _identity(prefix: str, *parts: str) -> str:
    payload = json.dumps(parts, ensure_ascii=False, separators=(",", ":"))
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]
    return prefix + "-" + digest


def plugin_identity(slug: str) -> str:
    return _identity("P", normalize_plugin_slug(slug))


def source_version_identity(slug: str, version: str,
                            source_sha256: str) -> str:
    return _identity("SV", normalize_plugin_slug(slug),
                     str(version or "unknown").strip(),
                     str(source_sha256 or "").lower())


def occurrence_identity(source_id: str, candidate_key: str) -> str:
    return _identity("OCC", source_id, candidate_key)


def evidence_identity(owner_id: str, evidence_ref: str) -> str:
    return _identity("E", owner_id, evidence_ref)


def report_identity(root_cause_id: str, report_key: str) -> str:
    return _identity("R", root_cause_id, report_key)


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

    @property
    def plugin_id(self) -> str:
        return plugin_identity(self.plugin_slug)

    @property
    def source_version_id(self) -> str:
        return source_version_identity(
            self.plugin_slug, self.plugin_version, self.source_sha256)

    @property
    def root_cause_id(self) -> str:
        return _identity("RC", self.canonical_key)

    @property
    def occurrence_id(self) -> str:
        return occurrence_identity(self.source_version_id, self.canonical_key)

    def obligation_identity(self, obligation_code: str) -> str:
        return _identity("OB", self.occurrence_id, obligation_code)

    def validate(self) -> None:
        problems = []
        for name in ("hypothesis_id", "plugin_slug", "plugin_version",
                     "entrypoint_kind", "entrypoint_id", "source_path",
                     "sink_kind", "sink_site", "context"):
            if not str(getattr(self, name)).strip():
                problems.append(name + " must be non-empty")
        try:
            normalize_plugin_slug(self.plugin_slug)
        except ValueError:
            problems.append("plugin_slug must be a normalized WordPress slug")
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
        parts = [normalize_plugin_slug(self.plugin_slug), self.entrypoint_kind,
                 self.entrypoint_id,
                 self.source_path, self.sink_site, self.context,
                 self.actor, ">".join(self.storage_chain)]
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        data = asdict(self)
        data["canonical_key"] = self.canonical_key
        data["plugin_id"] = self.plugin_id
        data["source_version_id"] = self.source_version_id
        data["occurrence_id"] = self.occurrence_id
        data["root_cause_id"] = self.root_cause_id
        return data
