"""Data models and loaders for Cog 6 upstream artifacts."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SurvivorFinding:
    """Static finding emitted by Cog 5 (`survivor_finding.json` / `survivors.jsonl`)."""

    finding_id: str
    plugin_slug: str
    version: str
    file_path: str
    line_start: int
    line_end: int
    sink_type: str
    missing_control: str
    auth_context: str
    cwe_candidate: str
    code_slice: str
    software_name: str = ""
    vulnerability_type: str = ""
    reachability_rationale: str = ""
    impact_summary: str = ""
    keywords: tuple[str, ...] = field(default_factory=tuple)
    # Report §3 rich schema, carried through from Cog 5 (not recomputed).
    triage_mode: str = "unknown"
    engine_set: tuple[str, ...] = field(default_factory=tuple)
    config_fingerprint: str = ""
    reachability_evaluated: bool = False
    entrypoint: str = ""
    actor: str = "unknown"
    guards_observed: tuple[dict, ...] = field(default_factory=tuple)
    solver_provenance: dict = field(default_factory=dict)
    verdict: str = "unknown"
    # Evidence planes carried only when present in the source record;
    # loaders must never fabricate them.
    documented_usage_and_configuration: str = ""
    remediation: str = ""
    unknown_fields: tuple[str, ...] = field(default_factory=tuple)
    score: float | None = None
    path_id: str = ""
    hypothesis_id: str = ""
    dynamic_verdict: str = "unknown"
    lab_receipt: dict = field(default_factory=dict)
    poc_text: str = ""
    poc_environment: str = ""

    @property
    def display_name(self) -> str:
        return self.software_name or self.plugin_slug.replace("-", " ").title()

    @property
    def sink_keywords(self) -> list[str]:
        base = [
            self.plugin_slug,
            self.sink_type,
            self.missing_control,
            Path(self.file_path).name,
        ]
        combined = [*base, *self.keywords]
        seen: set[str] = set()
        result: list[str] = []
        for token in combined:
            cleaned = token.strip()
            if cleaned and cleaned.lower() not in seen:
                seen.add(cleaned.lower())
                result.append(cleaned)
        return result

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SurvivorFinding:
        lines = raw.get("lines")
        line_start = int(raw.get("line_start", lines[0] if isinstance(lines, list) and lines else 1))
        line_end = int(
            raw.get("line_end", lines[1] if isinstance(lines, list) and len(lines) > 1 else line_start)
        )
        if line_end < line_start:
            line_end = line_start
        _absent = tuple(
            name for name in ("auth_context", "cwe_candidate", "verdict", "documented_usage_and_configuration", "remediation")
            if not str(raw.get(name) or "").strip()
        )
        kw_raw = raw.get("keywords", ())
        keywords = tuple(str(k) for k in kw_raw) if isinstance(kw_raw, (list, tuple)) else ()
        return cls(
            finding_id=str(raw["finding_id"]),
            plugin_slug=str(raw["plugin_slug"]),
            version=str(raw["version"]),
            file_path=str(raw["file_path"]),
            line_start=line_start,
            line_end=line_end,
            sink_type=str(raw.get("sink_type", "unknown")),
            missing_control=str(raw.get("missing_control", "unknown")),
            auth_context=str(raw.get("auth_context") or "unknown"),
            cwe_candidate=str(raw.get("cwe_candidate") or "unknown"),
            code_slice=str(raw.get("code_slice", "")),
            software_name=str(raw.get("software_name", "")),
            vulnerability_type=str(raw.get("vulnerability_type", "")),
            reachability_rationale=str(raw.get("reachability_rationale", "")),
            impact_summary=str(raw.get("impact_summary", "")),
            keywords=keywords,
            triage_mode=str(raw.get("triage_mode", "unknown")),
            engine_set=tuple(str(x) for x in raw.get("engine_set", ()) or ()),
            config_fingerprint=str(raw.get("config_fingerprint", "")),
            reachability_evaluated=bool(raw.get("reachability_evaluated", False)),
            entrypoint=str(raw.get("entrypoint") or raw.get("entry_point", "")),
            actor=str(raw.get("actor") or raw.get("auth_context") or "unknown"),
            guards_observed=tuple(dict(g) for g in raw.get("guards_observed", ()) or () if isinstance(g, dict)),
            solver_provenance=dict(raw.get("solver_provenance") or {}),
            verdict=str(raw.get("verdict") or "unknown"),
            documented_usage_and_configuration=str(raw.get("documented_usage_and_configuration") or ""),
            remediation=str(raw.get("remediation") or ""),
            unknown_fields=_absent,
            score=float(raw["score"]) if isinstance(raw.get("score"), (int, float)) else None,
            path_id=str(raw.get("path_id", "")),
            hypothesis_id=str(raw.get("hypothesis_id") or ""),
            dynamic_verdict=str(raw.get("dynamic_verdict") or "unknown"),
            lab_receipt=dict(raw.get("lab_receipt") or {}) if isinstance(raw.get("lab_receipt") or {}, dict) else {},
            poc_text=str(raw.get("poc_text") or ""),
            poc_environment=str(raw.get("poc_environment") or ""),
        )


@dataclass(frozen=True)
class EligibilityDecision:
    """Program scope and eligibility gate emitted by Cog 2 (`eligibility_decision.json`)."""

    eligible_programs: tuple[str, ...]
    in_scope_flag: bool
    version_bounds: str = ""
    exclusion_reason: str = ""
    policy_snapshot_at: str = ""
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> EligibilityDecision:
        programs = raw.get("eligible_programs", ())
        return cls(
            eligible_programs=tuple(str(p).lower() for p in programs),
            in_scope_flag=raw.get("in_scope_flag") is True,
            version_bounds=str(raw.get("version_bounds", "")),
            exclusion_reason=str(raw.get("exclusion_reason", "")),
            policy_snapshot_at=str(raw.get("policy_snapshot_at", "")),
            raw=dict(raw),
        )


@dataclass(frozen=True)
class WorkspaceManifest:
    """Offline source snapshot metadata emitted by Cog 1 (`workspace_manifest.json`)."""

    workspace_id: str
    archive_sha256: str
    repo_url: str = ""
    wp_target_version: str = ""
    vcs_ref: str = "HEAD"
    file_index: tuple[str, ...] = field(default_factory=tuple)
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def permalink_for(self, file_path: str, line_start: int, line_end: int | None = None) -> str:
        """Build a read-only code reference URL pinned to vcs_ref when repo_url is present."""
        rel = file_path.lstrip("/")
        if not self.repo_url:
            return f"local://{self.workspace_id}/{rel}#L{line_start}"
        base = self.repo_url.rstrip("/")
        line_anchor = f"L{line_start}" if not line_end or line_end == line_start else f"L{line_start}-L{line_end}"
        return f"{base}/blob/{self.vcs_ref}/{rel}#{line_anchor}"

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> WorkspaceManifest:
        files = raw.get("file_index", ())
        return cls(
            workspace_id=str(raw.get("workspace_id", "local-ws")),
            archive_sha256=str(raw.get("archive_sha256", "")),
            repo_url=str(raw.get("repo_url", "")),
            wp_target_version=str(raw.get("wp_target_version", "")),
            vcs_ref=str(raw.get("vcs_ref", "HEAD")),
            file_index=tuple(str(f) for f in files),
            raw=dict(raw),
        )


def load_survivors(path: Path | str) -> list[SurvivorFinding]:
    """Load `SurvivorFinding` records from JSONL or a JSON array/object."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if file_path.suffix.lower() == ".jsonl":
        items = [json.loads(line) for line in text.splitlines() if line.strip()]
    else:
        parsed = json.loads(text)
        items = parsed if isinstance(parsed, list) else [parsed]
    return [SurvivorFinding.from_dict(item) for item in items]


def load_eligibility(path: Path | str) -> EligibilityDecision:
    """Load Cog 2 `eligibility_decision.json`."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return EligibilityDecision.from_dict(raw)


def load_manifest(path: Path | str) -> WorkspaceManifest:
    """Load Cog 1 `workspace_manifest.json`."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return WorkspaceManifest.from_dict(raw)
