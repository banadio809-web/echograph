"""Versioned run state and shared stage-operation contract for the harness."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, TypeVar

RUN_SCHEMA_VERSION = "1.0.0"


def _warn_mock_surface(triage_mode: Any, surface: str) -> None:
    from .pipeline import warn_if_mock_triage
    warn_if_mock_triage(triage_mode, surface=surface)

_AUDIT_RUN_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schema" / "audit_run.schema.json"

def _validate_manifest_against_schema(manifest: dict[str, Any]) -> None:
    """Fail-closed check against schema/audit_run.schema.json via the plane (S8)."""
    from policies.loader import PolicyLoadError, PolicyValidationError, validate_document

    try:
        validate_document(manifest, _AUDIT_RUN_SCHEMA_PATH, label="audit run manifest")
    except (PolicyLoadError, PolicyValidationError) as exc:
        raise RunContractError(f"Run manifest violates audit_run.schema.json: {exc}") from exc
STAGE_ORDER = ("cog1", "cog2", "cog3", "cog4", "cog5", "cog6")
STAGE_PREREQUISITES: dict[str, tuple[str, ...]] = {
    "cog1": (),
    "cog2": ("cog1",),
    "cog3": ("cog2",),
    "cog4": ("cog3",),
    "cog5": ("cog4",),
    "cog6": ("cog5",),
}
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
T = TypeVar("T")


class RunContractError(ValueError):
    """A run or artifact violates the versioned stage contract."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _validate_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
        raise RunContractError("run_id must contain 1–128 letters, digits, '.', '_' or '-'.")
    return run_id


def _bounded_integer_argument(
    arguments: dict[str, Any], name: str, default: int, minimum: int, maximum: int
) -> int:
    value = arguments.get(name, default)
    if type(value) is not int or not minimum <= value <= maximum:
        raise RunContractError(
            f"{name} must be an integer between {minimum} and {maximum}."
        )
    return value


def hash_path(path: Path) -> tuple[str, int]:
    """Return a stable SHA-256 and byte count for a file or regular-file tree."""
    target = Path(path)
    if target.is_symlink():
        raise RunContractError(f"Symlink artifacts are not allowed: {target}")
    if target.is_file():
        digest = hashlib.sha256()
        size = 0
        with target.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
                size += len(block)
        return digest.hexdigest(), size
    if not target.is_dir():
        raise RunContractError(f"Artifact does not exist or is not a regular file/directory: {target}")

    root = target.resolve()
    digest = hashlib.sha256()
    total_size = 0
    for current, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        symlink_dirs = [name for name in dirnames if (current_path / name).is_symlink()]
        if symlink_dirs:
            raise RunContractError(f"Symlink directory in directory artifact: {current_path / symlink_dirs[0]}")
        dirnames[:] = sorted(dirnames)
        for name in sorted(filenames):
            file_path = current_path / name
            if file_path.is_symlink() or not file_path.is_file():
                raise RunContractError(f"Non-regular file in directory artifact: {file_path}")
            relative = file_path.relative_to(root).as_posix().encode("utf-8")
            file_hash = hashlib.sha256()
            file_size = 0
            with file_path.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    file_hash.update(block)
                    file_size += len(block)
            digest.update(len(relative).to_bytes(4, "big"))
            digest.update(relative)
            digest.update(file_size.to_bytes(8, "big"))
            digest.update(file_hash.digest())
            total_size += file_size
    return digest.hexdigest(), total_size


def validate_run_manifest(manifest: dict[str, Any]) -> None:
    """Validate the required stable shape without requiring jsonschema."""
    if not isinstance(manifest, dict):
        raise RunContractError("Run manifest must be a JSON object.")
    required = {
        "schema_version", "run_id", "created_at", "updated_at", "status",
        "plugin", "stages", "artifacts", "versions", "cache_provenance",
        "coverage", "warnings", "receipt_chain", "execution",
    }
    missing = sorted(required - manifest.keys())
    if missing:
        raise RunContractError(f"Run manifest missing required fields: {', '.join(missing)}")
    if manifest["schema_version"] != RUN_SCHEMA_VERSION:
        raise RunContractError(f"Unsupported run schema version: {manifest['schema_version']!r}")
    _validate_run_id(manifest["run_id"])
    if manifest["status"] not in {"in_progress", "completed", "incomplete", "failed"}:
        raise RunContractError(f"Invalid run status: {manifest['status']!r}")
    if not isinstance(manifest["plugin"], dict) or not isinstance(manifest["stages"], dict):
        raise RunContractError("Run manifest plugin and stages must be objects.")
    if not isinstance(manifest["artifacts"], dict):
        raise RunContractError("Run manifest artifacts must be an object.")
    if not isinstance(manifest["execution"], dict) or type(manifest["execution"].get("offline")) is not bool:
        raise RunContractError("Run manifest execution.offline must be a boolean.")
    for stage in STAGE_ORDER:
        record = manifest["stages"].get(stage)
        if not isinstance(record, dict) or record.get("status") not in {
            "pending", "running", "succeeded", "incomplete", "failed", "skipped"
        }:
            raise RunContractError(f"Run manifest has an invalid or missing stage record: {stage}")
    for name, artifact in manifest["artifacts"].items():
        if not isinstance(name, str) or not isinstance(artifact, dict):
            raise RunContractError("Artifact references must be named objects.")
        if not all(key in artifact for key in ("type", "path", "sha256", "size_bytes", "stage")):
            raise RunContractError(f"Artifact reference {name!r} is incomplete.")
        if not re.fullmatch(r"[0-9a-f]{64}", str(artifact["sha256"])):
            raise RunContractError(f"Artifact {name!r} has an invalid SHA-256.")
    _validate_manifest_against_schema(manifest)


@dataclass
class RunEvidence:
    """Mutable validated state for one audit run and its versioned artifacts."""

    root: Path
    manifest: dict[str, Any]
    stage_event_callback: Callable[[str, str, dict[str, Any] | None], None] | None = field(
        default=None, repr=False, compare=False
    )

    @classmethod
    def create(
        cls,
        root: Path,
        *,
        run_id: str | None = None,
        offline: bool = True,
        stop_after: str = "cog6",
        harness_version: str = "1.0.0",
    ) -> RunEvidence:
        root = Path(root).resolve()
        root.mkdir(parents=True, exist_ok=True)
        resolved_id = _validate_run_id(run_id or uuid.uuid4().hex)
        now = _utc_now()
        stages = {
            name: {
                "status": "pending",
                "started_at": None,
                "finished_at": None,
                "artifacts": [],
                "coverage": {},
                "warnings": [],
            }
            for name in STAGE_ORDER
        }
        manifest: dict[str, Any] = {
            "schema_version": RUN_SCHEMA_VERSION,
            "run_id": resolved_id,
            "created_at": now,
            "updated_at": now,
            "status": "in_progress",
            "plugin": {
                "slug": "",
                "version": "",
                "source_sha256": "",
                "workspace_sha256": "",
            },
            "stages": stages,
            "artifacts": {},
            "versions": {
                "harness": harness_version,
                "python": os.sys.version.split()[0],
                "gate_source_sha256": "",
                "wp_stub_contract_version": "unknown",
                "external_tools": {},
            },
            "cache_provenance": {},
            "coverage": {"status": "unknown", "mode": "not_started", "details": {}},
            "warnings": [],
            "receipt_chain": {"status": "not_started", "verified": None, "components": {}},
            "execution": {"offline": offline, "stop_after": stop_after},
        }
        state = cls(root=root, manifest=manifest)
        state.write()
        return state

    @classmethod
    def load(cls, root: Path, *, verify_hashes: bool = True) -> RunEvidence:
        root = Path(root).resolve()
        path = root / "run_manifest.json"
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RunContractError(f"Cannot load run manifest at {path}: {exc}") from exc
        validate_run_manifest(manifest)
        state = cls(root=root, manifest=manifest)
        if verify_hashes:
            for name, artifact in manifest["artifacts"].items():
                artifact_path = state.resolve_artifact(artifact["path"])
                actual_hash, actual_size = hash_path(artifact_path)
                if actual_hash != artifact["sha256"] or actual_size != artifact["size_bytes"]:
                    raise RunContractError(f"Artifact {name!r} hash or size does not match the manifest.")
        return state

    @property
    def run_id(self) -> str:
        return str(self.manifest["run_id"])

    @property
    def manifest_path(self) -> Path:
        return self.root / "run_manifest.json"

    def resolve_artifact(self, relative_path: str) -> Path:
        candidate = (self.root / relative_path).resolve()
        try:
            candidate.relative_to(self.root)
        except ValueError as exc:
            raise RunContractError(f"Artifact path escapes the run directory: {relative_path!r}") from exc
        return candidate

    def start_stage(self, stage: str, *, required_artifacts: tuple[str, ...] = ()) -> None:
        if stage not in STAGE_ORDER:
            raise RunContractError(f"Unknown stage: {stage!r}")
        for prerequisite in STAGE_PREREQUISITES[stage]:
            status = self.manifest["stages"][prerequisite]["status"]
            if status not in {"succeeded", "incomplete"}:
                raise RunContractError(
                    f"Stage {stage} requires {prerequisite} to be completed; current status is {status}."
                )
        for name in required_artifacts:
            if name not in self.manifest["artifacts"]:
                raise RunContractError(f"Stage {stage} requires artifact {name!r}.")
            artifact = self.manifest["artifacts"][name]
            actual_hash, actual_size = hash_path(self.resolve_artifact(artifact["path"]))
            if actual_hash != artifact["sha256"] or actual_size != artifact["size_bytes"]:
                raise RunContractError(f"Required artifact {name!r} hash or size no longer matches the manifest.")
        if self.stage_event_callback is not None:
            self.stage_event_callback(stage, "running", {})
        record = self.manifest["stages"][stage]
        record.update(
            status="running",
            started_at=_utc_now(),
            finished_at=None,
            artifacts=[],
            warnings=[],
        )
        self.manifest["status"] = "in_progress"
        self._touch()

    def finish_stage(
        self,
        stage: str,
        *,
        artifacts: dict[str, tuple[Path, str]] | None = None,
        status: str = "succeeded",
        coverage: dict[str, Any] | None = None,
        warnings: list[str] | None = None,
    ) -> None:
        if stage not in STAGE_ORDER or self.manifest["stages"][stage]["status"] != "running":
            raise RunContractError(f"Stage {stage!r} must be running before it can finish.")
        if status not in {"succeeded", "incomplete", "failed", "skipped"}:
            raise RunContractError(f"Invalid terminal stage status: {status!r}")
        artifact_refs = {
            name: self._artifact_reference(name, path, artifact_type, stage)
            for name, (path, artifact_type) in (artifacts or {}).items()
        }
        if self.stage_event_callback is not None:
            self.stage_event_callback(
                stage,
                status,
                {
                    "coverage": coverage or {},
                    "warnings": list(warnings or []),
                    "artifacts": sorted(artifact_refs),
                },
            )
        record = self.manifest["stages"][stage]
        record["status"] = status
        record["finished_at"] = _utc_now()
        record["coverage"] = coverage or {}
        record["warnings"] = list(warnings or [])
        record["artifacts"] = []
        for name in artifact_refs:
            record["artifacts"].append(name)
        self.manifest["artifacts"].update(artifact_refs)
        if warnings:
            self.manifest["warnings"].extend(str(warning) for warning in warnings)
        if status in {"incomplete", "failed"}:
            self.manifest["status"] = "incomplete" if status == "incomplete" else "failed"
        self._touch()

    def register_artifact(self, name: str, path: Path, artifact_type: str, stage: str) -> None:
        if stage not in STAGE_ORDER:
            raise RunContractError(f"Unknown artifact-producing stage: {stage!r}")
        self.manifest["artifacts"][name] = self._artifact_reference(name, path, artifact_type, stage)
        self._touch()

    def _artifact_reference(self, name: str, path: Path, artifact_type: str, stage: str) -> dict[str, Any]:
        target = Path(path)
        if not target.is_absolute():
            target = self.root / target
        if target.is_symlink():
            raise RunContractError(f"Symlink artifacts are not allowed: {target}")
        resolved = target.resolve()
        try:
            relative = resolved.relative_to(self.root)
        except ValueError as exc:
            raise RunContractError(f"Artifact path escapes the run directory: {target}") from exc
        digest, size = hash_path(resolved)
        return {
            "type": artifact_type,
            "path": relative.as_posix(),
            "sha256": digest,
            "size_bytes": size,
            "stage": stage,
        }

    def set_plugin_identity(
        self,
        *,
        slug: str,
        version: str,
        source_sha256: str = "",
        workspace_path: Path | None = None,
    ) -> None:
        plugin = self.manifest["plugin"]
        plugin.update(slug=slug, version=version, source_sha256=source_sha256)
        if workspace_path is not None:
            plugin["workspace_sha256"] = hash_path(workspace_path)[0]
        self._touch()

    def update_metadata(
        self,
        *,
        versions: dict[str, Any] | None = None,
        cache_provenance: dict[str, Any] | None = None,
        coverage: dict[str, Any] | None = None,
        receipt_chain: dict[str, Any] | None = None,
    ) -> None:
        if versions:
            self.manifest["versions"].update(versions)
        if cache_provenance:
            self.manifest["cache_provenance"].update(cache_provenance)
        if coverage:
            self.manifest["coverage"].update(coverage)
        if receipt_chain:
            self.manifest["receipt_chain"].update(receipt_chain)
        self._touch()

    def set_status(self, status: str) -> None:
        if status not in {"in_progress", "completed", "incomplete", "failed"}:
            raise RunContractError(f"Invalid run status: {status!r}")
        self.manifest["status"] = status
        self._touch()

    def skip_pending_stages(self, reason: str) -> None:
        for stage, record in self.manifest["stages"].items():
            if record["status"] == "pending":
                if self.stage_event_callback is not None:
                    self.stage_event_callback(stage, "skipped", {"reason": reason})
                record.update(status="skipped", finished_at=_utc_now(), skip_reason=reason)
        self._touch()

    def _touch(self) -> None:
        self.manifest["updated_at"] = _utc_now()
        self.write()

    def write(self) -> Path:
        validate_run_manifest(self.manifest)
        self.root.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".run_manifest_", suffix=".tmp", dir=self.root)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
                json.dump(self.manifest, stream, indent=2, sort_keys=True)
                stream.write("\n")
            # Windows: a reader/antivirus may briefly hold the target; retry briefly.
            import time as _time
            for _attempt in range(10):
                try:
                    os.replace(tmp_name, self.manifest_path)
                    break
                except PermissionError:
                    if _attempt == 9:
                        raise
                    _time.sleep(0.2)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        return self.manifest_path


def execute_stage_operation(
    state: RunEvidence,
    stage: str,
    operation: Callable[[], T],
    *,
    required_artifacts: tuple[str, ...] = (),
    artifacts: Callable[[T], dict[str, tuple[Path, str]]] | None = None,
    coverage: Callable[[T], dict[str, Any]] | None = None,
    warnings: Callable[[T], list[str]] | None = None,
    status: Callable[[T], str] | None = None,
) -> T:
    """Run one operation through the shared prerequisite and provenance boundary."""
    state.start_stage(stage, required_artifacts=required_artifacts)
    try:
        result = operation()
        state.finish_stage(
            stage,
            artifacts=artifacts(result) if artifacts else None,
            status=status(result) if status else "succeeded",
            coverage=coverage(result) if coverage else None,
            warnings=warnings(result) if warnings else None,
        )
        return result
    except Exception:
        state.finish_stage(stage, status="failed")
        raise


def execute_cog_stage(stage: str, run_dir: Path, arguments: dict[str, Any]) -> dict[str, Any]:
    """Execute exactly one Cog via the single _run_pipeline wiring (S2).

    Translator: maps `arguments` to PipelineConfig(entry_stage=stage,
    stop_after=stage) and wraps the summary with _operation_payload so the
    public stage payload/receipt shape is unchanged.
    """
    from .pipeline import PipelineConfig, _operation_payload, run_pipeline

    if stage not in STAGE_ORDER:
        raise RunContractError(f"Unknown stage: {stage!r}")
    if not isinstance(arguments, dict):
        raise RunContractError("Stage arguments must be a JSON object.")
    if arguments.get("offline", True) is not True:
        raise RunContractError("Stage operations are offline-only; set offline=true or omit it.")
    run_dir = Path(run_dir).resolve()
    # S7: an existing run_receipt.json for a different run_id must be
    # rejected before any stage work begins — never extended silently.
    _existing_receipt = run_dir / "run_receipt.json"
    if _existing_receipt.is_file() and arguments.get("run_id"):
        try:
            _rdoc = json.loads(_existing_receipt.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            _rdoc = None
        if isinstance(_rdoc, dict) and str(_rdoc.get("run_id") or "") and str(_rdoc.get("run_id")) != str(arguments["run_id"]):
            raise RunContractError("run_receipt.json run_id does not match the requested run_id; refusing to extend a foreign receipt.")
    launcher = str(arguments.get("launcher") or "stage_api")
    # cog1 (fresh) validation mirrors the deleted duplicate wiring.
    if stage == "cog1" and (run_dir / "run_manifest.json").exists():
        raise RunContractError(
            "A run manifest already exists here; use a later Cog operation to resume it."
        )
    # run_id identity check happens inside _run_pipeline for resumed stages;
    # for cog1 a mismatch is impossible (fresh create uses the supplied id).
    triage_mode = str(arguments.get("triage_mode", "real"))
    _warn_mock_surface(triage_mode, "stage_api.execute_cog_stage")
    if stage == "cog1":
        plugin_dir = arguments.get("plugin_dir")
        plugin_zip = arguments.get("plugin_zip")
        if bool(plugin_dir) == bool(plugin_zip):
            raise RunContractError("Provide exactly one of plugin_dir or plugin_zip for Cog 1.")
    # Bounded-integer arguments validated here so error type stays RunContractError
    from cog5_agent.contracts import DEFAULT_PLUGIN_TOKEN_BUDGET as _DEF_TOK, MAX_CONTEXT_LINES as _MAX_CTX, MAX_PLUGIN_TOKEN_BUDGET as _MAX_TOK
    max_tokens = _bounded_integer_argument(
        arguments, "max_tokens", _DEF_TOK, 1, _MAX_TOK
    ) if "max_tokens" in arguments else None
    context_lines = _bounded_integer_argument(
        arguments, "context_lines", 12, 0, _MAX_CTX
    ) if "context_lines" in arguments else None
    _prefer = bool(arguments.get("prefer_php_bridge", True))
    _require = bool(arguments.get("require_php_bridge", False))
    if _require and not _prefer:
        raise RunContractError("require_php_bridge and prefer_php_bridge=False are mutually exclusive.")
    # cog1 fresh vs resumed: load prior state inside the pipeline.
    config = PipelineConfig(
        out_dir=run_dir,
        plugin_dir=Path(arguments["plugin_dir"]) if arguments.get("plugin_dir") else None,
        plugin_zip=Path(arguments["plugin_zip"]) if arguments.get("plugin_zip") else None,
        slug=str(arguments["slug"]) if arguments.get("slug") else None,
        expected_version=(str(arguments["expected_version"]) if arguments.get("expected_version") else None),
        offline=True,
        triage_mode=triage_mode,
        prefer_php_bridge=_prefer,
        require_php_bridge=_require,
        allow_python_fallback=bool(arguments.get("allow_python_fallback", True)),
        allow_tree_sitter_fallback=bool(arguments.get("allow_tree_sitter_fallback", False)),
        mvdp_index=Path(arguments["mvdp_index"]) if arguments.get("mvdp_index") else None,
        own_bounty=bool(arguments.get("own_bounty", False)),
        program_policy=Path(arguments["program_policy"]) if arguments.get("program_policy") else None,
        entry_stage=stage,
        stop_after=stage,
        as_of=str(arguments["as_of"]) if arguments.get("as_of") else None,
        run_psalm=bool(arguments.get("run_psalm", False)),
        run_opengrep=bool(arguments.get("run_opengrep", False)),
        run_phpstan=bool(arguments.get("run_phpstan", False)),
        run_php_worker=bool(arguments.get("run_php_worker", False)),
        run_echograph=bool(arguments.get("run_echograph", arguments.get("use_echograph", False))),
        incremental=bool(arguments.get("incremental", False)),
        wordfence_cache=Path(arguments["wordfence_cache"]) if arguments.get("wordfence_cache") else None,
        osv_cache=Path(arguments["osv_cache"]) if arguments.get("osv_cache") else None,
        github_cache=Path(arguments["github_cache"]) if arguments.get("github_cache") else None,
        scaffold_lab_packs=bool(arguments.get("scaffold_lab_packs", False)),
        opengrep_full_sweep=bool(arguments.get("opengrep_full_sweep", False)),
        run_id=str(arguments["run_id"]) if arguments.get("run_id") else None,
        launcher=launcher,
    )
    if max_tokens is not None:
        config.max_tokens = max_tokens
    if context_lines is not None:
        config.context_lines = context_lines
    # rel_files is validated by the pipeline cog4 block via arguments on the
    # old wiring; _run_pipeline reads it from the resume context below.
    summary = run_pipeline(config)
    state = RunEvidence.load(run_dir, verify_hashes=False)
    # evidence: cog2 reasons / cog5 review rows surfaced like the old wiring
    evidence: list[dict[str, Any]] = []
    if stage == "cog2":
        try:
            _operation_payload(state, stage, {}).get("coverage", {}).get("decision")
        except Exception:
            pass
        try:
            import json as _json
            _dec = _json.loads((run_dir / "cog2" / "eligibility_decision.json").read_text(encoding="utf-8"))
            evidence = [{"kind": "eligibility_reason", "text": r} for r in (_dec.get("reasons") or [])[:50]]
        except Exception:
            evidence = []
    elif stage == "cog5":
        try:
            import json as _json
            rq = run_dir / "cog5" / "review_queue.jsonl"
            if rq.is_file():
                evidence = [json.loads(line) for line in rq.read_text(encoding="utf-8").splitlines() if line.strip()][:50]
        except Exception:
            evidence = []
    _summary_payload: dict[str, Any] = dict(summary.stages.get(stage, {}) or {})
    if stage == "cog1":
        _summary_payload = {
            "slug": summary.plugin_slug, "version": summary.plugin_version,
            "disposition": str(_summary_payload.get("disposition", "")),
        }
    elif stage == "cog6":
        _summary_payload = dict(_summary_payload)
        _summary_payload.setdefault("run_receipt_path", str(summary.artifacts.get("run_receipt") or (run_dir / "run_receipt.json")))
    payload = _operation_payload(state, stage, _summary_payload, evidence=evidence)
    payload.setdefault("triage_mode", getattr(summary, "triage_mode", triage_mode))
    if getattr(summary, "mock_warning", None):
        payload.setdefault("mock_warning", summary.mock_warning)
    # S7: payload["run_receipt"] is the truthful status dict on EVERY stage
    # (built by _operation_payload); the path stays available separately.
    payload.setdefault("run_receipt_path", str(summary.artifacts.get("run_receipt") or (run_dir / "run_receipt.json")))
    return payload


# _read_manifest_artifact lives in pipeline.py (the sole Cog wiring);
# re-exported lazily below to avoid a stage_api <-> pipeline import cycle.


def read_manifest_artifact(state: RunEvidence, name: str) -> dict[str, Any]:
    """Single artifact reader — delegates to the canonical pipeline copy."""
    from .pipeline import _read_manifest_artifact as _canonical

    return _canonical(state, name)


def inspect_run(run_dir: Path, run_id: str) -> dict[str, Any]:
    """Return a bounded run summary after validating all registered artifact hashes."""
    state = RunEvidence.load(run_dir)
    if run_id != state.run_id:
        raise RunContractError("run_id does not match the run manifest at run_dir.")
    stages: dict[str, Any] = {}
    for name, record in state.manifest["stages"].items():
        coverage = dict(record.get("coverage", {}))
        evidence = coverage.get("witness_evidence")
        if isinstance(evidence, list):
            coverage["witness_evidence_count"] = len(evidence)
            coverage["witness_evidence"] = evidence[:10]
            coverage["witness_evidence_truncated"] = len(evidence) > 10
        stages[name] = {
            "status": record.get("status"),
            "started_at": record.get("started_at"),
            "finished_at": record.get("finished_at"),
            "artifacts": list(record.get("artifacts", [])),
            "coverage": coverage,
            "warnings": list(record.get("warnings", []))[:50],
            **({"skip_reason": record["skip_reason"]} if record.get("skip_reason") else {}),
        }
    _receipt_path = run_dir / "run_receipt.json"
    _receipt: dict[str, Any] | None = None
    _receipt_parse_error: str | None = None
    if _receipt_path.is_file():
        try:
            _receipt = json.loads(_receipt_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as _exc:
            _receipt_parse_error = str(_exc)
    from .run_receipt import load_receipt_status as _load_rs
    _receipt_status = _load_rs(run_dir, state.manifest)
    return {
        "schema_version": state.manifest["schema_version"],
        "run_id": state.run_id,
        "status": state.manifest["status"],
        "run_receipt": str(_receipt_path) if _receipt_path.is_file() else None,
        "run_receipt_path": str(_receipt_path) if _receipt_path.is_file() else None,
        "run_receipt_status": _receipt_status,
        "run_receipt_summary": (
            {
                "launcher": _receipt.get("launcher"),
                "degraded": _receipt.get("degraded"),
                "status": _receipt.get("status"),
                "stages": _receipt.get("stages"),
                "receipt_status": _receipt_status,
            }
            if isinstance(_receipt, dict)
            else ({"receipt_status": {"present": True, "verified": False, "status": "broken", "broken_at": None, "chain_entries": 0, "reason": "run_receipt.json unparseable: " + str(_receipt_parse_error)}} if _receipt_parse_error else None)
        ),
        "plugin": state.manifest["plugin"],
        "stages": stages,
        "artifacts": state.manifest["artifacts"],
        "versions": state.manifest["versions"],
        "coverage": state.manifest["coverage"],
        "warnings": list(state.manifest["warnings"])[-100:],
        "receipt_chain": state.manifest["receipt_chain"],
    }


def read_run_artifact(
    run_dir: Path,
    run_id: str,
    artifact_name: str,
    *,
    offset: int = 0,
    limit: int = 100,
) -> dict[str, Any]:
    """Read a bounded UTF-8 artifact page; databases and directories remain metadata-only."""
    state = RunEvidence.load(run_dir)
    if run_id != state.run_id:
        raise RunContractError("run_id does not match the run manifest at run_dir.")
    reference = state.manifest["artifacts"].get(artifact_name)
    if not isinstance(reference, dict):
        raise RunContractError(f"Unknown artifact name: {artifact_name!r}")
    path = state.resolve_artifact(str(reference["path"]))
    if path.is_dir() or path.suffix.lower() in {".db", ".sqlite", ".sqlite3"}:
        raise RunContractError("This artifact is binary or a directory; only metadata is available through this operation.")
    if path.stat().st_size > 1_000_000:
        raise RunContractError("Artifact exceeds the 1 MB inspection limit; use a smaller artifact or targeted query tool.")
    if offset < 0 or limit < 1 or limit > 200:
        raise RunContractError("Artifact pagination requires offset >= 0 and limit between 1 and 200.")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise RunContractError(f"Artifact is not readable UTF-8 text: {exc}") from exc
    page = lines[offset:offset + limit]
    text = "\n".join(page)
    if len(text.encode("utf-8")) > 65_536:
        raise RunContractError("Requested artifact page exceeds the 64 KB response limit; lower limit or choose a smaller offset.")
    return {
        "run_id": state.run_id,
        "artifact": artifact_name,
        "reference": reference,
        "offset": offset,
        "limit": limit,
        "line_count": len(lines),
        "returned": len(page),
        "has_more": offset + len(page) < len(lines),
        "text": text,
    }


def _batch_receipt_status(summary: Any, target: Path) -> dict[str, Any]:
    """S7: per-plugin receipt status for stage-API batch results."""
    try:
        from .run_receipt import load_receipt_status as _load_rs
        return _load_rs(Path(target))
    except Exception as exc:
        return {"present": False, "verified": False, "status": "missing",
                "broken_at": None, "chain_entries": 0,
                "reason": "receipt status check failed: " + str(exc)}


def run_batch_audits(
    out_dir: Path,
    plugins: list[dict[str, Any]],
    *,
    run_php_worker: bool = False,
    launcher: str = "stage_api_batch",
    stop_after: str = "cog6",
    triage_mode: str = "real",
    as_of: str | None = None,
    prefer_php_bridge: bool = True,
    require_php_bridge: bool = False,
    allow_python_fallback: bool = True,
    allow_tree_sitter_fallback: bool = False,
    mvdp_index: Path | None = None,
    own_bounty: bool = False,
    program_policy: Path | None = None,
) -> dict[str, Any]:
    """Run explicitly requested full offline audits for a bounded set of local plugins."""
    from .pipeline import PipelineConfig, run_pipeline
    _warn_mock_surface(triage_mode, "stage_api.run_batch_audits")

    if not isinstance(plugins, list) or not plugins or len(plugins) > 25:
        raise RunContractError("Batch requires between 1 and 25 plugin entries.")
    out_dir = Path(out_dir).resolve()
    results: list[dict[str, Any]] = []
    for index, item in enumerate(plugins, start=1):
        if not isinstance(item, dict):
            raise RunContractError(f"Batch plugin entry {index} must be an object.")
        plugin_dir = Path(item["plugin_dir"]).resolve() if item.get("plugin_dir") else None
        plugin_zip = Path(item["plugin_zip"]).resolve() if item.get("plugin_zip") else None
        if bool(plugin_dir) == bool(plugin_zip):
            raise RunContractError(f"Batch plugin entry {index} must provide exactly one of plugin_dir or plugin_zip.")
        if (plugin_dir and not plugin_dir.is_dir()) or (plugin_zip and not plugin_zip.is_file()):
            raise RunContractError(f"Batch plugin entry {index} input does not exist with the expected type.")
        target = out_dir / f"plugin-{index:04d}"
        config = PipelineConfig(
            out_dir=target,
            plugin_dir=plugin_dir,
            plugin_zip=plugin_zip,
            slug=str(item["slug"]) if item.get("slug") else None,
            offline=True,
            triage_mode=triage_mode,
            stop_after=stop_after,
            as_of=as_of,
            prefer_php_bridge=prefer_php_bridge,
            require_php_bridge=require_php_bridge,
            allow_python_fallback=allow_python_fallback,
            allow_tree_sitter_fallback=allow_tree_sitter_fallback,
            mvdp_index=mvdp_index,
            own_bounty=own_bounty,
            program_policy=program_policy,
            run_php_worker=run_php_worker,
            launcher=launcher,
        )
        try:
            summary = run_pipeline(config)
        except Exception as exc:  # per-plugin isolation; queue continues
            results.append({
                "index": index,
                "status": "failed",
                "error": f"{type(exc).__name__}: {exc}",
                "launcher": launcher,
                "stop_after": stop_after,
                "triage_mode": triage_mode,
                "plugin_slug": str(item["slug"]) if item.get("slug") else None,
                "plugin_version": None,
                "run_id": None,
                "run_receipt": None,
                "run_receipt_status": {"present": False, "verified": False, "status": "missing",
                                       "broken_at": None, "chain_entries": 0,
                                       "reason": "plugin run failed; no receipt"},
                "degraded": False,
                "degraded_reasons": [],
                "degraded_label": "canonical",
                "stages": {},
                "counts": {},
                "artifacts": {},
            })
            continue
        stage_statuses = [
            value.get("status") for value in summary.stages.values() if isinstance(value, dict)
        ]
        if stage_statuses and all(status == "OK" for status in stage_statuses):
            run_status = "completed"
        elif stage_statuses and all(status in {"OK", "INCOMPLETE"} for status in stage_statuses):
            run_status = "incomplete"
        else:
            run_status = "failed"
        results.append(
            {
                "index": index,
                "run_id": summary.run_id,
                "launcher": launcher,
                "stop_after": stop_after,
                "triage_mode": triage_mode,
                "degraded": bool(getattr(summary, "degraded", False)),
                "degraded_reasons": list(getattr(summary, "degraded_reasons", []) or []),
                "degraded_label": getattr(summary, "degraded_label", "degraded" if getattr(summary, "degraded", False) else "canonical"),
                "run_receipt": summary.artifacts.get("run_receipt"),
                "run_receipt_status": _batch_receipt_status(summary, target),
                "plugin_slug": summary.plugin_slug,
                "plugin_version": summary.plugin_version,
                "status": run_status,
                "stages": summary.stages,
                "counts": summary.counts,
                "artifacts": {key: value for key, value in summary.artifacts.items() if key in {
                    "run_manifest", "run_receipt", "sarif", "remediation_jsonl", "dedupe_summary",
                    "survivors_jsonl",
                    "php_bridge_receipts", "php_bridge_receipts_duckdb",
                }},
            }
        )
    return {
        "count": len(results),
        "results": results,
        "stop_after": stop_after,
        "triage_mode": triage_mode,
        "failed": sum(1 for r in results if r.get("status") == "failed"),
        "completed": sum(1 for r in results if r.get("status") == "completed"),
        "incomplete": sum(1 for r in results if r.get("status") == "incomplete"),
        "degraded": sum(1 for r in results if r.get("degraded")),
        "receipts": {
            "present": sum(1 for r in results if (r.get("run_receipt_status") or {}).get("present")),
            "verified": sum(1 for r in results if (r.get("run_receipt_status") or {}).get("verified")),
            "unverified": sum(1 for r in results if (r.get("run_receipt_status") or {}).get("present") and not (r.get("run_receipt_status") or {}).get("verified")),
            "missing": sum(1 for r in results if not (r.get("run_receipt_status") or {}).get("present")),
        },
    }


__all__ = [
    "RUN_SCHEMA_VERSION",
    "STAGE_ORDER",
    "STAGE_PREREQUISITES",
    "RunContractError",
    "RunEvidence",
    "execute_cog_stage",
    "execute_stage_operation",
    "hash_path",
    "inspect_run",
    "read_run_artifact",
    "run_batch_audits",
    "validate_run_manifest",
]