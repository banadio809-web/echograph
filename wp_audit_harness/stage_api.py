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


def _read_manifest_artifact(state: RunEvidence, name: str) -> dict[str, Any]:
    reference = state.manifest["artifacts"].get(name)
    if not isinstance(reference, dict):
        raise RunContractError(f"Required artifact {name!r} is not registered for this run.")
    path = state.resolve_artifact(str(reference["path"]))
    actual_hash, actual_size = hash_path(path)
    if actual_hash != reference["sha256"] or actual_size != reference["size_bytes"]:
        raise RunContractError(f"Required artifact {name!r} hash or size no longer matches the manifest.")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RunContractError(f"Required artifact {name!r} is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise RunContractError(f"Required artifact {name!r} must contain a JSON object.")
    return payload


def _run_state_for_operation(run_dir: Path, arguments: dict[str, Any]) -> RunEvidence:
    state = RunEvidence.load(run_dir)
    supplied_id = arguments.get("run_id")
    if not isinstance(supplied_id, str) or supplied_id != state.run_id:
        raise RunContractError("run_id does not match the run manifest at run_dir.")
    if arguments.get("offline", True) is not True:
        raise RunContractError("Stage operations are offline-only; set offline=true or omit it.")
    return state


def _operation_payload(
    state: RunEvidence,
    stage: str,
    summary: dict[str, Any],
    *,
    evidence: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    record = state.manifest["stages"][stage]
    artifact_names = record.get("artifacts", [])
    return {
        "schema_version": state.manifest["schema_version"],
        "run_id": state.run_id,
        "stage": stage,
        "status": record["status"],
        "coverage": record.get("coverage", {}),
        "summary": summary,
        "evidence": (evidence or [])[:50],
        "artifacts": {
            name: state.manifest["artifacts"][name]
            for name in artifact_names
            if name in state.manifest["artifacts"]
        },
        "warnings": list(record.get("warnings", [])),
        "receipt_chain": state.manifest.get("receipt_chain", {}),
    }


def execute_cog_stage(stage: str, run_dir: Path, arguments: dict[str, Any]) -> dict[str, Any]:
    """Execute exactly one requested Cog after validating run identity and prerequisites."""
    if stage not in STAGE_ORDER:
        raise RunContractError(f"Unknown stage: {stage!r}")
    if not isinstance(arguments, dict):
        raise RunContractError("Stage arguments must be a JSON object.")
    run_dir = Path(run_dir).resolve()

    if stage == "cog1":
        if (run_dir / "run_manifest.json").exists():
            raise RunContractError("A run manifest already exists here; use a later Cog operation to resume it.")
        from cog1_intake.pipeline import IntakeRequest, run_intake

        plugin_dir = arguments.get("plugin_dir")
        plugin_zip = arguments.get("plugin_zip")
        if bool(plugin_dir) == bool(plugin_zip):
            raise RunContractError("Provide exactly one of plugin_dir or plugin_zip for Cog 1.")
        state = RunEvidence.create(
            run_dir,
            run_id=arguments.get("run_id"),
            offline=True,
            stop_after="cog6",
        )
        output_dir = run_dir / "cog1"
        result = execute_stage_operation(
            state,
            "cog1",
            lambda: run_intake(
                IntakeRequest(
                    out_dir=output_dir,
                    slug=str(arguments["slug"]) if arguments.get("slug") else None,
                    zip_path=Path(plugin_zip) if plugin_zip else None,
                    source_dir=Path(plugin_dir) if plugin_dir else None,
                    expected_version=(str(arguments["expected_version"]) if arguments.get("expected_version") else None),
                    offline=True,
                )
            ),
            artifacts=lambda intake: {
                "workspace_manifest": (intake.manifest_path, "workspace_manifest"),
                "workspace": (intake.workspace_path, "php_workspace"),
            },
            coverage=lambda intake: {
                "included_php_files": len(intake.manifest.get("included_php_files", [])),
                "excluded_paths": len(intake.manifest.get("excluded_paths", [])),
                "disposition": intake.disposition,
            },
            warnings=lambda intake: [str(item) for item in intake.manifest.get("warnings", [])],
        )
        state.set_plugin_identity(
            slug=result.slug,
            version=result.version,
            source_sha256=str(result.manifest.get("zip_sha256") or hash_path(result.workspace_path)[0]),
            workspace_path=result.workspace_path,
        )
        state.manifest["execution"]["intake_run_id"] = result.run_id
        state.manifest["execution"]["intake_disposition"] = result.disposition
        state.write()
        return _operation_payload(
            state,
            stage,
            {"slug": result.slug, "version": result.version, "disposition": result.disposition},
        )

    state = _run_state_for_operation(run_dir, arguments)

    if stage == "cog2":
        from cog2_eligibility.evaluator import evaluate_plugin
        from cog2_eligibility.policy_loader import load_policy_bundle, parse_iso_date
        from .pipeline import _prepare_policy_dir, _repo_root

        manifest = _read_manifest_artifact(state, "workspace_manifest")
        output_dir = run_dir / "cog2"
        output_dir.mkdir(parents=True, exist_ok=True)
        policy_override = Path(arguments["program_policy"]) if arguments.get("program_policy") else None
        effective_policy_dir = _prepare_policy_dir(
            base_policy_dir=_repo_root() / "policies",
            program_policy=policy_override,
            own_bounty=bool(arguments.get("own_bounty", False)),
            plugin_slug=str(manifest.get("slug", "")),
            target_dir=output_dir / "effective_policies",
        )
        as_of = parse_iso_date(str(arguments["as_of"])) if arguments.get("as_of") else None
        bundle = load_policy_bundle(
            effective_policy_dir,
            as_of=as_of,
            mvdp_index_path=Path(arguments["mvdp_index"]) if arguments.get("mvdp_index") else None,
        )
        decision_path = output_dir / "eligibility_decision.json"

        def evaluate():
            decision = evaluate_plugin(manifest, bundle)
            decision_path.write_text(decision.to_json(), encoding="utf-8")
            return decision

        decision = execute_stage_operation(
            state,
            stage,
            evaluate,
            required_artifacts=("workspace_manifest",),
            artifacts=lambda _: {"eligibility_decision": (decision_path, "eligibility_decision")},
            coverage=lambda item: {"decision": str(item.decision), "policy_version": str(item.policy_version)},
        )
        if policy_override is not None:
            state.update_metadata(versions={"policy_override_sha256": hash_path(policy_override)[0]})
        return _operation_payload(
            state,
            stage,
            {"decision": str(decision.decision), "eligible_classes": list(decision.eligible_classes)},
            evidence=[{"kind": "eligibility_reason", "text": reason} for reason in decision.reasons[:50]],
        )

    if stage == "cog3":
        from cog3_graph.indexer import Cog3Indexer

        manifest_ref = state.manifest["artifacts"].get("workspace_manifest")
        if not manifest_ref:
            raise RunContractError("Cog 3 requires the workspace_manifest artifact.")
        manifest_path = state.resolve_artifact(str(manifest_ref["path"]))
        decision_ref = state.manifest["artifacts"].get("eligibility_decision")
        if not decision_ref:
            raise RunContractError("Cog 3 requires the eligibility_decision artifact.")
        decision_path = state.resolve_artifact(str(decision_ref["path"]))
        output_dir = run_dir / "cog3"
        db_path = output_dir / "code_graph.db"
        stubs_dir = output_dir / "stubs"
        output_dir.mkdir(parents=True, exist_ok=True)
        indexer = Cog3Indexer(manifest_path, decision_path, db_path, stubs_dir)
        result = execute_stage_operation(
            state,
            stage,
            lambda: indexer.run(incremental=bool(arguments.get("incremental", False))),
            required_artifacts=("workspace_manifest", "eligibility_decision"),
            artifacts=lambda item: {
                "code_graph_db": (db_path, "sqlite_code_graph"),
                "stubs_dir": (stubs_dir, "generated_wordpress_stubs"),
                **(
                    {"php_bridge_receipts": (Path(item.bridge_receipt_path), "hash_chained_parser_receipts")}
                    if item.bridge_receipt_path
                    else {}
                ),
            },
            coverage=lambda item: {
                "engine": item.engine,
                "files_indexed": item.files_indexed,
                "symbols": item.symbols_count,
                "entry_points": item.entry_points_count,
                "cache_invalidated": item.cache_invalidated,
                "cache_invalidation_reason": item.cache_invalidation_reason,
                "php_bridge": {
                    "status": item.bridge_status,
                    "protocol_version": item.bridge_protocol_version,
                    "php_version": item.bridge_php_version,
                    "parser_version": item.bridge_parser_version,
                    "cgroup_mode": item.bridge_cgroup_mode,
                    "tree_sitter_version": item.bridge_tree_sitter_version,
                    "tree_sitter_fallback_files": item.bridge_tree_sitter_fallback_files,
                    "worker_count": item.bridge_worker_count,
                    "requests": item.bridge_requests,
                    "partial_files": item.bridge_partial_files,
                    "restarts": item.bridge_restarts,
                    "receipt_count": item.bridge_receipt_count,
                    "receipt_chain_sha256": item.bridge_receipt_chain_hash,
                    "duckdb_receipts_status": item.bridge_receipt_duckdb_status,
                    "quarantined_files": item.bridge_quarantined_files,
                    "metrics": item.bridge_metrics,
                    "errors": item.bridge_errors[:100],
                    "stderr_summary": item.bridge_stderr_summary,
                },
            },
            warnings=lambda item: (
                [f"Cog 3 PHP bridge is {item.bridge_status}; Python fallback or partial parsing was used."]
                if item.bridge_status in {"incomplete", "unavailable"}
                else []
            ),
            status=lambda item: (
                "incomplete" if item.bridge_status in {"incomplete", "unavailable"} else "succeeded"
            ),
        )
        state.update_metadata(
            versions={
                "cog3_bridge_protocol": result.bridge_protocol_version,
                "cog3_php_version": result.bridge_php_version,
                "cog3_parser_version": result.bridge_parser_version,
                "cog3_cgroup_mode": result.bridge_cgroup_mode,
                "cog3_tree_sitter_version": result.bridge_tree_sitter_version,
                "cog3_duckdb_receipts_status": result.bridge_receipt_duckdb_status,
            },
            coverage={
                "cog3_php_bridge": {
                    "status": result.bridge_status,
                    "partial_files": result.bridge_partial_files,
                    "requests": result.bridge_requests,
                    "receipt_count": result.bridge_receipt_count,
                    "receipt_chain_sha256": result.bridge_receipt_chain_hash,
                    "duckdb_receipts_status": result.bridge_receipt_duckdb_status,
                    "tree_sitter_version": result.bridge_tree_sitter_version,
                    "tree_sitter_fallback_files": result.bridge_tree_sitter_fallback_files,
                    "quarantined_files": result.bridge_quarantined_files,
                    "metrics": result.bridge_metrics,
                }
            },
            cache_provenance={
                "cog3_fingerprint": result.cache_fingerprint,
                "cog3_invalidated": result.cache_invalidated,
                "cog3_invalidation_reason": result.cache_invalidation_reason,
                "cog3_fingerprint_components": result.cache_fingerprint_components,
            }
        )
        return _operation_payload(
            state,
            stage,
            {
                "engine": result.engine,
                "files_indexed": result.files_indexed,
                "symbols": result.symbols_count,
                "entry_points": result.entry_points_count,
                "semantic_facts": result.semantic_facts_count,
                "php_bridge": {
                    "status": result.bridge_status,
                    "protocol_version": result.bridge_protocol_version,
                    "php_version": result.bridge_php_version,
                    "parser_version": result.bridge_parser_version,
                    "cgroup_mode": result.bridge_cgroup_mode,
                    "tree_sitter_version": result.bridge_tree_sitter_version,
                    "tree_sitter_fallback_files": result.bridge_tree_sitter_fallback_files,
                    "worker_count": result.bridge_worker_count,
                    "requests": result.bridge_requests,
                    "partial_files": result.bridge_partial_files,
                    "restarts": result.bridge_restarts,
                    "receipt_count": result.bridge_receipt_count,
                    "receipt_chain_sha256": result.bridge_receipt_chain_hash,
                    "quarantined_files": result.bridge_quarantined_files,
                    "metrics": result.bridge_metrics,
                    "errors": result.bridge_errors[:100],
                },
            },
        )

    if stage == "cog4":
        import sqlite3

        from cog4_gates.ledger import verify_chain
        from cog4_gates.pipeline import run_cog4_pipeline

        manifest = _read_manifest_artifact(state, "workspace_manifest")
        decision_path = state.resolve_artifact(state.manifest["artifacts"]["eligibility_decision"]["path"])
        workspace = state.resolve_artifact(state.manifest["artifacts"]["workspace"]["path"])
        graph_db = state.resolve_artifact(state.manifest["artifacts"]["code_graph_db"]["path"])
        if not workspace.is_dir() or not graph_db.is_file():
            raise RunContractError("Cog 4 prerequisite workspace or graph artifact is missing.")
        rel_files = arguments.get("rel_files")
        if rel_files is not None:
            if not isinstance(rel_files, list) or any(not isinstance(item, str) for item in rel_files):
                raise RunContractError("rel_files must be an array of workspace-relative strings.")
            safe_files: list[str] = []
            for item in rel_files:
                raw = item.replace("\\", "/")
                parts = Path(raw).parts
                if not raw or Path(raw).is_absolute() or ".." in parts or "\\" in item:
                    raise RunContractError(f"Changed file path is not a safe workspace-relative path: {item!r}")
                target = (workspace / raw).resolve()
                try:
                    target.relative_to(workspace.resolve())
                except ValueError as exc:
                    raise RunContractError(f"Changed file path escapes the workspace: {item!r}") from exc
                if target.is_symlink() or (target.exists() and not target.is_file()):
                    raise RunContractError(f"Changed file must be a regular file: {item!r}")
                safe_files.append(Path(raw).as_posix())
            rel_files = sorted(set(safe_files))

        output_dir = run_dir / "cog4"
        output_dir.mkdir(parents=True, exist_ok=True)
        db_path = output_dir / "gates.db"
        summary_path = output_dir / "cog4_summary.json"
        graph_stubs = state.resolve_artifact(state.manifest["artifacts"]["stubs_dir"]["path"])
        args = {
            "use_psalm": bool(arguments.get("run_psalm", False)),
            "use_opengrep": bool(arguments.get("run_opengrep", False)),
            "use_phpstan": bool(arguments.get("run_phpstan", False)),
            "use_php_worker": bool(arguments.get("run_php_worker", False)),
            "use_builtin": bool(arguments.get("use_builtin", True)),
            "use_cpg": bool(arguments.get("use_cpg", True)),
            "opengrep_full_sweep": bool(arguments.get("opengrep_full_sweep", False)),
        }

        def run_gates():
            result = run_cog4_pipeline(
                db_path=db_path,
                workspace=workspace,
                eligibility_path=decision_path,
                graph_db_path=graph_db,
                stubs_dir=graph_stubs,
                use_psalm=args["use_psalm"],
                use_opengrep=args["use_opengrep"],
                use_phpstan=args["use_phpstan"],
                use_php_worker=args["use_php_worker"],
                use_builtin=args["use_builtin"],
                use_cpg=args["use_cpg"],
                rel_files=rel_files,
                opengrep_full_sweep=args["opengrep_full_sweep"],
                upstream_fingerprint=str(state.manifest.get("cache_provenance", {}).get("cog3_fingerprint", "")),
                raw_artifact_run_id=state.run_id,
            )
            summary_path.write_text(json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
            connection = sqlite3.connect(str(db_path))
            try:
                verification = verify_chain(connection)
            finally:
                connection.close()
            return result, verification

        def gate_status(value):
            result, verification = value
            requested = {
                "builtin": args["use_builtin"],
                "cpg": args["use_cpg"],
                "psalm": args["use_psalm"],
                "opengrep": args["use_opengrep"],
                "phpstan": args["use_phpstan"],
                "php_worker": args["use_php_worker"],
            }
            complete = {"completed", "completed_with_witnesses", "completed_no_witnesses"}
            if not verification.ok or any(
                status not in (complete if name == "phpstan" else {"completed"})
                for name, status in result.engine_statuses.items()
                if requested.get(name, False)
            ):
                return "incomplete"
            return "succeeded"

        result, verification = execute_stage_operation(
            state,
            stage,
            run_gates,
            required_artifacts=("workspace_manifest", "workspace", "eligibility_decision", "code_graph_db", "stubs_dir"),
            artifacts=lambda value: {
                "cog4_db": (db_path, "sqlite_gate_database"),
                "cog4_summary": (summary_path, "cog4_stage_summary"),
                **{
                    f"{name}_raw_sarif": (Path(report["path"]), "raw_analyzer_sarif")
                    for name, report in value[0].raw_analyzer_reports.items()
                },
            },
            coverage=lambda value: {
                "mode": value[0].coverage_mode,
                "engines": value[0].engine_statuses,
                "details": value[0].coverage_details,
                "candidates": value[0].total_candidates,
                "cache_invalidated": value[0].cache_invalidated,
                "cache_invalidation_reason": value[0].cache_invalidation_reason,
            },
            warnings=lambda value: list(value[0].warnings),
            status=gate_status,
        )
        state.update_metadata(
            versions={
                "external_tools": result.external_tool_versions,
                "cog4_receipt_schema": result.receipt_schema_version,
            },
            coverage={
                "status": "complete" if state.manifest["stages"][stage]["status"] == "succeeded" else "incomplete",
                "mode": result.coverage_mode,
                "details": result.coverage_details,
            },
            cache_provenance={
                "cog4_fingerprint": result.cache_fingerprint,
                "cog4_invalidated": result.cache_invalidated,
                "cog4_invalidation_reason": result.cache_invalidation_reason,
                "cog4_fingerprint_components": result.cache_fingerprint_components,
            },
            receipt_chain={
                "status": verification.status,
                "verified": verification.ok,
                "schema_version": result.receipt_schema_version,
                "components": {
                    "cog4_gates": {
                        "status": verification.status,
                        "length": verification.length,
                        "schema_version": result.receipt_schema_version,
                    }
                },
            },
        )
        summary = result
        return _operation_payload(
            state,
            stage,
            {
                "candidate_count": summary.total_candidates,
                "killed_count": summary.killed_count,
                "open_count": summary.open_count,
                "receipt_chain": {"verified": verification.ok, "status": verification.status},
                "receipt_schema_version": summary.receipt_schema_version,
            },
            evidence=list(summary.witness_evidence),
        )

    if stage == "cog5":
        from cog5_agent.contracts import (
            DEFAULT_PLUGIN_TOKEN_BUDGET,
            MAX_CONTEXT_LINES,
            MAX_PLUGIN_TOKEN_BUDGET,
            TokenBudgetTracker,
        )
        from cog5_agent.db import connect_db, init_db, verify_receipt_chain
        from cog5_agent.dedupe import DedupeChecker
        from cog5_agent.pattern_adapter import DeterministicMockAdapter
        from cog5_agent.loop import Cog5Loop, write_survivors
        from cog5_agent.primitives import Cog5Primitives
        from cog5_agent.real_adapter import RealTriageAdapter
        from .pipeline import bridge_cog4_open_paths_to_cog5_db

        triage_mode = str(arguments.get("triage_mode", "mock"))
        if triage_mode not in {"mock", "real"}:
            raise RunContractError("triage_mode must be 'mock' or 'real'.")
        max_tokens = _bounded_integer_argument(
            arguments,
            "max_tokens",
            DEFAULT_PLUGIN_TOKEN_BUDGET,
            1,
            MAX_PLUGIN_TOKEN_BUDGET,
        )
        context_lines = _bounded_integer_argument(
            arguments, "context_lines", 12, 0, MAX_CONTEXT_LINES
        )

        manifest = _read_manifest_artifact(state, "workspace_manifest")
        eligibility = _read_manifest_artifact(state, "eligibility_decision")
        workspace = state.resolve_artifact(state.manifest["artifacts"]["workspace"]["path"])
        cog4_db = state.resolve_artifact(state.manifest["artifacts"]["cog4_db"]["path"])
        graph_db = state.resolve_artifact(state.manifest["artifacts"]["code_graph_db"]["path"])
        output_dir = run_dir / "cog5"
        output_dir.mkdir(parents=True, exist_ok=True)
        db_path = output_dir / "agent.db"
        survivors_path = output_dir / "survivors_raw.jsonl"
        review_path = output_dir / "review_queue.jsonl"
        summary_path = output_dir / "cog5_summary.json"

        def run_triage():
            bridged = bridge_cog4_open_paths_to_cog5_db(
                cog4_db_path=cog4_db,
                cog5_db_path=db_path,
                plugin_slug=str(manifest.get("slug", "unknown-plugin")),
                plugin_version=str(manifest.get("version", "0.0.0")),
                source_hash=str(manifest.get("zip_sha256") or state.manifest["plugin"].get("source_sha256", "")),
                cog3_db_path=graph_db,
            )
            connection = connect_db(str(db_path))
            try:
                init_db(connection)
                tracker = TokenBudgetTracker(max_tokens=max_tokens)
                primitives = Cog5Primitives(
                    conn=connection,
                    workspace_dir=str(workspace),
                    budget_tracker=tracker,
                    dry_run=False,
                )
                if triage_mode == "real":
                    adapter = RealTriageAdapter(
                        eligibility=eligibility,
                        dedupe_checker=DedupeChecker.from_caches(
                            wordfence_cache=str(arguments["wordfence_cache"]) if arguments.get("wordfence_cache") else None,
                            osv_cache=str(arguments["osv_cache"]) if arguments.get("osv_cache") else None,
                            github_cache=str(arguments["github_cache"]) if arguments.get("github_cache") else None,
                        ),
                        plugin_slug=str(manifest.get("slug", "unknown-plugin")),
                        plugin_version=str(manifest.get("version", "0.0.0")),
                        require_eligibility=True,
                        require_dedupe=True,
                    )
                else:
                    adapter = DeterministicMockAdapter()
                triage = Cog5Loop(
                    primitives=primitives,
                    adapter=adapter,
                    context_lines=context_lines,
                ).run()
                # Report §1: stamp + split mock rows out of verified survivors.
                from .pipeline import split_mock_survivors, stamp_survivor_provenance
                _fp = str(arguments.get("config_fingerprint") or arguments.get("run_id") or "")
                triage.survivor_records = stamp_survivor_provenance(
                    triage.survivor_records, triage_mode=triage_mode,
                    config_fingerprint=_fp, engine_set=list(arguments.get("engine_set") or []))
                _verified, _mock = split_mock_survivors(triage.survivor_records)
                triage.survivor_records = _verified
                triage.survivors_count = len(_verified)
                for _m in _mock:
                    triage.review_records.append({
                        "path_id": str(_m.get("path_id") or ""), "disposition": "MOCK_UNVERIFIED",
                        "reasons": ["mock triage: reachability not evaluated; not a finding (report §1)"],
                        "file_path": str(_m.get("file_path") or ""), "sink_symbol": str(_m.get("sink_symbol") or ""),
                        "entry_point": str(_m.get("entry_point") or ""),
                    })
                triage.review_count = len(triage.review_records)
                (output_dir / "survivors.mock.jsonl").write_text(
                    "".join(json.dumps(x, sort_keys=True) + "\n" for x in _mock), encoding="utf-8")
                write_survivors(survivors_path, triage.survivor_records)
                review_path.write_text(
                    "".join(json.dumps(item, sort_keys=True) + "\n" for item in triage.review_records),
                    encoding="utf-8",
                )
                chain_ok, chain_length, chain_tip = verify_receipt_chain(connection)
                summary = triage.to_summary_dict()
                summary.update(
                    bridged_open_paths=bridged,
                    receipt_chain_verified=chain_ok,
                    receipt_chain_length=chain_length,
                    receipt_chain_tip=chain_tip,
                )
                summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                return {"result": triage, "summary": summary, "chain_ok": chain_ok, "chain_length": chain_length}
            finally:
                connection.close()

        result = execute_stage_operation(
            state,
            stage,
            run_triage,
            required_artifacts=("workspace_manifest", "workspace", "eligibility_decision", "cog4_db", "code_graph_db"),
            artifacts=lambda value: {
                "cog5_db": (db_path, "sqlite_triage_database"),
                "survivors_raw_jsonl": (survivors_path, "survivor_records"),
                "review_queue_jsonl": (review_path, "review_queue"),
                "cog5_summary": (summary_path, "cog5_stage_summary"),
            },
            coverage=lambda value: {
                "paths_bridged": value["summary"]["bridged_open_paths"],
                "paths_processed": value["result"].paths_inspected,
                "survivors": value["result"].survivors_count,
                "disproved": value["result"].disproved_count,
                "review": value["result"].review_count,
                "errors": value["result"].errors_count,
                "receipt_chain_verified": value["chain_ok"],
            },
            warnings=lambda value: (
                [f"Cog 5 reported {value['result'].errors_count} candidate-processing error(s)."]
                if value["result"].errors_count else []
            ),
            status=lambda value: "succeeded" if value["chain_ok"] and not value["result"].errors_count else "incomplete",
        )
        state.update_metadata(
            receipt_chain={
                "status": "VERIFY_OK" if result["chain_ok"] else "CHAIN_ERROR",
                "verified": result["chain_ok"],
                "components": {
                    **state.manifest.get("receipt_chain", {}).get("components", {}),
                    "cog5_agent": {"verified": result["chain_ok"], "length": result["chain_length"]},
                },
            }
        )
        return _operation_payload(
            state,
            stage,
            result["summary"],
            evidence=result["result"].review_records,
        )

    if stage == "cog6":
        from cog6_export.dedupe import DedupeVerdict
        from cog6_export.__main__ import run_pipeline as run_cog6_pipeline
        from .pipeline import adapt_eligibility_for_cog6, adapt_manifest_for_cog6, adapt_survivors_for_cog6

        manifest = _read_manifest_artifact(state, "workspace_manifest")
        eligibility = _read_manifest_artifact(state, "eligibility_decision")
        survivors_ref = state.manifest["artifacts"].get("survivors_raw_jsonl")
        if not survivors_ref:
            raise RunContractError("Cog 6 requires the survivors_raw_jsonl artifact.")
        survivors_source = state.resolve_artifact(str(survivors_ref["path"]))
        survivor_records: list[dict[str, Any]] = []
        for line in survivors_source.read_text(encoding="utf-8").splitlines():
            if line.strip():
                record = json.loads(line)
                if isinstance(record, dict):
                    survivor_records.append(record)
        output_dir = run_dir / "cog6"
        output_dir.mkdir(parents=True, exist_ok=True)
        adapted_manifest_path = output_dir / "manifest_for_cog6.json"
        adapted_eligibility_path = output_dir / "eligibility_for_cog6.json"
        adapted_survivors_path = output_dir / "survivors.jsonl"
        adapted_manifest_path.write_text(
            json.dumps(adapt_manifest_for_cog6(manifest), indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        adapted_eligibility_path.write_text(
            json.dumps(adapt_eligibility_for_cog6(eligibility, as_of=arguments.get("as_of")), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        adapted_survivors = adapt_survivors_for_cog6(survivor_records, manifest)
        adapted_survivors_path.write_text(
            "".join(json.dumps(item, sort_keys=True) + "\n" for item in adapted_survivors),
            encoding="utf-8",
        )
        cog4_summary = _read_manifest_artifact(state, "cog4_summary")
        raw_reports = cog4_summary.get("raw_analyzer_reports", {})
        cog6_summary_path = output_dir / "dedupe_summary.json"

        def export_findings():
            return run_cog6_pipeline(
                survivors_path=adapted_survivors_path,
                eligibility_path=adapted_eligibility_path,
                manifest_path=adapted_manifest_path,
                out_dir=output_dir,
                offline=True,
                state_db=output_dir / "workflow.db",
                wordfence_cache=str(arguments["wordfence_cache"]) if arguments.get("wordfence_cache") else None,
                osv_cache=str(arguments["osv_cache"]) if arguments.get("osv_cache") else None,
                github_cache=str(arguments["github_cache"]) if arguments.get("github_cache") else None,
                scaffold_lab_packs=bool(arguments.get("scaffold_lab_packs", False)),
                raw_analyzer_reports=raw_reports if isinstance(raw_reports, dict) else None,
                raw_analyzer_root=run_dir,
            )

        def cog6_artifacts(summary):
            artifacts: dict[str, tuple[Path, str]] = {
                "manifest_for_cog6": (adapted_manifest_path, "cog6_manifest"),
                "eligibility_for_cog6": (adapted_eligibility_path, "cog6_eligibility"),
                "survivors_for_cog6": (adapted_survivors_path, "cog6_survivors"),
            }
            for name, path, artifact_type in (
                ("sarif", summary.get("sarif_path"), "sarif_2_1_0"),
                ("remediation_jsonl", summary.get("remediation_jsonl_path"), "remediation_records"),
                ("workflow_db", summary.get("state_db_path"), "sqlite_workflow_database"),
                ("dedupe_summary", str(cog6_summary_path), "dedupe_summary"),
                ("raw_analyzer_manifest", summary.get("raw_analyzer_manifest_path"), "raw_analyzer_manifest"),
            ):
                if path and Path(str(path)).is_file():
                    artifacts[name] = (Path(str(path)), artifact_type)
            for index, packet_path in enumerate(summary.get("packets_written", [])):
                if Path(str(packet_path)).is_file():
                    artifacts[f"packet_{index + 1}"] = (Path(str(packet_path)), "disclosure_packet_draft")
            raw_bundle = summary.get("raw_analyzer_reports", {})
            if isinstance(raw_bundle, dict):
                for name, reference in raw_bundle.items():
                    relative = reference.get("path") if isinstance(reference, dict) else None
                    if relative:
                        path = output_dir / str(relative)
                        if path.is_file():
                            artifacts[f"{name}_raw_sarif_bundle"] = (path, "raw_analyzer_sarif")
            return artifacts

        def cog6_status(summary):
            unknown_count = sum(
                1
                for item in summary.get("items", [])
                if isinstance(item, dict)
                and item.get("dedupe", {}).get("verdict") == DedupeVerdict.UNKNOWN.value
            )
            return "incomplete" if unknown_count or summary.get("raw_analyzer_warnings") else "succeeded"

        summary = execute_stage_operation(
            state,
            stage,
            export_findings,
            required_artifacts=("workspace_manifest", "eligibility_decision", "survivors_raw_jsonl", "cog4_summary"),
            artifacts=cog6_artifacts,
            coverage=lambda item: {
                "findings": item.get("findings_count", 0),
                "dedupe_unknown": sum(
                    1 for entry in item.get("items", [])
                    if isinstance(entry, dict) and entry.get("dedupe", {}).get("verdict") == DedupeVerdict.UNKNOWN.value
                ),
                "auto_submitted": bool(item.get("auto_submitted", False)),
            },
            warnings=lambda item: list(item.get("raw_analyzer_warnings", [])),
            status=cog6_status,
        )
        state.set_status("incomplete" if state.manifest["stages"][stage]["status"] == "incomplete" else "completed")
        return _operation_payload(
            state,
            stage,
            {
                "findings": summary.get("findings_count", 0),
                "dedupe_items": len(summary.get("items", [])),
                "auto_submitted": bool(summary.get("auto_submitted", False)),
            },
        )

    raise RunContractError(f"Stage operation is not implemented: {stage}")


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
    return {
        "schema_version": state.manifest["schema_version"],
        "run_id": state.run_id,
        "status": state.manifest["status"],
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


def run_batch_audits(
    out_dir: Path,
    plugins: list[dict[str, Any]],
    *,
    run_php_worker: bool = False,
) -> dict[str, Any]:
    """Run explicitly requested full offline audits for a bounded set of local plugins."""
    from .pipeline import PipelineConfig, run_pipeline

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
            triage_mode="mock",
            stop_after="cog6",
            run_php_worker=run_php_worker,
        )
        summary = run_pipeline(config)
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
                "plugin_slug": summary.plugin_slug,
                "plugin_version": summary.plugin_version,
                "status": run_status,
                "stages": summary.stages,
                "counts": summary.counts,
                "artifacts": {key: value for key, value in summary.artifacts.items() if key in {
                    "run_manifest", "sarif", "remediation_jsonl", "dedupe_summary",
                    "php_bridge_receipts", "php_bridge_receipts_duckdb",
                }},
            }
        )
    return {"count": len(results), "results": results}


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