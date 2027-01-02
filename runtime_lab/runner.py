"""Explicit, fail-closed launcher for the isolated WordPress observation lab."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

_LAB_ROOT = Path(__file__).resolve().parent
_COMPOSE_FILE = _LAB_ROOT / "compose.yaml"
_TRACER_FILE = _LAB_ROOT / "mu-plugin" / "auditor-tracer.php"
_RUN_SCRIPT = _LAB_ROOT / "run.sh"
_PHP_INI = _LAB_ROOT / "php.ini"
_IMAGE_DIGEST_RE = re.compile(r"@sha256:([a-f0-9]{64})$")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_MAX_TRACE_BYTES = 1024 * 1024
_UNTRUSTED_WARNING = (
    "Runtime trace is an untrusted observation from executed plugin code; it cannot clear static findings or prove safety."
)


@dataclass
class RuntimeLabResult:
    status: str
    warnings: list[str] = field(default_factory=list)
    trace_path: str | None = None
    trace_sha256: str | None = None
    observations: dict[str, int] = field(default_factory=dict)
    runtime_images: dict[str, str] = field(default_factory=dict)
    isolation: dict[str, Any] = field(default_factory=dict)


def _is_within(path: Path, roots: tuple[Path, ...]) -> bool:
    resolved = path.resolve()
    return any(resolved == root or root in resolved.parents for root in roots)


def _digest_from_image(image: str) -> str | None:
    match = _IMAGE_DIGEST_RE.search(image)
    return match.group(1) if match else None


def _validate_plugin_file(plugin_root: Path, plugin_file: str) -> Path:
    relative = PurePosixPath(plugin_file)
    if (
        not plugin_file
        or "\\" in plugin_file
        or relative.is_absolute()
        or ".." in relative.parts
        or relative.suffix.lower() != ".php"
    ):
        raise ValueError("plugin_file must be a relative PHP path inside the selected plugin directory.")
    candidate = plugin_root.joinpath(*relative.parts)
    if candidate.is_symlink():
        raise ValueError("Runtime lab does not accept a symlinked plugin entry file.")
    resolved = candidate.resolve(strict=True)
    if plugin_root not in resolved.parents or not resolved.is_file():
        raise ValueError("plugin_file must resolve to a regular file inside the selected plugin directory.")
    return resolved


def _run_command(command: list[str], *, env: dict[str, str], timeout: int) -> subprocess.CompletedProcess[str]:
    # Shared allowlist anchor (execution-door consolidation): the only
    # trusted argv[0] this Class-P door may invoke is the locally
    # resolved docker binary. Anything else is refused before spawn;
    # docker is never added to the Class-T ExecutionRunner allowlist.
    if not command or Path(command[0]).name.lower() not in ("docker", "docker.exe"):
        raise ValueError("runtime_lab commands must anchor on the docker binary")
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
        check=False,
    )


def _verify_local_image(docker: str, image: str, digest: str, env: dict[str, str]) -> bool:
    result = _run_command(
        [docker, "image", "inspect", "--format", "{{json .RepoDigests}}", image],
        env=env,
        timeout=15,
    )
    if result.returncode != 0:
        return False
    try:
        repo_digests = json.loads(result.stdout)
    except json.JSONDecodeError:
        return False
    return isinstance(repo_digests, list) and any(
        isinstance(item, str) and item.endswith("@sha256:" + digest) for item in repo_digests
    )


def _bind_local_docker_context(docker: str, env: dict[str, str]) -> tuple[bool, str]:
    for name in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
        env.pop(name, None)
    selected = _run_command([docker, "context", "show"], env=env, timeout=15)
    context_name = selected.stdout.strip()
    if selected.returncode != 0 or not context_name or any(char.isspace() for char in context_name):
        return False, "Could not identify the selected local Docker context."
    inspected = _run_command(
        [docker, "context", "inspect", context_name, "--format", "{{json .Endpoints.docker.Host}}"],
        env=env,
        timeout=15,
    )
    if inspected.returncode != 0:
        return False, "Could not inspect the selected Docker context endpoint."
    try:
        endpoint = json.loads(inspected.stdout)
    except json.JSONDecodeError:
        return False, "Docker context endpoint was not valid JSON."
    if not isinstance(endpoint, str) or not endpoint.startswith(("npipe://", "unix://")):
        return False, "Runtime lab only permits a local named-pipe or Unix-socket Docker endpoint."
    env["DOCKER_CONTEXT"] = context_name
    return True, endpoint


def _verify_compose_config(
    config: Any,
    *,
    plugin_dir: Path,
    trace_file: Path,
    wordpress_image: str,
    database_image: str,
) -> tuple[bool, str]:
    if not isinstance(config, dict):
        return False, "Compose configuration is not a JSON object."
    services = config.get("services")
    networks = config.get("networks")
    if not isinstance(services, dict) or set(services) != {"db", "wordpress"}:
        return False, "Runtime lab service set is not the expected two-container topology."
    if not isinstance(networks, dict) or not any(
        isinstance(network, dict) and network.get("internal") is True for network in networks.values()
    ):
        return False, "Runtime lab network is not configured as internal/no-egress."
    wp = services["wordpress"]
    db = services["db"]
    if wp.get("image") != wordpress_image or db.get("image") != database_image:
        return False, "Compose images differ from the explicitly pinned local images."
    for service_name, service in (("wordpress", wp), ("db", db)):
        if (
            service.get("read_only") is not True
            or service.get("privileged") is True
            or service.get("network_mode") is not None
            or service.get("ports")
            or "ALL" not in service.get("cap_drop", [])
            or not any("no-new-privileges" in item for item in service.get("security_opt", []))
            or not service.get("pids_limit")
            or not service.get("mem_limit")
            or not service.get("cpus")
        ):
            return False, f"Runtime lab {service_name} service is missing a required container restriction."
    volumes = wp.get("volumes", [])
    plugin_mount = next(
        (item for item in volumes if isinstance(item, dict) and item.get("target") == "/lab/plugin"), None
    )
    trace_mount = next(
        (item for item in volumes if isinstance(item, dict) and item.get("target") == "/trace/trace.json"), None
    )
    if (
        not isinstance(plugin_mount, dict)
        or Path(str(plugin_mount.get("source", ""))).resolve() != plugin_dir.resolve()
        or plugin_mount.get("read_only") is not True
    ):
        return False, "Selected plugin source is not mounted read-only at the expected container path."
    if (
        not isinstance(trace_mount, dict)
        or Path(str(trace_mount.get("source", ""))).resolve() != trace_file.resolve()
        or trace_mount.get("read_only") is True
    ):
        return False, "Runtime trace output is not isolated to the selected writable output directory."
    if len(volumes) != 5:
        return False, "Runtime lab has unexpected host bind mounts."
    return True, "Verified pinned images, internal network, read-only source, and bounded containers."


def _inspect_container(docker: str, container_id: str, env: dict[str, str]) -> dict[str, Any]:
    result = _run_command([docker, "inspect", container_id], env=env, timeout=15)
    if result.returncode != 0:
        raise RuntimeError("Docker could not inspect the runtime lab container.")
    parsed = json.loads(result.stdout)
    if not isinstance(parsed, list) or not parsed or not isinstance(parsed[0], dict):
        raise RuntimeError("Docker returned an invalid container inspection record.")
    return parsed[0]


def _verify_container(container: dict[str, Any], *, expected_image: str, required_mount: str) -> tuple[bool, str]:
    config = container.get("Config", {})
    host = container.get("HostConfig", {})
    mounts = container.get("Mounts", [])
    networks = container.get("NetworkSettings", {}).get("Networks", {})
    if config.get("Image") != expected_image:
        return False, "Running container image does not match the pinned image reference."
    if (
        host.get("ReadonlyRootfs") is not True
        or host.get("Privileged") is True
        or "ALL" not in host.get("CapDrop", [])
        or not any("no-new-privileges" in item for item in host.get("SecurityOpt", []))
        or not host.get("Memory")
        or not host.get("NanoCpus")
        or not host.get("PidsLimit")
    ):
        return False, "Running container security/resource settings differ from the required restrictions."
    if len(networks) != 1:
        return False, "Runtime lab container is attached to an unexpected number of networks."
    if required_mount == "/var/lib/mysql":
        if required_mount not in host.get("Tmpfs", {}):
            return False, "Disposable database storage is not backed by tmpfs."
    else:
        bind = next((mount for mount in mounts if mount.get("Destination") == required_mount), None)
        if bind is None:
            return False, f"Runtime lab is missing the required mount {required_mount}."
        if required_mount == "/lab/plugin" and bind.get("RW") is not False:
            return False, "Selected plugin source is not read-only in the running container."
        if (required_mount == "/trace" or required_mount.startswith("/trace/")) and bind.get("RW") is not True:
            return False, "Runtime trace output is not writable at its dedicated mount."
    return True, next(iter(networks))


def _validate_trace(path: Path) -> tuple[dict[str, int], str]:
    if not path.is_file() or path.is_symlink():
        raise ValueError("Runtime tracer did not produce a regular trace artifact.")
    content = path.read_bytes()
    if len(content) > _MAX_TRACE_BYTES:
        raise ValueError("Runtime trace exceeded the 1 MiB output limit.")
    document = json.loads(content.decode("utf-8"))
    if not isinstance(document, dict) or document.get("schema_version") != "1.0.0":
        raise ValueError("Runtime trace does not match the supported schema version.")
    names = ("ajax_actions", "rest_routes", "shortcodes", "cap_checks", "option_writes")
    observations: dict[str, int] = {}
    for name in names:
        value = document.get(name)
        if not isinstance(value, list) or len(value) > 2000:
            raise ValueError(f"Runtime trace field {name!r} is malformed or exceeds its event limit.")
        observations[name] = len(value)
    blocked = document.get("blocked_outbound_http_count")
    if isinstance(blocked, bool) or not isinstance(blocked, int) or blocked < 0:
        raise ValueError("Runtime trace outbound-block counter is malformed.")
    observations["blocked_outbound_http_count"] = blocked
    return observations, hashlib.sha256(content).hexdigest()


def run_runtime_trace(
    *,
    plugin_dir: Path,
    plugin_slug: str,
    plugin_file: str,
    output_dir: Path,
    allowed_roots: tuple[Path, ...],
    wordpress_image: str,
    database_image: str,
    confirm_execution: bool = False,
    timeout_seconds: int = 180,
    docker_binary: str | None = None,
) -> RuntimeLabResult:
    """Run an explicitly selected local plugin inside the disposable internal-network lab."""
    if confirm_execution is not True:
        return RuntimeLabResult("refused", ["Set confirm_execution=true to authorize isolated plugin-code execution."])
    if os.environ.get("WP_AUDIT_RUNTIME_LAB_ENABLED") != "1":
        return RuntimeLabResult(
            "refused",
            ["Runtime lab is disabled by default; set WP_AUDIT_RUNTIME_LAB_ENABLED=1 in the local MCP host environment to enable it."],
        )
    if not allowed_roots:
        return RuntimeLabResult("refused", ["Runtime lab requires at least one explicit allowed root."])
    if not _SLUG_RE.fullmatch(plugin_slug):
        return RuntimeLabResult("refused", ["Plugin slug must contain only lowercase letters, digits, and hyphens."])
    if not isinstance(wordpress_image, str) or not isinstance(database_image, str):
        return RuntimeLabResult("refused", ["Runtime image references must be strings pinned by digest."])
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 30 <= timeout_seconds <= 240:
        return RuntimeLabResult("refused", ["Runtime lab timeout must be between 30 and 240 seconds."])

    try:
        roots = tuple(Path(root).resolve(strict=True) for root in allowed_roots)
        original_plugin_root = Path(plugin_dir)
        if original_plugin_root.is_symlink():
            return RuntimeLabResult("refused", ["Runtime lab does not accept a symlinked plugin directory."])
        plugin_root = original_plugin_root.resolve(strict=True)
        out_dir = Path(output_dir).resolve()
    except (OSError, RuntimeError) as exc:
        return RuntimeLabResult("refused", [f"Runtime lab input path is invalid: {exc}"])
    if not plugin_root.is_dir() or not _is_within(plugin_root, roots):
        return RuntimeLabResult("refused", ["Plugin directory is outside the configured allowed roots."])
    try:
        _validate_plugin_file(plugin_root, plugin_file)
    except (OSError, ValueError) as exc:
        return RuntimeLabResult("refused", [str(exc)])
    if not _is_within(out_dir, roots):
        return RuntimeLabResult("refused", ["Trace output directory is outside the configured allowed roots."])
    if out_dir == plugin_root or plugin_root in out_dir.parents or out_dir in plugin_root.parents:
        return RuntimeLabResult("refused", ["Trace output and plugin source directories must be disjoint."])
    if out_dir.exists() and (not out_dir.is_dir() or any(out_dir.iterdir())):
        return RuntimeLabResult("refused", ["Trace output directory must be empty to avoid overwriting prior artifacts."])

    wordpress_digest = _digest_from_image(wordpress_image)
    database_digest = _digest_from_image(database_image)
    if wordpress_digest is None or database_digest is None:
        return RuntimeLabResult("refused", ["Both lab images must use an explicit sha256 digest reference."])
    docker = docker_binary or shutil.which("docker")
    if not docker:
        return RuntimeLabResult("refused", ["Docker CLI is unavailable; runtime lab did not execute."])
    if not all(path.is_file() for path in (_COMPOSE_FILE, _TRACER_FILE, _RUN_SCRIPT, _PHP_INI)):
        return RuntimeLabResult("refused", ["Runtime lab package is incomplete."])

    out_dir.mkdir(parents=True, exist_ok=True)
    trace_path = out_dir / "trace.json"
    project = "wpauditlab" + uuid.uuid4().hex[:12]
    network_name = project + "_lab"
    environment = os.environ.copy()
    for variable in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
        environment.pop(variable, None)
    environment.update(
        {
            "WP_AUDIT_PLUGIN_DIR": str(plugin_root),
            "WP_AUDIT_PLUGIN_SLUG": plugin_slug,
            "WP_AUDIT_PLUGIN_FILE": plugin_file.replace("\\", "/"),
            "WP_AUDIT_TRACE_FILE": str(trace_path),
            "WP_AUDIT_TRACE_PLUGIN": str(_TRACER_FILE.resolve()),
            "WP_AUDIT_LAB_SCRIPT": str(_RUN_SCRIPT.resolve()),
            "WP_AUDIT_PHP_INI": str(_PHP_INI.resolve()),
            "WP_AUDIT_LAB_NETWORK": network_name,
            "WP_AUDIT_WORDPRESS_IMAGE": wordpress_image,
            "WP_AUDIT_DB_IMAGE": database_image,
            "WP_AUDIT_DB_PASSWORD": secrets.token_urlsafe(24),
            "WP_AUDIT_DB_ROOT_PASSWORD": secrets.token_urlsafe(24),
            "WP_AUDIT_ADMIN_PASSWORD": secrets.token_urlsafe(24),
            "COMPOSE_DISABLE_ENV_FILE": "1",
        }
    )
    compose = [docker, "compose", "--project-name", project, "--file", str(_COMPOSE_FILE)]
    compose_started = False
    images = {"wordpress": wordpress_image, "database": database_image}
    try:
        local_context, context_endpoint = _bind_local_docker_context(docker, environment)
        if not local_context:
            return RuntimeLabResult("refused", [context_endpoint])
        for image, digest in ((wordpress_image, wordpress_digest), (database_image, database_digest)):
            if not _verify_local_image(docker, image, digest, environment):
                return RuntimeLabResult("refused", ["Pinned runtime image is not present locally with the expected digest; pulling is disabled."])
        config_result = _run_command(compose + ["config", "--format", "json"], env=environment, timeout=20)
        if config_result.returncode != 0:
            return RuntimeLabResult("refused", ["Docker Compose rejected the lab configuration: " + config_result.stderr.strip()[:300]])
        try:
            compose_config = json.loads(config_result.stdout)
        except json.JSONDecodeError:
            return RuntimeLabResult("refused", ["Docker Compose returned invalid normalized configuration."])
        valid, reason = _verify_compose_config(
            compose_config,
            plugin_dir=plugin_root,
            trace_file=trace_path,
            wordpress_image=wordpress_image,
            database_image=database_image,
        )
        if not valid:
            return RuntimeLabResult("refused", [reason])

        trace_path.touch(exist_ok=False)
        compose_started = True
        start = _run_command(compose + ["up", "--detach", "db", "wordpress"], env=environment, timeout=60)
        if start.returncode != 0:
            return RuntimeLabResult("failed", ["Runtime lab containers did not start: " + start.stderr.strip()[:300]])

        inspected_services: dict[str, dict[str, Any]] = {}
        for service in ("db", "wordpress"):
            id_result = _run_command(compose + ["ps", "--quiet", service], env=environment, timeout=15)
            container_id = id_result.stdout.strip()
            if id_result.returncode != 0 or not container_id:
                return RuntimeLabResult("refused", [f"Could not identify the isolated {service} container."])
            inspected_services[service] = _inspect_container(docker, container_id, environment)

        wordpress_ok, wordpress_detail = _verify_container(
            inspected_services["wordpress"], expected_image=wordpress_image, required_mount="/lab/plugin"
        )
        database_ok, database_detail = _verify_container(
            inspected_services["db"], expected_image=database_image, required_mount="/var/lib/mysql"
        )
        if not wordpress_ok or not database_ok:
            return RuntimeLabResult("refused", [wordpress_detail if not wordpress_ok else database_detail])
        network_name_actual = next(iter(inspected_services["wordpress"]["NetworkSettings"]["Networks"]))
        database_networks = inspected_services["db"]["NetworkSettings"]["Networks"]
        if set(database_networks) != {network_name_actual}:
            return RuntimeLabResult("refused", ["Database and WordPress are not isolated on the same single internal network."])
        trace_mount_ok, trace_mount_detail = _verify_container(
            inspected_services["wordpress"], expected_image=wordpress_image, required_mount="/trace/trace.json"
        )
        if not trace_mount_ok:
            return RuntimeLabResult("refused", [trace_mount_detail])
        network_result = _run_command([docker, "network", "inspect", network_name_actual], env=environment, timeout=15)
        if network_result.returncode != 0:
            return RuntimeLabResult("refused", ["Could not verify the runtime lab's Docker network."])
        network_records = json.loads(network_result.stdout)
        if not isinstance(network_records, list) or not network_records or network_records[0].get("Internal") is not True:
            return RuntimeLabResult("refused", ["Docker network is not confirmed as internal/no-egress."])

        wordpress_id = inspected_services["wordpress"].get("Id")
        execution = _run_command(
            [docker, "exec", str(wordpress_id), "/bin/sh", "/lab/run.sh"],
            env=environment,
            timeout=timeout_seconds,
        )
        if execution.returncode != 0:
            return RuntimeLabResult("incomplete", ["Plugin lab run failed or timed out: " + execution.stderr.strip()[:300]])
        observations, trace_hash = _validate_trace(trace_path)
        return RuntimeLabResult(
            "completed",
            [_UNTRUSTED_WARNING],
            str(trace_path),
            trace_hash,
            observations,
            images,
            {
                "network_internal": True,
                "plugin_mount_read_only": True,
                "root_filesystem_read_only": True,
                "bounded_resources": True,
                "plugin_output_is_untrusted": True,
                "docker_endpoint": context_endpoint,
            },
        )
    except (OSError, subprocess.TimeoutExpired, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        return RuntimeLabResult("incomplete", [f"Runtime lab did not complete safely: {exc}"])
    finally:
        if compose_started:
            try:
                _run_command(compose + ["kill"], env=environment, timeout=10)
                _run_command(
                    compose + ["down", "--volumes", "--remove-orphans", "--timeout", "3"],
                    env=environment,
                    timeout=20,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
        if trace_path.exists() and trace_path.is_file() and trace_path.stat().st_size == 0:
            trace_path.unlink(missing_ok=True)


__all__ = ["RuntimeLabResult", "run_runtime_trace"]