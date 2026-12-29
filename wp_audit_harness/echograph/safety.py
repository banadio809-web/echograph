"""Safety governor (EG-006).

EchoGraph executes only against disposable local sandboxes.
Egress is denied by default. Budgets are hard caps.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit


class SafetyError(Exception):
    pass


@dataclass(frozen=True)
class ResourceCaps:
    max_executions: int = 250
    max_wall_seconds: int = 900
    max_resets: int = 250
    max_event_bytes: int = 8 * 1024 * 1024
    max_response_bytes: int = 1 * 1024 * 1024


@dataclass(frozen=True)
class SafetyGovernor:
    allowed_hosts: frozenset = frozenset({
        "localhost", "127.0.0.1", "::1",
        "wordpress", "wp", "mariadb", "db",
    })
    allowed_suffixes: tuple = (".sandbox.local", ".test")

    def host_allowed(self, host: str | None) -> bool:
        if not host:
            return False
        host = host.lower().strip("[]")
        return host in self.allowed_hosts or host.endswith(self.allowed_suffixes)

    def check_target(self, url: str) -> None:
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https"):
            raise SafetyError("target scheme must be http or https: " + url)
        if not self.host_allowed(parsed.hostname):
            raise SafetyError("target is not a sandbox host: " + str(parsed.hostname))
        if (parsed.username or parsed.password or parsed.query
                or parsed.fragment):
            raise SafetyError(
                "sandbox base URL cannot contain credentials, query, or fragment")

    def check_local_path(self, path: str) -> str:
        if any(ord(char) < 0x20 or ord(char) == 0x7f for char in path):
            raise SafetyError("request path contains control characters")
        parsed = urlsplit(path)
        layers = [parsed.path]
        current = parsed.path
        for _ in range(4):
            current = unquote(current)
            layers.append(current)
            if current == layers[-2]:
                break
        unsafe_layer = any(
            not layer.startswith("/") or "\\" in layer
            or layer.startswith("//")
            or any(ord(char) < 0x20 or ord(char) == 0x7f
                   for char in layer)
            or any(part in (".", "..")
                   for part in PurePosixPath(layer).parts)
            for layer in layers)
        if (parsed.scheme or parsed.netloc or parsed.fragment
                or unsafe_layer
                or any(ord(char) < 0x20 or ord(char) == 0x7f
                       for char in parsed.query)):
            raise SafetyError("request path must remain inside the local sandbox")
        return path

    def check_egress(self, host: str) -> None:
        if not self.host_allowed(host):
            raise SafetyError("egress denied to non-sandbox host: " + host)

    def check_budget(self, executions: int, wall_seconds: float,
                     resets: int, caps: ResourceCaps) -> None:
        if executions > caps.max_executions:
            raise SafetyError("execution budget exceeded")
        if wall_seconds > caps.max_wall_seconds:
            raise SafetyError("wall time budget exceeded")
        if resets > caps.max_resets:
            raise SafetyError("sandbox reset budget exceeded")
