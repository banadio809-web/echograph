"""Safety governor (EG-006).

EchoGraph executes only against disposable local sandboxes.
Egress is denied by default. Budgets are hard caps.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse


class SafetyError(Exception):
    pass


@dataclass(frozen=True)
class ResourceCaps:
    max_executions: int = 250
    max_wall_seconds: int = 900
    max_resets: int = 250
    max_event_bytes: int = 8 * 1024 * 1024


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
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise SafetyError("target scheme must be http or https: " + url)
        if not self.host_allowed(parsed.hostname):
            raise SafetyError("target is not a sandbox host: " + str(parsed.hostname))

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
