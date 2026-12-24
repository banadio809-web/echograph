"""Event emitter with caps and redaction (EG-208).

Events are the contract between the PHP agent and every later
stage. Previews are truncated with a marker, secrets are never
emitted, and hitting the event cap produces one explicit cap
event instead of silent loss.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

EVENT_KINDS = (
    "request_start", "request_end", "dispatch", "sink",
    "storage_write", "storage_read", "comparison", "coverage",
    "error", "state_diff", "agent_degraded",
)

SECRET_KEYS = {
    "authorization", "cookie", "set-cookie", "password", "passwd",
    "secret", "api_key", "apikey", "_wpnonce", "nonce_value",
    "auth_key", "secure_auth_key", "logged_in_key", "nonce_key",
    "auth_salt", "secure_auth_salt", "logged_in_salt", "nonce_salt",
}

_HEADER_PATTERN = re.compile(
    r"(?im)^(authorization|cookie|set-cookie)(\s*:\s*).+$")
_SECRET_PATTERN = re.compile(
    r"(?i)(authorization|cookie|password|passwd|secret|api[_-]?key)"
    r"(\s*[:=]\s*)(?:bearer\s+)?(\S+)")


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: ("[redacted]" if str(k).lower() in SECRET_KEYS
                    else redact(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        value = _HEADER_PATTERN.sub(r"\1\2[redacted]", value)
        return _SECRET_PATTERN.sub(r"\1\2[redacted]", value)
    return value


def _preview(text: str, max_bytes: int) -> tuple[str, bool]:
    raw = text.encode("utf-8", "replace")
    if len(raw) <= max_bytes:
        return text, False
    clipped = raw[:max_bytes].decode("utf-8", "ignore")
    return clipped + f"[truncated {len(raw) - max_bytes} bytes]", True


def summarize_arg(index: int, value: Any,
                  echo_tokens: tuple[str, ...] = (),
                  max_preview_bytes: int = 512) -> dict[str, Any]:
    if isinstance(value, (dict, list)):
        text = json.dumps(redact(value), sort_keys=True, default=str)
        type_name = "array" if isinstance(value, list) else "object"
    elif value is None:
        text, type_name = "", "null"
    elif isinstance(value, bool):
        text, type_name = str(value).lower(), "boolean"
    elif isinstance(value, (int, float)):
        text, type_name = str(value), "number"
    else:
        text, type_name = redact(str(value)), "string"
    raw = text.encode("utf-8", "replace")
    preview, truncated = _preview(text, max_preview_bytes)
    matches = []
    for token in echo_tokens:
        start = 0
        while token:
            found = text.find(token, start)
            if found < 0:
                break
            matches.append({"token": token,
                            "range": [found, found + len(token)]})
            start = found + len(token)
    return {
        "index": index, "type": type_name, "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "preview": preview, "truncated": truncated,
        "echo_matches": matches,
    }


def validate_event(event: dict[str, Any]) -> None:
    required = ("event_id", "execution_id", "step", "seq", "kind",
                "actor", "guard_mode")
    missing = [k for k in required if k not in event]
    if missing:
        raise ValueError("event missing keys: " + ", ".join(missing))
    if event["kind"] not in EVENT_KINDS:
        raise ValueError("unknown event kind: " + str(event["kind"]))
    if event["guard_mode"] not in ("enforced", "bypassed_exploration"):
        raise ValueError("unknown guard_mode: " + str(event["guard_mode"]))


class EventEmitter:
    def __init__(self, execution_id: str, actor: str = "anonymous",
                 guard_mode: str = "enforced", step: int = 1,
                 max_events: int = 5000, max_arg_bytes: int = 8192,
                 echo_tokens: tuple[str, ...] = (),
                 path: str | Path | None = None):
        self.execution_id = execution_id
        self.actor = actor
        self.guard_mode = guard_mode
        self.step = step
        self.max_events = max_events
        self.max_arg_bytes = max_arg_bytes
        self.echo_tokens = tuple(echo_tokens)
        self.path = Path(path) if path else None
        self.events: list[dict[str, Any]] = []
        self._seq = 0
        self._cap_reported = False
        self.dropped = 0

    def emit(self, kind: str, target: str | None = None,
             site: dict[str, Any] | None = None,
             args: list[Any] | None = None,
             **extra: Any) -> dict[str, Any] | None:
        if kind not in EVENT_KINDS:
            raise ValueError("unknown event kind: " + kind)
        if self._seq >= self.max_events:
            self.dropped += 1
            if not self._cap_reported:
                self._cap_reported = True
                return self._emit_now(
                    "error", target="event_cap",
                    code="event_cap_reached", max_events=self.max_events)
            return None
        return self._emit_now(kind, target=target, site=site,
                              args=args, **extra)

    def _emit_now(self, kind, target=None, site=None, args=None, **extra):
        self._seq += 1
        event: dict[str, Any] = {
            "event_id": f"evt_{self.execution_id}_{self._seq}",
            "execution_id": self.execution_id,
            "step": self.step,
            "seq": self._seq,
            "kind": kind,
            "actor": self.actor,
            "guard_mode": self.guard_mode,
        }
        if target is not None:
            event["target"] = target
        if site is not None:
            event["site"] = site
        if args is not None:
            event["args"] = [
                summarize_arg(i, arg, self.echo_tokens,
                              self.max_arg_bytes)
                for i, arg in enumerate(args)]
        event.update(redact(extra))
        validate_event(event)
        self.events.append(event)
        if self.path is not None:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, sort_keys=True) + "\n")
        return event


def load_events(path: str | Path) -> list[dict[str, Any]]:
    events = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            event = json.loads(line)
            validate_event(event)
            events.append(event)
    return events


def summarize_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Compact digest so a human never pastes raw coverage."""
    by_kind: dict[str, int] = {}
    sinks, dispatch, degraded = [], [], []
    coverage_files: list[str] = []
    for event in events:
        kind = event.get("kind", "unknown")
        by_kind[kind] = by_kind.get(kind, 0) + 1
        if kind == "sink":
            preview = ""
            args = event.get("args") or []
            if args:
                preview = str(args[0].get("preview", ""))[:160]
            site = event.get("site") or {}
            path = str(site.get("file") or "").replace("\\", "/")
            if "/plugins/" in path:
                scope = "plugin"
            elif "/mu-plugins/" in path:
                scope = "mu_plugin"
            elif "/themes/" in path:
                scope = "theme"
            elif "/wp-includes/" in path or "/wp-admin/" in path:
                scope = "core"
            else:
                scope = "unknown"
            sinks.append({"target": event.get("target"),
                          "site": event.get("site"),
                          "site_scope": scope,
                          "preview": preview})
        elif kind == "dispatch":
            dispatch.append({
                "hook": event.get("target"),
                "callbacks": [c.get("callback") for c in
                              event.get("callbacks") or []]})
        elif kind == "agent_degraded":
            degraded.append(event.get("reason"))
        elif kind == "coverage":
            coverage_files = sorted((event.get("files") or {}).keys())
    return {"events": len(events), "by_kind": by_kind,
            "sinks": sinks, "dispatch": dispatch,
            "agent_degraded": degraded,
            "coverage_driver": "pcov",
            "coverage_files": coverage_files}
