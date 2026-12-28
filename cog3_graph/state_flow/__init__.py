"""Second-order state-flow and read-context mismatch model (Plan 14 foundation).

Matches storage writes (options, meta, transients, cookies, files, tables) to
later reads, tracks actor privilege boundaries and reader escaping context, and
emits receipt-backed store-flow candidates.

Feature flag: ``second_order_state_flow`` (env
``WP_AUDIT_SECOND_ORDER_STATE_FLOW=1``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "second_order_state_flow"
FLAG_ENV = "WP_AUDIT_SECOND_ORDER_STATE_FLOW"

ACTOR_RANK = {
    "anonymous": 0,
    "subscriber": 1,
    "customer": 1,
    "contributor": 2,
    "author": 3,
    "editor": 4,
    "administrator": 5,
    "unknown": -1,
}
SENSITIVE_OPTIONS = frozenset(
    {
        "users_can_register", "default_role", "siteurl", "home", "admin_email",
        "template", "stylesheet", "active_plugins",
    }
)
SAFE_ESCAPING = {
    "html": frozenset({"esc_html", "wp_kses", "wp_kses_post"}),
    "attribute": frozenset({"esc_attr", "esc_html"}),
    "js": frozenset({"esc_js"}),
    "sql": frozenset({"esc_sql", "prepare"}),
    "file_path": frozenset({"basename", "realpath", "sanitize_file_name"}),
}


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _receipt(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "receipt"}
    return _sha256(json.dumps(body, sort_keys=True, separators=(",", ":")))


def make_write(
    *,
    write_id: str | None = None,
    container: str,
    key: str | None,
    actor: str = "unknown",
    source: str = "request",
    sanitizers: list[str] | None = None,
    file: str = "",
    line: int = 0,
) -> dict[str, Any]:
    wid = write_id or "sw_" + _sha256(f"{container}:{key}:{actor}:{file}:{line}")[:20]
    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "state_write",
        "write_id": wid,
        "container": container,
        "key_domain": key,
        "actor": actor,
        "source": source,
        "sanitizers": list(sanitizers or []),
        "file": file,
        "line": line,
    }
    record["receipt"] = _receipt(record)
    return record


def make_read(
    *,
    read_id: str | None = None,
    container: str,
    key: str | None,
    actor: str = "unknown",
    context: str = "html",
    escaping: str | None = None,
    file: str = "",
    line: int = 0,
) -> dict[str, Any]:
    rid = read_id or "sr_" + _sha256(f"{container}:{key}:{actor}:{context}:{file}:{line}")[:20]
    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "state_read",
        "read_id": rid,
        "container": container,
        "key_domain": key,
        "actor": actor,
        "context": context,
        "escaping": escaping,
        "file": file,
        "line": line,
    }
    record["receipt"] = _receipt(record)
    return record


def _keys_match(write_key: str | None, read_key: str | None) -> bool:
    if write_key is None or read_key is None:
        return True
    return write_key == read_key


def _boundary_crossing(write_actor: str, read_actor: str) -> bool | None:
    w = ACTOR_RANK.get(write_actor, -1)
    r = ACTOR_RANK.get(read_actor, -1)
    if w < 0 or r < 0:
        return None
    return w < r


def find_state_flow_candidates(
    writes: list[dict[str, Any]],
    reads: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Pair writes and reads into second-order state-flow candidates."""
    candidates: list[dict[str, Any]] = []
    for write in writes:
        for read in reads:
            if write.get("container") != read.get("container"):
                continue
            if not _keys_match(write.get("key_domain"), read.get("key_domain")):
                continue
            boundary = _boundary_crossing(write.get("actor", "unknown"), read.get("actor", "unknown"))
            if boundary is False:
                candidates.append(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "record_type": "state_flow_candidate",
                        "candidate_id": "sf_" + _sha256(f"{write['write_id']}:{read['read_id']}")[:20],
                        "write_id": write["write_id"],
                        "read_id": read["read_id"],
                        "boundary_crossing": False,
                        "impact_class": "none",
                        "verdict": "no_boundary_crossing",
                        "reason": "writer actor is not below reader actor",
                        "chain_eligible": False,
                    }
                )
                continue
            if boundary is None:
                candidates.append(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "record_type": "state_flow_candidate",
                        "candidate_id": "sf_" + _sha256(f"{write['write_id']}:{read['read_id']}")[:20],
                        "write_id": write["write_id"],
                        "read_id": read["read_id"],
                        "boundary_crossing": None,
                        "impact_class": "unknown",
                        "verdict": "unknown",
                        "reason": "writer or reader actor unresolved",
                        "chain_eligible": False,
                    }
                )
                continue

            context = str(read.get("context") or "html")
            escaping = read.get("escaping")
            safe = SAFE_ESCAPING.get(context)
            write_sanitizers = set(write.get("sanitizers") or [])
            if context in {"html", "attribute", "js"}:
                if escaping in (safe or frozenset()):
                    verdict, impact, reason = "killed", "stored_xss", "reader output escaping matches context"
                else:
                    verdict, impact, reason = "candidate", "stored_xss", f"stored value reaches unescaped {context} context"
            elif context == "sql":
                if escaping in (safe or frozenset()) or "esc_sql" in write_sanitizers or "prepare" in write_sanitizers:
                    verdict, impact, reason = "killed", "stored_sqli", "SQL context has context-appropriate escaping"
                else:
                    verdict, impact, reason = "candidate", "stored_sqli", "stored value reaches SQL context without SQL escaping"
            elif context == "serialize":
                if "allowed_classes_false" in write_sanitizers or "unserialize_safe" in write_sanitizers:
                    verdict, impact, reason = "killed", "php_object_injection", "unserialize restricts classes"
                else:
                    verdict, impact, reason = "candidate", "php_object_injection", "attacker-controlled serialized data is read"
            elif context == "file_path":
                if escaping in (safe or frozenset()) or any(s in write_sanitizers for s in ("basename", "realpath", "sanitize_file_name")):
                    verdict, impact, reason = "killed", "arbitrary_file", "path normalization is applied"
                else:
                    verdict, impact, reason = "candidate", "arbitrary_file", "stored path reaches filesystem sink"
            elif context == "security_option":
                verdict, impact, reason = "candidate", "privilege_escalation", "low-privilege write controls a security-sensitive option"
            else:
                verdict, impact, reason = "unknown", "unknown", "reader context is not modeled"

            candidate = {
                "schema_version": SCHEMA_VERSION,
                "record_type": "state_flow_candidate",
                "candidate_id": "sf_" + _sha256(f"{write['write_id']}:{read['read_id']}")[:20],
                "write_id": write["write_id"],
                "read_id": read["read_id"],
                "boundary_crossing": True,
                "impact_class": impact,
                "verdict": verdict,
                "reason": reason,
                "chain_eligible": verdict == "candidate",
            }
            candidate["receipt"] = _receipt(candidate)
            candidates.append(candidate)
    return candidates


def validate_state_flow_record(record: dict[str, Any]) -> None:
    record_type = record.get("record_type")
    required_by_type = {
        "state_write": {
            "write_id", "container", "key_domain", "actor", "source", "sanitizers", "file", "line",
        },
        "state_read": {
            "read_id", "container", "key_domain", "actor", "context", "escaping", "file", "line",
        },
        "state_flow_candidate": {
            "candidate_id", "write_id", "read_id", "boundary_crossing", "impact_class", "verdict",
        },
    }
    if record_type not in required_by_type:
        raise ValueError("unknown state-flow record_type")
    missing = sorted(required_by_type[record_type] - set(record))
    if missing:
        raise ValueError(f"state-flow {record_type} missing fields: {', '.join(missing)}")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported state-flow schema_version")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", required=True)
    parser.add_argument("--key", default=None)
    parser.add_argument("--writer-actor", default="unknown")
    parser.add_argument("--reader-actor", default="unknown")
    parser.add_argument("--context", default="html")
    parser.add_argument("--escaping", default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    write = make_write(container=args.container, key=args.key, actor=args.writer_actor)
    read = make_read(
        container=args.container, key=args.key, actor=args.reader_actor,
        context=args.context, escaping=args.escaping,
    )
    records = [write, read] + find_state_flow_candidates([write], [read])
    lines = []
    for record in records:
        validate_state_flow_record(record)
        lines.append(json.dumps(record, sort_keys=True))
    text = "\n".join(lines) + "\n"
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    print(text.rstrip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
