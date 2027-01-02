"""Cross-request privilege boundary crossing detection.

QUARANTINED (wire-or-quarantine 2026-12-29) -- see experimental/README.md. Needs actor-tagged workspace writer->reader pairs; candidate-local wiring would fabricate one end.

Detects scenarios where a low-privilege actor (Subscriber/Contributor) performs
a state write (option/meta/transient/file/cron) that is later consumed by a
higher-privilege or differently-privileged context (Admin screen, cron job,
REST route with broad permissions, etc.). This is the P1 "Cross-Request
State-Flow Graph" gap: persisting writer/readers with privilege tiers into
DuckDB and joining against a versioned WordPress core semantic model.

Key detection:
- Subscriber writes option/user_meta → admin renders unescaped
- Subscriber writes transient → cron consumes and executes
- Contributor writes post content → unauthenticated/anon renders it
- User with low cap writes option that another low-cap reads via nopriv route
- File write by low cap → served by web server as executable/upload path

Feature flag: ``privilege_crossing`` (env ``WP_AUDIT_PRIVILEGE_CROSSING=1``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from dataclasses import dataclass
from typing import Any

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "privilege_crossing"
FLAG_ENV = "WP_AUDIT_PRIVILEGE_CROSSING"

# Capability tiers matching the master plan
CAP_NONE = 0          # UNAUTH
CAP_SUBSCRIBER = 1    # LOW
CAP_CONTRIBUTOR = 2    # LOW+ 
CAP_EDITOR = 2         # same as contributor for our purposes
CAP_AUTHOR = 2         # same as contributor
CAP_MODERATOR = 2      # same
CAP_MANAGE_OPTIONS = 3 # HIGH

ACTOR_RANK = {
    "anonymous": 0,
    "subscriber": 1,
    "contributor": 2,
    "author": 2,
    "editor": 3,
    "administrator": 4,
}

# Sinks that execute/consume stored state in dangerous ways
EXECUTION_CONSUMERS = {
    "update_option": {"dangerous": False, "note": "storage"},
    "add_option": {"dangerous": False, "note": "storage"},
    "update_post_meta": {"dangerous": False, "note": "storage"},
    "update_user_meta": {"dangerous": False, "note": "storage"},
    "set_transient": {"dangerous": False, "note": "storage"},
    "set_site_transient": {"dangerous": False, "note": "storage"},
    "wp_handle_upload": {"dangerous": True, "note": "file write"},
    "move_uploaded_file": {"dangerous": True, "note": "file write"},
    "copy_file": {"dangerous": True, "note": "file write"},
    "rename_file": {"dangerous": True, "note": "file write"},
    "file_put_contents": {"dangerous": True, "note": "file write"},
    "wp_schedule_event": {"dangerous": True, "note": "cron registration"},
    "wp_schedule_single_event": {"dangerous": True, "note": "cron registration"},
    "register_rest_route": {"dangerous": False, "note": "registration"},
    "add_action": {"dangerous": False, "note": "registration"},
    "add_filter": {"dangerous": False, "note": "registration"},
}

# Consumers that render stored state (XSS risk)
RENDER_CONSUMERS = {
    "esc_html", "esc_attr", "esc_url",
    "wp_kses_post", "wp_kses",
    "sanitize_text_field",
    "the_content", "the_excerpt",
    "do_shortcode",
}

# Cron actions that execute
CRON_ACTIONS = {
    "wp_schedule_event", "wp_schedule_single_event",
    "as_enqueue_async_action",
}


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class PrivilegeCrossing:
    """A cross-request privilege boundary crossing."""
    file: str = ""
    line: int = 0
    write_actor: str = ""        # e.g., "subscriber"
    write_cap: int = 0
    write_function: str = ""     # e.g., "update_option"
    write_key: str = ""          # option/meta/transient key or file path
    read_actor: str = ""         # e.g., "administrator" (rendering)
    read_cap: int = 0
    read_function: str = ""      # e.g., "esc_html", "do_shortcode"
    severity: str = "info"       # info | medium | high | critical
    reason: str = ""
    crossing_type: str = ""      # "xss_render" | "file_exec" | "cron_exec" | "cap_escalation"

    def to_dict(self) -> dict[str, Any]:
        data = {
            "schema_version": SCHEMA_VERSION,
            "record_type": "privilege_crossing",
            "file": self.file,
            "line": self.line,
            "write_actor": self.write_actor,
            "write_cap": self.write_cap,
            "write_function": self.write_function,
            "write_key": self.write_key,
            "read_actor": self.read_actor,
            "read_cap": self.read_cap,
            "read_function": self.read_function,
            "severity": self.severity,
            "reason": self.reason,
            "crossing_type": self.crossing_type,
        }
        data["receipt"] = _sha256(json.dumps(data, sort_keys=True, separators=(",", ":")))
        return data


def analyze_privilege_crossing(
    write_actor: str,
    write_function: str,
    write_key: str,
    read_actor: str,
    read_function: str,
    *,
    file: str = "",
    line: int = 0,
) -> PrivilegeCrossing:
    """Analyze a potential cross-request privilege boundary crossing.

    Detects: low-priv actor writes state that high-priv or different-priv actor
    consumes in a dangerous way (execution, unescaped rendering, etc.).

    Args:
        write_actor: actor performing the write (anonymous, subscriber, etc.)
        write_function: PHP function doing the write
        write_key: key/file/event/route being written
        read_actor: actor performing the read/consume
        read_function: PHP function doing the consume
        file: source file
        line: source line
    """
    write_rank = ACTOR_RANK.get(write_actor.lower(), 0)
    read_rank = ACTOR_RANK.get(read_actor.lower(), 0)

    # Check if this is a storage write
    write_info = EXECUTION_CONSUMERS.get(write_function)
    if not write_info:
        # Not a recognized state write — not a crossing
        return PrivilegeCrossing(
            file=file, line=line,
            write_actor=write_actor, write_function=write_function, write_key=write_key,
            read_actor=read_actor, read_function=read_function,
            severity="info", reason="not_a_state_write",
            crossing_type="none",
        )

    # Determine if the WRITE itself is dangerous (executable file, cron registration, upload)
    write_is_dangerous = write_function in CRON_ACTIONS or write_info.get("dangerous", False)
    # Determine if the READ is a dangerous consumer (rendering or execution)
    read_is_dangerous = read_function in CRON_ACTIONS or read_function in RENDER_CONSUMERS

    # Determine crossing type
    crossing_type = "none"
    severity = "info"
    reason = "no_risk_pattern"

    if write_is_dangerous and read_is_dangerous:
        # Low-priv writes executable state; higher/other actor executes/renders it
        crossing_type = "cron_exec" if write_function in CRON_ACTIONS else "file_exec"
        severity = "critical"
        reason = f"low_priv({write_actor}) writes executable state; {read_actor} executes/renders"
    elif write_is_dangerous:
        # Dangerous write (file upload, cron reg) — ANY reader is a problem since
        # the artifact is on disk or scheduled regardless of reader privilege
        crossing_type = "file_exec" if write_function not in CRON_ACTIONS else "cron_exec"
        severity = "critical"
        reason = f"low_priv({write_actor}) writes executable artifact; served/executed by {read_actor}"
    elif read_is_dangerous and write_rank <= read_rank:
        # Storage write consumed by rendering
        crossing_type = "xss_render"
        if write_rank < read_rank:
            severity = "high"
            reason = f"low_priv({write_actor}) writes unrendered content; {read_actor} renders it"
        else:
            severity = "medium"
            reason = f"same_tier({write_actor}) writes unrendered content; rendering consumer"
    elif write_rank < read_rank:
        # Different tiers but neither execution nor render — still worth noting
        severity = "info"
        reason = f"cross_tier_write({write_actor}->{read_actor})"
    else:
        # Same tier or higher
        severity = "info"
        reason = "same_or_higher_tier"

    return PrivilegeCrossing(
        file=file, line=line,
        write_actor=write_actor, write_cap=write_rank, write_function=write_function,
        write_key=write_key,
        read_actor=read_actor, read_cap=read_rank, read_function=read_function,
        severity=severity, reason=reason, crossing_type=crossing_type,
    )


def detect_cap_escalation(
    candidate_id: str,
    file: str,
    line: int,
    write_actor: str,
    write_function: str,
    read_actor: str,
    read_function: str,
) -> dict[str, Any]:
    """Full record for a privilege crossing, with receipt."""
    crossing = analyze_privilege_crossing(
        write_actor, write_function, "", read_actor, read_function,
        file=file, line=line,
    )
    record = crossing.to_dict()
    record["candidate_id"] = candidate_id
    return record


# ── CLI ──────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-id", default="cand-test")
    parser.add_argument("--file", default="plugin.php")
    parser.add_argument("--line", type=int, default=1)
    parser.add_argument("--write-actor", required=True, help="actor performing write (e.g., subscriber)")
    parser.add_argument("--write-function", required=True, help="write function (e.g., update_option)")
    parser.add_argument("--write-key", default="", help="key/path/event being written")
    parser.add_argument("--read-actor", required=True, help="actor consuming (e.g., administrator)")
    parser.add_argument("--read-function", required=True, help="consume function (e.g., esc_html)")
    args = parser.parse_args(argv)

    record = detect_cap_escalation(
        args.candidate_id, args.file, args.line,
        args.write_actor, args.write_function,
        args.read_actor, args.read_function,
    )
    print(json.dumps(record, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
