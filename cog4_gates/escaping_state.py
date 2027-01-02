"""Escaping state transitions (Plan 08 complement to value_domain.py).

value_domain.py models *sanitizer-effect* per context. This module models the
**state-machine** of PHP slash-handling across a function's control flow:

- Superglobals ($_GET, $_POST, etc.) are seeded as ``WP_SLASHED`` from PHP's internal magic_quotes behavior
- ``wp_unslash()`` / ``stripslashes()`` **clears** WP_SLASHED state while **preserving** taint masks
- REST request bodies bypass WP_SLASHED entirely (raw JSON parsing)
- ``wp_magic_quotes()`` (legacy) sets WP_SLASHED on raw input

Feature flag: ``escaping_state`` (env ``WP_AUDIT_ESCAPING_STATE=1``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from dataclasses import dataclass
from enum import Enum
from typing import Any

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "escaping_state"
FLAG_ENV = "WP_AUDIT_ESCAPING_STATE"


def feature_enabled() -> bool:
    # Default-on kill path (mirrors guard_prover posture): the env
    # var is an explicit opt-out only.
    return os.environ.get(FLAG_ENV, "1").strip().lower() not in {"0", "false", "no", "off"}


class EscapeState(Enum):
    """Per-variable escaping state in PHP execution."""
    UNKNOWN = "unknown"       # Not yet analyzed
    WP_SLASHED = "wp_slashed"  # Passed through wp_magic_quotes (or implicit superglobal slash)
    DEV_SLASHED = "dev_slashed"  # Custom addslashes-like handler
    ESC_SQL_ESCAPED = "esc_sql_escaped"  # Passed through esc_sql
    RAW_BODY = "raw_body"      # REST API raw JSON body (no slash handling)
    UNSLASHED = "unslashed"   # Cleared by wp_unslash / stripslashes


@dataclass(frozen=True)
class EscapeTransition:
    """A single state transition along a code path."""
    variable: str          # e.g., "$_POST['n']", "$input"
    from_state: EscapeState
    to_state: EscapeState
    trigger: str           # e.g., "wp_unslash()", "esc_sql()", default=""
    file: str = ""
    line: int = 0
    mask_preserved: bool = True  # Taint mask survives this transition


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ── Transition rules ────────────────────────────────────────────────────

TRANSITION_TABLE = {
    # From state → (trigger → ToState)
    EscapeState.WP_SLASHED: {
        "wp_unslash": EscapeState.UNSLASHED,
        "stripslashes": EscapeState.UNSLASHED,
        "esc_sql": EscapeState.ESC_SQL_ESCAPED,
        "addslashes": EscapeState.DEV_SLASHED,  # Re-slash after unslash
    },
    EscapeState.DEV_SLASHED: {
        "wp_unslash": EscapeState.UNSLASHED,
        "stripslashes": EscapeState.UNSLASHED,
        "esc_sql": EscapeState.ESC_SQL_ESCAPED,
    },
    EscapeState.UNKNOWN: {
        "wp_magic_quotes": EscapeState.WP_SLASHED,
        "wp_unslash": EscapeState.UNSLASHED,
        "rest_raw_body": EscapeState.RAW_BODY,
    },
    EscapeState.RAW_BODY: {
        "wp_unslash": EscapeState.UNSLASHED,
        "esc_sql": EscapeState.ESC_SQL_ESCAPED,
    },
}

# Functions that clear WP_SLASHED while preserving ALL taint masks
UNSLASH_FUNCTIONS = frozenset({"wp_unslash", "stripslashes"})

# Functions that set WP_SLASHED
SLASH_SEEDERS = frozenset({"wp_magic_quotes", "wp_slash"})

# REST API raw body markers
RAW_BODY_INDICATORS = frozenset({
    "file_get_contents('php://input')",
    "$_SERVER['REQUEST_BODY']",
    "REST_REQUEST",
    "json_decode(file_get_contents",
})


def seed_superglobal(var_name: str) -> EscapeState:
    """Super globals ($_GET, $_POST, $_COOKIE, $_FILES) start WP_SLASHED in classic WP.

    In the REST API context or with json_decode on php://input, they start RAW_BODY.
    Default fallback is WP_SLASHED for backward compatibility.
    """
    return EscapeState.WP_SLASHED


def seed_rest_param(var_name: str) -> EscapeState:
    """REST API parameters come from parsed JSON — no slashing."""
    return EscapeState.RAW_BODY


def apply_transition(current_state: EscapeState, trigger: str) -> EscapeState:
    """Apply one transition; returns the resulting state."""
    rules = TRANSITION_TABLE.get(current_state, {})
    normalized_trigger = trigger.strip().lower()
    for key, target in rules.items():
        if key in normalized_trigger or normalized_trigger in key:
            return target
    return current_state


def track_escape_path(
    candidate_id: str,
    variable: str,
    initial_state: EscapeState,
    transitions: list[tuple[str, EscapeState]],
    *,
    source_context: str = "request",
    sink: str = "",
) -> dict[str, Any]:
    """Build an escape-state analysis record for a variable flowing to a sink.

    Args:
        candidate_id: parent candidate ID.
        variable: PHP variable reference.
        initial_state: starting state (seeded from source).
        transitions: list of (trigger_function, target_state_after).
        source_context: where the variable originates.
        sink: the sensitive sink it reaches.
    """
    final_state = initial_state
    path_records: list[dict] = []
    for trigger, expected_target in transitions:
        actual = apply_transition(final_state, trigger)
        preserved = actual == EscapeState.UNSLASHED or final_state != EscapeState.UNSLASHED
        path_records.append({
            "variable": variable,
            "from_state": final_state.value,
            "to_state": actual.value,
            "trigger": trigger,
            "mask_preserved": preserved,
        })
        final_state = actual

    # Determine vulnerability verdict based on escape state at sink
    vulnerable = False
    reason = None
    if final_state in {EscapeState.UNSLASHED}:
        # After unslash: taint preserved, slashes removed — still dangerous
        if sink.startswith("wpdb::"):
            vulnerable = True
            reason = "unslashed_input_to_sql_sink"
        elif "xss" in sink.lower() or "echo" in sink.lower():
            vulnerable = True
            reason = "unslashed_input_to_xss_sink"
    elif final_state in {EscapeState.UNKNOWN}:
        # Unknown state after all operations — conservative
        vulnerable = True
        reason = "unknown_escape_state_at_sink"

    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "escape_state_analysis",
        "candidate_id": candidate_id,
        "variable": variable,
        "source_context": source_context,
        "initial_state": initial_state.value,
        "final_state": final_state.value,
        "transition_path": path_records,
        "sink": sink,
        "vulnerable": vulnerable,
        "reason": reason,
    }
    record["receipt"] = _sha256(json.dumps(record, sort_keys=True, separators=(",", ":")))
    return record


def detect_wp_unslash_preservation(
    candidate_id: str,
    variable: str,
    source_taint_mask: int,
    calls: list[str],
    sink: str,
) -> dict[str, Any]:
    """Specifically detect when wp_unslash() preserves taint into a dangerous sink.

    This is the most common false-positive source: static analyzers see wp_unslash
    and think 'taint cleared' — but it only removes slashes, not taint bits.
    """
    has_unslash = any("wp_unslash" in c.lower() or "stripslashes" in c.lower() for c in calls)
    has_sanitizer = any(
        "absint" in c.lower() or "intval" in c.lower() or
        "sanitize_" in c.lower() or "esc_sql" in c.lower()
        for c in calls
    )

    # If slashed -> unslashed -> tainted sink without sanitizer → confirmed vuln
    if has_unslash and not has_sanitizer and source_taint_mask > 0:
        verdict = "vulnerable"
        details = f"{variable} passed through wp_unslash() (removes slashes only); taint mask {source_taint_mask:#x} preserved into {sink}"
    elif has_unslash and has_sanitizer:
        # Check if sanitizer actually strips the relevant mask bits
        stripped_masks = 0
        for c in calls:
            lowered = c.lower()
            if "esc_sql" in lowered:
                stripped_masks |= 0xFFFF  # esc_sql strips ALL taint
            elif "absint" in lowered or "intval" in lowered:
                stripped_masks |= 0xFFFF
        effective_mask = source_taint_mask & ~stripped_masks
        if effective_mask == 0:
            verdict = "killed"
            details = f"Sanitizers strip all taint from {variable}"
        else:
            verdict = "vulnerable"
            details = f"After sanitizers, {effective_mask:#x} remains in {variable}"
    else:
        verdict = "unclear"
        details = "No wp_unslash call detected; state unclear"

    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "wp_unslash_preservation_check",
        "candidate_id": candidate_id,
        "variable": variable,
        "source_taint_mask": source_taint_mask,
        "has_unslash": has_unslash,
        "has_sanitizer": has_sanitizer,
        "calls_seen": calls,
        "verdict": verdict,
        "details": details,
        "sink": sink,
    }
    record["receipt"] = _sha256(json.dumps(record, sort_keys=True, separators=(",", ":")))
    return record


# ── REST body provenance ──────────────────────────────────────────────

def analyze_rest_body_provenance(
    candidate_id: str,
    param_source: str,
    raw_json_parsed: bool,
    content_type: str = "",
) -> dict[str, Any]:
    """Analyze whether a parameter came from a REST raw body.

    REST params from parsed JSON skip PHP's magic_quotes system entirely —
    they enter the taint engine as RAW_BODY rather than WP_SLASHED.
    """
    is_rest = "rest_route" in param_source.lower() or "rest_request" in param_source.lower()
    is_raw = "php://input" in param_source or "json_decode" in param_source

    initial = EscapeState.RAW_BODY if (is_rest or is_raw) else EscapeState.WP_SLASHED

    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "rest_body_provenance",
        "candidate_id": candidate_id,
        "param_source": param_source,
        "is_rest": is_rest,
        "is_raw_json": is_raw,
        "initial_escape_state": initial.value,
        "magic_quotes_applied": not (is_rest or is_raw),
        "content_type": content_type,
    }
    record["receipt"] = _sha256(json.dumps(record, sort_keys=True, separators=(",", ":")))
    return record


# ── CLI ──────────────────────────────────────────────────────────────────


# RAW alias mapping (documented, no enum rename): "RAW" / "RAW_BODY" inputs
# normalize to EscapeState.RAW_BODY. wp_unslash on WP_SLASHED yields
# UNSLASHED per TRANSITION_TABLE -- the RAW_BODY-equivalent "slashes removed,
# taint preserved" state; RAW_BODY --wp_unslash--> also UNSLASHED. So
# callers asking for the raw-after-unslash state should treat UNSLASHED
# as that equivalent (mask preserved, slashes gone).
RAW_STATE = EscapeState.RAW_BODY
def normalize_escape_state(state):
    if isinstance(state, EscapeState):
        return state
    s=str(state or "").strip().lower()
    aliases={"raw": EscapeState.RAW_BODY, "raw_body": EscapeState.RAW_BODY,
             "unslashed": EscapeState.UNSLASHED, "wp_slashed": EscapeState.WP_SLASHED,
             "slashed": EscapeState.WP_SLASHED, "unknown": EscapeState.UNKNOWN,
             "esc_sql_escaped": EscapeState.ESC_SQL_ESCAPED, "dev_slashed": EscapeState.DEV_SLASHED}
    return aliases.get(s, EscapeState.UNKNOWN)

class EscapeTracker:
    """Per-leaf tracker wrapping a TaintMap (lazy import, avoids cycle)."""
    def __init__(self, taint_map=None):
        if taint_map is None:
            from cog4_gates.taint_map import TaintMap as _TM
            taint_map = _TM()
        self.taint_map = taint_map
        self._transitions = {}
    def track(self, var_path, expr, initial=None):
        """Apply TRANSITION_TABLE for calls found in expr (in order); store per-leaf."""
        current = normalize_escape_state(initial) if initial is not None else normalize_escape_state(
            self.taint_map.get_escape(var_path) if hasattr(self.taint_map, "get_escape") else None)
        if current == EscapeState.UNKNOWN and initial is None:
            # seed: superglobal-looking paths start WP_SLASHED, else UNKNOWN stays
            txt = str(var_path) + " " + str(expr or "")
            if "$_" in txt or "GET" in txt or "POST" in txt or "REQUEST" in txt:
                current = EscapeState.WP_SLASHED
            elif "php://input" in txt or "REST" in txt:
                current = EscapeState.RAW_BODY
        history = self._transitions.setdefault(str(var_path), [])
        text = str(expr or "")
        # triggers in order of appearance
        import re as _re
        triggers=[]
        for m in _re.finditer(r"\b(wp_unslash|stripslashes|esc_sql|addslashes|wp_magic_quotes|wp_slash)\b", text):
            triggers.append(m.group(1))
        if not triggers and text.strip().lower() in {"wp_unslash","stripslashes","esc_sql","addslashes","wp_magic_quotes","rest_raw_body"}:
            triggers=[text.strip().lower()]
        for trig in triggers:
            nxt = apply_transition(current, trig)
            if nxt != current or trig:
                history.append(EscapeTransition(variable=str(var_path), from_state=current, to_state=nxt, trigger=trig))
            current = nxt
        if hasattr(self.taint_map, "set_escape"):
            self.taint_map.set_escape(var_path, current)
        else:
            self._transitions[str(var_path)] = history
        return current
    # alias
    def apply(self, var_path, expr, initial=None):
        return self.track(var_path, expr, initial=initial)
    def transitions_for(self, path):
        return list(self._transitions.get(str(path), []))
    def state_for(self, path):
        if hasattr(self.taint_map, "get_escape"):
            st = self.taint_map.get_escape(path)
            if st is not None:
                return normalize_escape_state(st)
        h = self._transitions.get(str(path))
        return h[-1].to_state if h else EscapeState.UNKNOWN



def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-id", default="cand-test")
    parser.add_argument("--variable", default="$_POST['input']")
    parser.add_argument("--source", default="request")
    parser.add_argument("--sink", default="wpdb->query")
    parser.add_argument("--transition", action="append", metavar=("TRIGGER TARGET"), nargs=2, default=[])
    args = parser.parse_args(argv)

    trans_list = [(t[0], t[1]) for t in args.transition]
    result = track_escape_path(
        args.candidate_id, args.variable,
        EscapeState.WP_SLASHED, trans_list,
        source_context=args.source, sink=args.sink,
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
