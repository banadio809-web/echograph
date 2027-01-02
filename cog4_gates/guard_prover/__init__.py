"""Guard-dominance and ineffective-guard prover (Plan 05, Wave 1 foundation).

Builds a line-oriented control-flow view for PHP handlers, finds capability
and nonce guard sites, and proves whether a guard actually dominates a sink
(or explains why it does not). Conservative by design: unresolved cases stay
non-dominating and carry an evidence record.

Feature flag: ``guard_dominance_prover`` (env
``WP_AUDIT_GUARD_DOMINANCE_PROVER=1``); default off.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "guard_dominance_prover"
FLAG_ENV = "WP_AUDIT_GUARD_DOMINANCE_PROVER"

_CAP_RE = re.compile(r"current_user_can\s*\(\s*['\"]([^'\"]+)['\"]")
_NONCE_VERIFY_RE = re.compile(r"\b(wp_verify_nonce)\s*\(")
_NONCE_TERMINATE_RE = re.compile(r"\b(check_admin_referer|check_ajax_referer)\s*\(")
_IF_RE = re.compile(r"^\s*(?:else\s*)?if\s*\((.*)\)\s*\{")
_TERMINATOR_RE = re.compile(
    r"\b(?:return|exit|die|wp_die|wp_send_json(?:_error|_success)?)\b"
)
_NEG_CAP_RE = re.compile(r"!\s*current_user_can\s*\([^)]*\)")
_POS_CAP_RE = re.compile(r"(?<!!)current_user_can\s*\([^)]*\)")
_SINK_FUNCS = (
    "update_option", "update_site_option", "file_get_contents", "file_put_contents",
    "unlink", "move_uploaded_file", "wp_handle_upload", "eval", "system",
    "shell_exec", "passthru", "exec", "call_user_func",
)


def feature_enabled() -> bool:
    # Default ON: the prover is on the Cog4 kill path (attached before
    # evaluate_all_gates in cog4_gates.pipeline). Set
    # WP_AUDIT_GUARD_DOMINANCE_PROVER=0 to opt out explicitly.
    return os.environ.get(FLAG_ENV, "1").strip().lower() not in {"0", "false", "no", "off"}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _top_level_split(expr: str, op: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    quote = ""
    i = 0
    while i < len(expr):
        ch = expr[i]
        if quote:
            buf.append(ch)
            if ch == quote and (i == 0 or expr[i - 1] != "\\"):
                quote = ""
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch in "([":
            depth += 1
            buf.append(ch)
        elif ch in ")]":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif depth == 0 and expr.startswith(op, i):
            parts.append("".join(buf).strip())
            buf = []
            i += len(op)
            continue
        else:
            buf.append(ch)
        i += 1
    if buf:
        parts.append("".join(buf).strip())
    return parts


def _enforces_guard(condition: str, *, polarity: str) -> str | None:
    """Return the capability if the condition enforces a cap guard on fall-through.

    polarity='negative' for an early-exit if (``if (!cap) return;``) and
    polarity='positive' for a guarded branch (``if (cap) { sink; }``).
    """
    if polarity == "negative":
        for part in _top_level_split(condition, "||"):
            if _NEG_CAP_RE.search(part):
                match = _CAP_RE.search(part)
                return match.group(1) if match else ""
        return None
    for part in _top_level_split(condition, "&&"):
        if _POS_CAP_RE.search(part):
            match = _CAP_RE.search(part)
            return match.group(1) if match else ""
    return None




def _function_bounds(lines: list[str], sink_line: int) -> tuple[int, int] | None:
    """Return (start_line, end_line) of the function containing sink_line."""
    active: list[tuple[int, int, str]] = []
    depth = 0
    for idx, line in enumerate(lines, start=1):
        start_depth = depth
        if re.search(r"(?:^|[^A-Za-z0-9_])function\s+[A-Za-z_]\w*\s*\(", line):
            active.append((start_depth, idx, line.strip()))
        depth += line.count("{") - line.count("}")
        while active and depth <= active[-1][0]:
            start_d, start_line, _ = active.pop()
            if start_line <= sink_line <= idx:
                return start_line, idx
        if any(start_line <= sink_line for start_line, _, _ in active):
            continue
    if active:
        start_d, start_line, _ = active[-1]
        return start_line, len(lines)
    return None

def _blocks(lines: list[str]) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    if_start_re = re.compile(r"^\s*(?:else\s*)?if\s*\(")
    for idx0, line in enumerate(lines):
        if not if_start_re.match(line):
            continue
        open_paren = line.find("(")
        if open_paren < 0:
            continue
        depth = 0
        quote = ""
        escape = False
        cond_chars: list[str] = []
        brace_line_idx = None
        condition_end_idx = idx0
        for li in range(idx0, len(lines)):
            seg = lines[li]
            j = open_paren if li == idx0 else 0
            while j < len(seg):
                ch = seg[j]
                if quote:
                    if escape:
                        escape = False
                    elif ch == "\\":
                        escape = True
                    elif ch == quote:
                        quote = ""
                    cond_chars.append(ch)
                elif ch in "'\"":
                    quote = ch
                    cond_chars.append(ch)
                elif ch == "(":
                    depth += 1
                    if depth > 1:
                        cond_chars.append(ch)
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        condition_end_idx = li
                        rest = seg[j + 1:]
                        if "{" in rest:
                            brace_line_idx = li
                        else:
                            for k in range(li + 1, min(len(lines), li + 3)):
                                if "{" in lines[k]:
                                    brace_line_idx = k
                                    break
                                if lines[k].strip():
                                    break
                        break
                    else:
                        cond_chars.append(ch)
                else:
                    if depth >= 1:
                        cond_chars.append(ch)
                j += 1
            if depth == 0:
                break
        if brace_line_idx is None:
            continue
        condition = " ".join("".join(cond_chars).split())
        start_line = idx0 + 1
        depth = 0
        end_line = idx0 + 1
        for pos in range(brace_line_idx, len(lines)):
            current = lines[pos]
            depth += current.count("{") - current.count("}")
            end_line = pos + 1
            if depth <= 0:
                break
        body = "\n".join(lines[idx0:end_line])
        blocks.append(
            {
                "start_line": start_line,
                "condition_end_line": condition_end_idx + 1,
                "end_line": end_line,
                "condition": condition,
                "terminating": bool(_TERMINATOR_RE.search(body)),
                "body": body,
            }
        )
    return blocks


def _find_guards(lines: list[str], blocks: list[dict[str, Any]], sink_line: int) -> list[dict[str, Any]]:
    guards: list[dict[str, Any]] = []
    for lineno, line in enumerate(lines, start=1):
        if _CAP_RE.search(line):
            match = _CAP_RE.search(line)
            kind, capability, nonce_action = "capability", match.group(1), None
        elif _NONCE_TERMINATE_RE.search(line):
            match = _NONCE_TERMINATE_RE.search(line)
            kind, capability, nonce_action = "nonce", None, match.group(1)
        elif _NONCE_VERIFY_RE.search(line):
            match = _NONCE_VERIFY_RE.search(line)
            kind, capability, nonce_action = "nonce", None, match.group(1)
        else:
            continue
        expr = line.strip()
        is_branch = bool(re.match(r"^\s*(?:else\s*)?if\s*\(", line)) or any(
            block["start_line"] <= lineno <= block.get("condition_end_line", block["start_line"]) for block in blocks
        )
        guards.append(
            {
                "line": lineno,
                "kind": kind,
                "expr": expr,
                "capability": capability,
                "nonce_action": nonce_action,
                "return_used": is_branch,
                "is_branch": is_branch,
                "sink_line": sink_line,
            }
        )
    return guards


def _is_dead_branch(guard_line: int, blocks: list[dict[str, Any]]) -> bool:
    for block in blocks:
        if block["start_line"] <= guard_line <= block["end_line"]:
            cond = block["condition"].strip().lower()
            if cond in {"false", "0", "!true"}:
                return True
    return False


def _guard_scope_block(guard_line: int, blocks: list[dict[str, Any]]) -> dict[str, Any] | None:
    for block in blocks:
        if block["start_line"] <= guard_line <= block.get("condition_end_line", block["start_line"]):
            return block
    return None


def _guard_call_dominates_sink(guard_line: int, sink_line: int,
                               blocks: list[dict[str, Any]]) -> bool:
    """Credit a nonce check only if it executes on every path to this sink."""
    enclosing = [block for block in blocks
                 if block["start_line"] <= guard_line <= block["end_line"]]
    if any(not block["start_line"] <= sink_line <= block["end_line"]
           for block in enclosing):
        return False
    return guard_line < sink_line


def _evaluate_guard(
    guard: dict[str, Any], blocks: list[dict[str, Any]], sink_line: int
) -> tuple[bool, str | None]:
    line = guard["line"]
    if line > sink_line:
        return False, "after_sink"
    if _is_dead_branch(line, blocks):
        return False, "dead_branch"
    block = _guard_scope_block(line, blocks)
    if guard["kind"] == "nonce" and guard["nonce_action"] in {"check_admin_referer", "check_ajax_referer"}:
        # WordPress verifies the nonce and terminates on failure, but only
        # credit the check when the call itself executes on every path.
        if not _guard_call_dominates_sink(line, sink_line, blocks):
            return False, "conditional_nonce_check"
        return True, None
    if guard["kind"] == "capability":
        if not guard["return_used"]:
            return False, "ignored_return"
        if block is not None:
            if block["end_line"] < sink_line and block["terminating"]:
                if _enforces_guard(block["condition"], polarity="negative") is not None:
                    return True, None
                return False, "wrong_polarity_or_non_dominating_condition"
            if block["start_line"] <= sink_line <= block["end_line"]:
                if _enforces_guard(block["condition"], polarity="positive") is not None:
                    return True, None
                return False, "wrong_polarity_or_non_dominating_condition"
            return False, "branch_does_not_dominate_sink"
        return False, "ignored_return"
    if guard["kind"] == "nonce" and guard["nonce_action"] == "wp_verify_nonce":
        if not guard["return_used"]:
            return False, "ignored_return"
        return False, "nonce_does_not_authorize"
    return False, "unresolved_guard"


def _receipt(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "receipt"}
    return _sha256(json.dumps(body, sort_keys=True, separators=(",", ":")))


def prove_guard_dominance(
    source: str,
    *,
    candidate_id: str,
    sink_line: int,
    source_file: str = "",
) -> dict[str, Any]:
    lines = source.splitlines()
    bounds = _function_bounds(lines, sink_line)
    all_blocks = _blocks(lines)
    if bounds is not None:
        start, end = bounds
        blocks = [b for b in all_blocks if start <= b["start_line"] and b["end_line"] <= end]
    else:
        blocks = all_blocks
    guards = [g for g in _find_guards(lines, blocks, sink_line)
              if bounds is None or bounds[0] <= g["line"] <= bounds[1]]
    dominating: list[dict[str, Any]] = []
    ineffective: list[dict[str, Any]] = []
    for guard in guards:
        ok, reason = _evaluate_guard(guard, blocks, sink_line)
        site = {
            "guard_id": "g_" + _sha256(f"{source_file}:{guard['line']}:{guard['expr']}")[:16],
            "kind": guard["kind"],
            "expr": guard["expr"],
            "file": source_file,
            "line": guard["line"],
            "terminating": ok,
            "return_used": guard["return_used"],
            "capability": guard["capability"],
            "nonce_action": guard["nonce_action"],
        }
        if ok:
            dominating.append(site)
        else:
            site["reason"] = reason
            ineffective.append(site)
    if dominating:
        verdict = "dominating_guard"
        decision = "kill"
        counterexample: list[str] = []
    else:
        verdict = "no_dominating_guard"
        decision = "keep"
        if not guards:
            counterexample = ["no guard token found before sink"]
        else:
            counterexample = [
                f"guard at line {g['line']} does not dominate sink line {sink_line}: {g.get('reason')}"
                for g in ineffective
            ]
    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "candidate_id": candidate_id,
        "source_file": source_file,
        "sink_line": sink_line,
        "verdict": verdict,
        "decision": decision,
        "dominating_guards": dominating,
        "ineffective_guards": ineffective,
        "counterexample_path": counterexample,
        "closure_complete": True,
    }
    record["receipt"] = _receipt(record)
    return record


def validate_proof_record(record: dict[str, Any]) -> None:
    required = {
        "schema_version", "candidate_id", "verdict", "decision",
        "dominating_guards", "ineffective_guards", "counterexample_path",
        "closure_complete", "receipt",
    }
    missing = sorted(required - set(record))
    if missing:
        raise ValueError(f"guard-proof record missing fields: {', '.join(missing)}")
    if record["schema_version"] != SCHEMA_VERSION:
        raise ValueError("unsupported guard-proof schema_version")
    if record["verdict"] not in {"dominating_guard", "no_dominating_guard"}:
        raise ValueError("invalid guard-proof verdict")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    candidate = json.loads(args.candidate.read_text(encoding="utf-8"))
    source = candidate.get("source")
    if source is None:
        source_file = candidate.get("source_file") or candidate.get("file")
        if not source_file:
            raise SystemExit("candidate must include 'source' or 'source_file'/'file'")
        source = Path(source_file).read_text(encoding="utf-8", errors="ignore")
    sink_line = int(candidate.get("sink_line") or candidate.get("line_start") or candidate.get("line") or 0)
    if sink_line <= 0:
        raise SystemExit("candidate must include sink_line/line_start/line")
    proof = prove_guard_dominance(
        source,
        candidate_id=str(candidate.get("candidate_id") or candidate.get("id") or "candidate"),
        sink_line=sink_line,
        source_file=str(candidate.get("source_file") or candidate.get("file") or ""),
    )
    validate_proof_record(proof)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"verdict": proof["verdict"], "decision": proof["decision"], "out": str(args.out)}, sort_keys=True))
    return 0
