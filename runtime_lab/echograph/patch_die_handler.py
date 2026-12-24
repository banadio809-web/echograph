#!/usr/bin/env python3
"""EchoGraph Phase 7 fix 1: wp_die handlers must terminate.

WordPress wp_die() calls the wp_die_handler / wp_die_ajax_handler
callable and then RETURNS to the caller if that callable returns.
The stock handlers die; a recording handler that merely echoes and
returns therefore resumes execution immediately after the guard that
called wp_die (check_ajax_referer, wp_send_json_error, ...), which
turns a working capability/nonce guard into a state write.

This patcher finds the agent's die handler in agent.php -- a named
function, a closure returned from the filter, or a name returned
from a filter callback -- and makes every return path exit, plus a
fall-through exit. It is idempotent and refuses to guess: if no
handler is found it changes nothing and exits 2.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path


def _mask(text: str) -> str:
    """Blank string/comment contents, preserving length and newlines."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "'\"":
            quote = c
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                if text[i] != "\n":
                    out[i] = " "
                i += 1
            continue
        if text.startswith("//", i) or c == "#":
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            for j in range(i, end):
                if text[j] != "\n":
                    out[j] = " "
            i = end
            continue
        i += 1
    return "".join(out)


def _match(masked: str, start: int, open_c: str, close_c: str) -> int:
    depth = 0
    for i in range(start, len(masked)):
        if masked[i] == open_c:
            depth += 1
        elif masked[i] == close_c:
            depth -= 1
            if depth == 0:
                return i
    raise ValueError(f"unbalanced {open_c}{close_c} from {start}")


_FUNC_RE = re.compile(
    r"function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?::[^{]+)?\{")
_CLOSURE_RE = re.compile(
    r"function\s*\(([^)]*)\)\s*(?:use\s*\([^)]*\))?\s*(?::[^{]+)?\{")
_STRING_RE = re.compile(r"'([A-Za-z_][A-Za-z0-9_]*)'|\"([A-Za-z_][A-Za-z0-9_]*)\"")


def _named_functions(masked: str):
    funcs = {}
    for m in _FUNC_RE.finditer(masked):
        brace = masked.index("{", m.start())
        funcs[m.group(1)] = {
            "name": m.group(1), "params": m.group(2),
            "brace": brace, "end": _match(masked, brace, "{", "}"),
        }
    return funcs


def _closures_in(masked: str, lo: int, hi: int):
    found = []
    for m in _CLOSURE_RE.finditer(masked, lo, hi):
        brace = masked.index("{", m.start())
        found.append({
            "name": "<closure>", "params": m.group(1),
            "brace": brace, "end": _match(masked, brace, "{", "}"),
        })
    return found


def find_handlers(text: str):
    masked = _mask(text)
    funcs = _named_functions(masked)
    handler_names = set()
    handlers = []

    # Spans of add_filter('wp_die..._handler', ...) registrations.
    reg_spans = []
    for m in re.finditer(r"add_filter\s*\(", masked):
        paren = masked.index("(", m.start())
        end = _match(masked, paren, "(", ")")
        if "wp_die" in text[m.start():end] and "handler" in text[m.start():end]:
            reg_spans.append((m.start(), end))

    def scan_region(lo, hi):
        region = text[lo:hi]
        for sm in _STRING_RE.finditer(region):
            name = sm.group(1) or sm.group(2)
            if name in funcs and "$message" in funcs[name]["params"]:
                handler_names.add(name)
        for clo in _closures_in(masked, lo, hi):
            if "$message" in clo["params"]:
                handlers.append(clo)

    for lo, hi in reg_spans:
        scan_region(lo, hi)
        # Filter callback given by name: look inside it for the
        # handler it returns (by name or as a closure).
        for sm in _STRING_RE.finditer(text[lo:hi]):
            name = sm.group(1) or sm.group(2)
            if name in funcs and "$message" not in funcs[name]["params"]:
                scan_region(funcs[name]["brace"], funcs[name]["end"])

    for name, fn in funcs.items():
        if "$message" in fn["params"] and ("die" in name or name in handler_names):
            handlers.append(fn)

    # Deduplicate by body span, outermost first.
    seen, unique = set(), []
    for h in sorted(handlers, key=lambda h: (h["brace"], -h["end"])):
        key = (h["brace"], h["end"])
        if key not in seen:
            seen.add(key)
            unique.append(h)
    return unique, masked


def _patch_handler(text: str, masked: str, h) -> str | None:
    body_lo, body_hi = h["brace"] + 1, h["end"]
    body = masked[body_lo:body_hi]
    nested = [(c["brace"], c["end"]) for c in _closures_in(masked, body_lo, body_hi)]
    nested += [(f["brace"], f["end"]) for f in _named_functions(masked).values()
               if body_lo <= f["brace"] and f["end"] <= body_hi]

    def in_nested(pos):
        return any(lo <= pos <= hi for lo, hi in nested)

    returns = [m for m in re.finditer(r"\breturn\b[^;]*;", body)
               if not in_nested(body_lo + m.start())]
    terminates = re.search(r"\b(exit|die|throw)\b", body)
    if terminates and not returns:
        return None  # already terminating

    edits = []  # (start, end, replacement) in original coordinates
    for m in returns:
        edits.append((body_lo + m.start(), body_lo + m.end(), "exit;"))
    # Fall-through exit before the closing brace.
    line_start = text.rfind("\n", 0, h["end"]) + 1
    indent = text[line_start:h["end"]]
    if indent.strip() == "":
        edits.append((line_start, line_start,
                      indent + "    exit; // wp_die handlers must terminate; "
                               "returning resumes the guarded code.\n"))
    else:
        edits.append((h["end"], h["end"], " exit; "))
    for start, end, repl in sorted(edits, reverse=True):
        text = text[:start] + repl + text[end:]
    return text


def patch_text(text: str):
    """Return (new_text, patched_labels, handler_count)."""
    handlers, masked = find_handlers(text)
    patched = []
    # Patch innermost/last first so earlier offsets stay valid.
    for h in sorted(handlers, key=lambda h: h["brace"], reverse=True):
        new = _patch_handler(text, _mask(text), h)
        if new is not None:
            text = new
            patched.append(h["name"])
    return text, patched, len(handlers)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    path = Path(argv[0]) if argv else Path(__file__).with_name("agent.php")
    text = path.read_text(encoding="utf-8")
    new, patched, count = patch_text(text)
    if count == 0:
        print(json.dumps({"agent": str(path), "handlers_found": 0,
                          "patched": [], "changed": False}, indent=2))
        print("No wp_die handler found; nothing changed. Inspect with:\n"
              "  Select-String -Path runtime_lab\\echograph\\agent.php "
              "-Pattern 'wp_die|die_handler' -Context 2,12", file=sys.stderr)
        return 2
    if new != text:
        backup = path.with_suffix(path.suffix + ".bak-phase7-fix1")
        if not backup.exists():
            backup.write_text(text, encoding="utf-8")
        path.write_text(new, encoding="utf-8")
    print(json.dumps({"agent": str(path), "handlers_found": count,
                      "patched": patched, "changed": new != text}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
