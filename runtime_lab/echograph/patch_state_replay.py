"""EchoGraph Phase 7 fix 3 patcher: wire state replay into the CLI.

1. run --state results pass through the contradictory-evidence
   invariant before printing/writing.
2. replay gains --state, dispatching to replay_state_minimized.

Both edits are anchored on the command sections in __main__.py and
are idempotent. The standalone module CLI
(python -m wp_audit_harness.echograph.state_replay) works even if
this patcher cannot find its anchors.
"""
import json
import re
import sys
from pathlib import Path

INVARIANT_BLOCK = (
    '        if getattr(args, "state", False):\n'
    '            from .state_replay import '
    'apply_contradiction_invariant\n'
    '            result = apply_contradiction_invariant(result)\n'
)

STATE_ARG = (
    '        parser.add_argument("--state", action="store_true",\n'
    '                            help="authz state minimized '
    'replay (O6)")\n'
)

REPLAY_BRANCH = (
    '        if getattr(args, "state", False):\n'
    '            from .state_replay import replay_state_minimized\n'
    '            result = replay_state_minimized(\n'
    '                hypothesis, run_result, args.base_url, '
    'args.events,\n'
    '                ledger_path=args.ledger)\n'
    '            text = json.dumps(result, indent=2, '
    'sort_keys=True)\n'
    '            if args.out:\n'
    '                Path(args.out).write_text(text + "\\n",\n'
    '                                          encoding="utf-8")\n'
    '            print(text)\n'
    '            return 0\n'
)


def _section_bounds(text, command):
    marker = '    if command == "%s":' % command
    start = text.find(marker)
    if start < 0:
        return None
    nxt = text.find('\n    if command == "', start + len(marker))
    end = len(text) if nxt < 0 else nxt + 1
    return start, end


def patch_main_text(text):
    notes = []
    changed = False

    bounds = _section_bounds(text, "run")
    if bounds and "apply_contradiction_invariant" not in text:
        start, end = bounds
        section = text[start:end]
        anchor = "        text = json.dumps(result"
        idx = section.find(anchor)
        if idx >= 0:
            section = section[:idx] + INVARIANT_BLOCK + section[idx:]
            text = text[:start] + section + text[end:]
            changed = True
            notes.append("run invariant wired")
        else:
            notes.append("run anchor missing")
    elif bounds:
        notes.append("run invariant already present")
    else:
        notes.append("run section missing")

    bounds = _section_bounds(text, "replay")
    if bounds:
        start, end = bounds
        section = text[start:end]
        if '"--state"' not in section:
            lines = section.splitlines(keepends=True)
            for i, line in enumerate(lines):
                if 'parser.add_argument("--run"' in line:
                    lines.insert(i + 1, STATE_ARG)
                    section = "".join(lines)
                    changed = True
                    notes.append("replay --state arg added")
                    break
            else:
                notes.append("replay --run anchor missing")
        else:
            notes.append("replay --state arg already present")
        if "replay_state_minimized" not in section:
            match = re.search(
                r"(?m)^ {8}(?:if args\.|result = )", section)
            # Skip matches inside the parser setup: the dispatch
            # comes after parse_args.
            parse_idx = section.find("parse_args")
            target = None
            for match in re.finditer(
                    r"(?m)^ {8}(?:if args\.|result = )", section):
                if match.start() > parse_idx:
                    target = match
                    break
            if target:
                section = (section[:target.start()] + REPLAY_BRANCH
                           + section[target.start():])
                changed = True
                notes.append("replay --state branch added")
            else:
                notes.append("replay dispatch anchor missing")
        else:
            notes.append("replay --state branch already present")
        text = text[:start] + section + text[end:]
    else:
        notes.append("replay section missing")

    return text, changed, notes


def main():
    repo = Path(__file__).resolve().parents[2]
    path = repo / "wp_audit_harness/echograph/__main__.py"
    if not path.exists():
        print(json.dumps({"found": False, "path": str(path)},
                         indent=2))
        return 1
    original = path.read_text(encoding="utf-8")
    patched, changed, notes = patch_main_text(original)
    compile(patched, str(path), "exec")
    if changed:
        path.write_text(patched, encoding="utf-8")
    print(json.dumps({"path": str(path), "found": True,
                      "changed": changed, "notes": notes},
                     indent=2))
    ok = ("apply_contradiction_invariant" in patched
          and "replay_state_minimized" in patched)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
