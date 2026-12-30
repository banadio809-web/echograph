"""EchoGraph Phase 8 patcher: observe dispatch before the handler.

The dispatch observer in agent.php was registered at PHP_INT_MAX,
so a handler that terminates (wp_send_json_*, wp_die) exited
before the observer ran and every attempt showed dispatch: [].
Registering at -PHP_INT_MAX runs the observer first; the callback
snapshot still lists the plugin handler registered at init.
Anonymous ajax with no nopriv handler still dies in core before
the hook fires, so empty dispatch there is correct evidence.
"""
import json
import re
import sys
from pathlib import Path

DISPATCH_EMIT = "eg_agent_emit('dispatch'"


def patch_agent_text(text):
    notes = []
    idx = text.find(DISPATCH_EMIT)
    if idx < 0:
        return text, False, ["dispatch emit not found"]
    tail = text[idx:]
    match = re.search(r"\},\s*(-?PHP_INT_MAX),\s*0\);", tail)
    if not match:
        return text, False, ["dispatch priority anchor not found"]
    if match.group(1) == "-PHP_INT_MAX":
        return text, False, ["dispatch observer already first"]
    start = idx + match.start(1)
    end = idx + match.end(1)
    text = text[:start] + "-PHP_INT_MAX" + text[end:]
    notes.append("dispatch observer priority PHP_INT_MAX -> "
                 "-PHP_INT_MAX")
    return text, True, notes


def main():
    repo = Path(__file__).resolve().parents[2]
    path = repo / "runtime_lab/echograph/agent.php"
    if not path.exists():
        print(json.dumps({"found": False, "path": str(path)},
                         indent=2))
        return 1
    original = path.read_text(encoding="utf-8")
    patched, changed, notes = patch_agent_text(original)
    if changed:
        path.write_text(patched, encoding="utf-8")
    print(json.dumps({"path": str(path), "found": True,
                      "changed": changed, "notes": notes},
                     indent=2))
    return 0 if "already" in " ".join(notes) or changed else 1


if __name__ == "__main__":
    sys.exit(main())
