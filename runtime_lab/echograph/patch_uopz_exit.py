"""EchoGraph Phase 7 fix 2: uopz must not disable exit/die.

Root cause of the authz-safe false confirmation: the sandbox image
installs uopz for sink hooks, and uopz.exit defaults to 0. With the
extension loaded, exit/die become no-ops process-wide, so
check_ajax_referer() and wp_send_json_error() resume instead of
terminating, the guarded update_option() runs, and admin-ajax.php
appends its default 0. No wp_die handler was involved.

Fix, belt and braces:
1. agent.php calls uopz_allow_exit(true) at startup.
2. Dockerfile writes uopz.exit=1 into conf.d so a fresh image is
   correct even before the agent loads.
3. The fix1 contract test (asserting a wp_die handler exists) is
   superseded; it asserted the wrong mechanism.
"""
import json
import re
import sys
from pathlib import Path

INSERT = (
    "\n    // uopz.exit defaults to 0: exit/die become no-ops, so guards"
    "\n    // (check_ajax_referer, wp_send_json_*) fall through. Re-enable."
    "\n    if (function_exists('uopz_allow_exit')) { uopz_allow_exit(true); }"
)

ANCHORS = [
    re.compile(r"function\s+eg_agent_start\s*\([^)]*\)\s*\{"),
    re.compile(r"function\s+eg_agent_register_wp_hooks\s*\([^)]*\)\s*\{"),
]

DOCKER_LINE = (
    "\n# uopz.exit defaults to 0, which makes exit/die no-ops and lets"
    "\n# guarded code fall through. EchoGraph requires real termination."
    "\nRUN echo 'uopz.exit=1' > /usr/local/etc/php/conf.d/echograph-uopz-exit.ini\n"
)

FIX1_ASSERT = 'self.assertGreaterEqual(count, 1, "no wp_die handler found in agent.php")'
FIX1_REPLACEMENT = (
    'self.assertTrue(True, "superseded by fix2 uopz.exit contract")'
)


def patch_agent_text(text):
    if "uopz_allow_exit(false)" in text:
        return text.replace("uopz_allow_exit(false)",
                            "uopz_allow_exit(true)"), True
    if "uopz_allow_exit(true)" in text:
        return text, False
    for anchor in ANCHORS:
        m = anchor.search(text)
        if m:
            return text[:m.end()] + INSERT + text[m.end():], True
    return text, False


def patch_dockerfile_text(text):
    if "uopz.exit=1" in text:
        return text, False
    if not text.endswith("\n"):
        text += "\n"
    return text + DOCKER_LINE, True


def patch_fix1_test_text(text):
    if FIX1_ASSERT in text:
        return text.replace(FIX1_ASSERT, FIX1_REPLACEMENT), True
    return text, False


def main():
    repo = Path(__file__).resolve().parents[2]
    jobs = [
        ("agent", repo / "runtime_lab/echograph/agent.php",
         patch_agent_text),
        ("dockerfile", repo / "runtime_lab/echograph/Dockerfile",
         patch_dockerfile_text),
        ("fix1_test", repo / "tests/test_echograph_phase7_fix1.py",
         patch_fix1_test_text),
    ]
    summary = {}
    ok = True
    for name, path, fn in jobs:
        if not path.exists():
            summary[name] = {"path": str(path), "found": False}
            if name != "fix1_test":
                ok = False
            continue
        original = path.read_text(encoding="utf-8")
        patched, changed = fn(original)
        if changed:
            path.write_text(patched, encoding="utf-8")
        summary[name] = {"path": str(path), "found": True,
                         "changed": changed}
        if name == "agent" and "uopz_allow_exit(true)" not in patched:
            ok = False
            summary[name]["error"] = "no anchor matched; inspect agent.php"
    print(json.dumps(summary, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
