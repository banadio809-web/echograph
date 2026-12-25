#!/usr/bin/env python3
"""Phase 166: unminted-nonce kill safeguards.

- phase158 fixture mints its nonce at low actor, so the
  capability-predicate controls are isolated again.
- Core-minted nonce actions (wp_rest, bulk-*, *-options,
  ...) are never classified unminted just because the
  plugin itself does not mint them.
- nonce_unminted frontier penalty matches the hard verdict.
- Adds tests/test_echograph_phase166.py.

Transactional: all edits are computed first; if a required
anchor is missing, nothing is written. Idempotent.
"""
import pathlib
import re
import sys

CORE_HELPER = '''

_CORE_NONCE_ACTIONS = {
    "-1", "0", "wp_rest", "log-out",
}

_CORE_NONCE_PREFIXES = (
    "bulk-",
    "activate-plugin", "deactivate-plugin",
    "activate-theme", "switch-theme", "delete-theme",
    "install-plugin", "upgrade-plugin",
    "delete-post", "trash-post", "untrash-post",
    "update-post", "edit-post",
    "delete-comment", "edit-comment",
)


def _is_core_nonce_action(action):
    """Nonce actions WordPress core mints outside the plugin.
    Absence of a mint site in the plugin does not make these
    unreachable, so they must never classify as unminted."""
    action = (action or "").strip()
    if action.endswith("*"):
        action = action[:-1]
    return (
        action in _CORE_NONCE_ACTIONS
        or action.endswith("-options")
        or action.startswith(_CORE_NONCE_PREFIXES)
    )
'''

TEST_TEXT = r"""import unittest

from wp_audit_harness.echograph.candidates import scan_plugin
from wp_audit_harness.echograph.frontier import (
    frontier_score, guard_state, normalize)

REG = "add_action('wp_ajax_x_save', ['Model', 'save']);"


def run(action, extra=""):
    body = extra + '''
class Model {
    public static function save() {
        if (!wp_verify_nonce($_POST['nonce'], '%s')) { exit; }
        update_option('x_settings', $_POST['v']);
    }
}
''' % action + REG
    result = scan_plugin("x-plugin", "1.0",
                         {"a.php": "<?php\n" + body},
                         active_installs=50000)
    assert len(result["candidates"]) == 1, result
    return result["candidates"][0]


def nonce_guards(c):
    return [g for g in c["guards_observed"]
            if g["kind"] == "nonce"]


class TestUnmintedNonce(unittest.TestCase):
    def test_unminted_plugin_action_kills(self):
        c = run("x_save")
        row = normalize(c)
        self.assertEqual(row["verdict"], "out_of_scope_actor")
        guards = nonce_guards(c)
        self.assertTrue(any(
            g.get("exposure") == "unminted" and g["dominates"]
            for g in guards), guards)
        self.assertEqual(guard_state(row), "nonce_unminted")
        self.assertLessEqual(frontier_score(row)[0], 40)

    def test_minted_at_low_actor_stays_weak(self):
        extra = '''
function x_mint_nonce() { echo wp_create_nonce('x_save'); }
add_action('wp_enqueue_scripts', 'x_mint_nonce');
'''
        c = run("x_save", extra)
        self.assertEqual(normalize(c)["verdict"],
                         "in_scope_weak")
        self.assertTrue(all(
            g.get("exposure") != "unminted"
            for g in nonce_guards(c)), nonce_guards(c))

    def test_wp_rest_is_core_minted(self):
        c = run("wp_rest")
        self.assertEqual(normalize(c)["verdict"],
                         "in_scope_weak")
        self.assertTrue(all(
            g.get("exposure") != "unminted"
            for g in nonce_guards(c)), nonce_guards(c))

    def test_core_prefix_action_is_not_unminted(self):
        c = run("bulk-posts")
        self.assertEqual(normalize(c)["verdict"],
                         "in_scope_weak")
        self.assertTrue(all(
            g.get("exposure") != "unminted"
            for g in nonce_guards(c)), nonce_guards(c))

    def test_dynamic_mint_stays_unknown(self):
        extra = '''
function x_mint_nonce() {
    $suffix = 'save';
    echo wp_create_nonce('x_' . $suffix);
}
add_action('wp_enqueue_scripts', 'x_mint_nonce');
'''
        c = run("x_save", extra)
        self.assertEqual(normalize(c)["verdict"],
                         "in_scope_weak")
        self.assertTrue(all(
            g.get("exposure") != "unminted"
            for g in nonce_guards(c)), nonce_guards(c))

    def test_admin_only_mint_still_kills(self):
        extra = '''
function x_mint_nonce() {
    if (!current_user_can('manage_options')) { return; }
    echo wp_create_nonce('x_save');
}
add_action('admin_enqueue_scripts', 'x_mint_nonce');
'''
        c = run("x_save", extra)
        self.assertEqual(normalize(c)["verdict"],
                         "out_of_scope_actor")
        self.assertTrue(any(
            g.get("exposure") == "admin_only"
            for g in nonce_guards(c)), nonce_guards(c))


if __name__ == "__main__":
    unittest.main()
"""


def find_root():
    for root in (pathlib.Path.cwd(),
                 pathlib.Path(__file__).resolve().parent):
        if (root / "wp_audit_harness/echograph"
                / "candidates.py").exists():
            return root
    return None


def main():
    root = find_root()
    if root is None:
        print("could not find wp_audit_harness under cwd "
              "or script directory")
        return 1
    print("root:", root)

    paths = {
        "phase158": root / "tests/test_echograph_phase158.py",
        "candidates": root / "wp_audit_harness/echograph"
        / "candidates.py",
        "frontier": root / "wp_audit_harness/echograph"
        / "frontier.py",
        "phase166": root / "tests/test_echograph_phase166.py",
    }
    texts = {}
    for name, path in paths.items():
        texts[name] = path.read_text(encoding="utf-8") \
            if path.exists() else None

    planned = {}
    report = []
    missing = []

    # 1. phase158 fixture: mint x_save at low actor.
    text = texts["phase158"]
    if text is None:
        missing.append("tests/test_echograph_phase158.py")
    elif "x_mint_nonce" in text:
        report.append("phase158 fixture mint: already present")
    else:
        anchor = "class Model {\n    public static function save() {"
        if anchor not in text:
            missing.append("phase158 fixture anchor")
        else:
            mint = ("function x_mint_nonce() {\n"
                    "    echo wp_create_nonce('x_save');\n"
                    "}\n"
                    "add_action('wp_enqueue_scripts', "
                    "'x_mint_nonce');\n")
            planned["phase158"] = text.replace(
                anchor, mint + anchor, 1)
            report.append("phase158 fixture mint: applied")

    # 2. candidates: core-minted action safeguard.
    text = texts["candidates"]
    if text is None:
        missing.append("candidates.py")
    else:
        new = text
        if "_is_core_nonce_action" not in new:
            anchor = "\ndef _nonce_exposure("
            if anchor not in new:
                missing.append("candidates _nonce_exposure anchor")
            else:
                new = new.replace(
                    anchor, CORE_HELPER + anchor, 1)
                report.append("core nonce helper: applied")
        else:
            report.append("core nonce helper: already present")
        if '"unknown" if _is_core_nonce_action(action)' not in new:
            pattern = re.compile(
                r'(?P<indent>[ ]*)exposure = "unminted"')
            match = pattern.search(new)
            if not match:
                missing.append(
                    'candidates exposure = "unminted" anchor')
            else:
                indent = match.group("indent")
                replacement = (
                    indent + "exposure = (\n"
                    + indent + '    "unknown" if '
                    "_is_core_nonce_action(action)\n"
                    + indent + '    else "unminted")')
                new = pattern.sub(replacement, new, count=1)
                report.append(
                    "unminted core-action guard: applied")
        else:
            report.append(
                "unminted core-action guard: already present")
        if new != text:
            planned["candidates"] = new

    # 3. frontier: penalty matches hard verdict.
    text = texts["frontier"]
    if text is None:
        missing.append("frontier.py")
    else:
        new = text
        pattern = re.compile(
            r'(state == "nonce_unminted":\s*\n\s*score -= )25\b')
        if pattern.search(new):
            new = pattern.sub(r"\g<1>100", new, count=1)
            report.append("nonce_unminted penalty: applied")
        elif 'state == "nonce_unminted"' in new and \
                "score -= 100" in new:
            report.append(
                "nonce_unminted penalty: already present")
        else:
            missing.append("frontier nonce_unminted score anchor")
        new = new.replace("handler unreachable (-25)",
                          "handler unreachable (-100)")
        if new != text:
            planned["frontier"] = new

    # 4. phase166 tests.
    if texts["phase166"] == TEST_TEXT:
        report.append("phase166 tests: already present")
    elif texts["phase166"] is None:
        planned["phase166"] = TEST_TEXT
        report.append("phase166 tests: created")
    else:
        report.append(
            "phase166 tests: existing file differs, left alone")

    for line in report:
        print(" ", line)
    if missing:
        print("missing anchors, nothing written:")
        for item in missing:
            print(" ", item)
        return 1

    for name, new_text in planned.items():
        paths[name].write_text(new_text, encoding="utf-8")
        print("wrote", paths[name].relative_to(root))
    if not planned:
        print("nothing to do")
    return 0


if __name__ == "__main__":
    sys.exit(main())
