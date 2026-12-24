"""EchoGraph Phase 7 fix 3: state O6 replay + invariant."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.echograph.state_replay import (
    apply_contradiction_invariant, choose_minimized_attempt,
    classify_guard, contradictory_attempts, replay_state_minimized)

REPO = Path(__file__).resolve().parents[1]
PATCHER = REPO / "runtime_lab/echograph/patch_state_replay.py"

HYPOTHESIS = {
    "hypothesis_id": "H-b8606ce1ec8e",
    "plugin_slug": "eg-fixture-authz-vuln",
    "source_path": "message",
    "entrypoint_id": "wp_ajax_eg_fixture_update_notice",
    "storage_chain": ["option:eg_fixture_notice_message"],
}


def attempt(name, actor, nonce_mode, state_effect, guard=None,
            status=200, body='{"success":true,"data":{"saved":true}}'):
    return {"attempt": name, "actor": actor,
            "nonce_mode": nonce_mode, "state_effect": state_effect,
            "guard_response": guard, "status": status,
            "body_preview": body, "token": "eg_0123456789abcdef"}


def vuln_run():
    return {
        "verdict": "confirmed_candidate",
        "classification": "missing_capability_and_nonce",
        "storage_chain": ["option:eg_fixture_notice_message"],
        "obligations": {c: {"status": "supported"}
                        for c in ("O1", "O2", "O3", "O4", "O5")},
        "attempts": [
            attempt("admin_valid_nonce", "eg_administrator",
                    "valid", True),
            attempt("subscriber_valid_nonce", "eg_subscriber",
                    "valid", True),
            attempt("subscriber_nonce_absent", "eg_subscriber",
                    "absent", True),
            attempt("subscriber_nonce_invalid", "eg_subscriber",
                    "invalid", True),
            attempt("anonymous_nonce_absent", "anonymous",
                    "absent", False, guard="wp_die_0", status=400,
                    body="0"),
        ],
    }


def safe_run():
    run = vuln_run()
    run["verdict"] = "refuted_candidate"
    run["classification"] = "guard_effective"
    run["attempts"] = [
        attempt("admin_valid_nonce", "eg_administrator",
                "valid", True),
        attempt("subscriber_valid_nonce", "eg_subscriber",
                "valid", False, guard="json_error", status=403,
                body='{"success":false,"data":'
                     '{"error":"forbidden"}}'),
        attempt("subscriber_nonce_absent", "eg_subscriber",
                "absent", False, guard="wp_die_-1", status=403,
                body="-1"),
    ]
    return run


class FakeSession:
    """Vuln sandbox: logged-in writes, anonymous blocked.

    Safe sandbox: subscriber writes are guard-blocked.
    """

    def __init__(self, events_path, mode):
        self.events_path = Path(events_path)
        self.mode = mode
        self.logged_in = False
        self.posts = []

    def login(self, username, password):
        self.logged_in = True
        return True

    def get(self, path):
        return 200, '<input name="_wpnonce" value="abc123">'

    def post(self, path, params):
        self.posts.append(dict(params))
        if not self.logged_in:
            return 400, "0"
        if self.mode == "safe":
            return 403, "-1"
        token = params["message"]
        event = {"kind": "storage_write",
                 "target": "option:eg_fixture_notice_message",
                 "args": [{"preview": token}]}
        with self.events_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")
        return 200, '{"success":true,"data":{"saved":true}}'


class TestInvariant(unittest.TestCase):
    def test_clean_vuln_run_unchanged(self):
        run = vuln_run()
        self.assertEqual(contradictory_attempts(run), [])
        self.assertIs(apply_contradiction_invariant(run), run)

    def test_guard_plus_write_forces_inconclusive(self):
        run = safe_run()
        # The uopz fall-through shape.
        run["attempts"][1]["state_effect"] = True
        run["attempts"][2]["state_effect"] = True
        run["verdict"] = "confirmed_candidate"
        out = apply_contradiction_invariant(run)
        self.assertEqual(out["verdict"], "inconclusive")
        self.assertEqual(out["classification"],
                         "contradictory_evidence")
        self.assertEqual(out["original_verdict"],
                         "confirmed_candidate")
        self.assertEqual(len(out["contradictions"]), 2)
        self.assertEqual(out["obligations"]["O4"]["status"],
                         "unsupported")
        self.assertEqual(out["obligations"]["O6"]["status"],
                         "pending")

    def test_trailing_zero_is_contradiction(self):
        run = vuln_run()
        run["attempts"][2]["body_preview"] = (
            '{"success":true,"data":{"saved":true}}0')
        out = apply_contradiction_invariant(run)
        self.assertEqual(out["verdict"], "inconclusive")
        self.assertEqual(
            out["contradictions"][0]["guard_response"],
            "trailing_zero_after_success")

    def test_classify_guard(self):
        self.assertEqual(classify_guard(403, "-1"), "wp_die_-1")
        self.assertEqual(classify_guard(400, "0"), "wp_die_0")
        self.assertEqual(
            classify_guard(403, '{"success":false}'), "json_error")
        self.assertIsNone(classify_guard(
            200, '{"success":true,"data":{"saved":true}}'))


class TestStateReplay(unittest.TestCase):
    def _replay(self, run, mode):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        events = Path(tmp.name) / "events.jsonl"
        events.write_text("", encoding="utf-8")
        sessions = []

        def factory():
            session = FakeSession(events, mode)
            sessions.append(session)
            return session

        result = replay_state_minimized(
            HYPOTHESIS, run, "http://127.0.0.1:8080", events,
            session_factory=factory)
        return result, sessions

    def test_choose_absent_nonce_attempt(self):
        chosen = choose_minimized_attempt(vuln_run())
        self.assertEqual(chosen["attempt"],
                         "subscriber_nonce_absent")
        self.assertIsNone(choose_minimized_attempt(safe_run()))

    def test_vuln_replay_confirms_o6(self):
        result, sessions = self._replay(vuln_run(), "vuln")
        self.assertEqual(result["verdict"], "confirmed")
        self.assertEqual(result["O6"]["status"], "supported")
        self.assertEqual(result["source_attempt"],
                         "subscriber_nonce_absent")
        params = result["minimized"]["params"]
        self.assertEqual(sorted(params), ["action", "message"])
        self.assertNotIn("_wpnonce", params)
        self.assertTrue(
            result["subscriber_replay"]["state_effect"])
        self.assertFalse(
            result["anonymous_control"]["state_effect"])
        self.assertEqual(len(result["minimized"]["curl"]), 2)

    def test_safe_replay_rejected_without_requests(self):
        result, sessions = self._replay(safe_run(), "safe")
        self.assertEqual(result["verdict"], "refuted_candidate")
        self.assertEqual(result["O6"]["status"], "unsupported")
        self.assertEqual(sessions, [])

    def test_contradictory_prior_run_blocks_replay(self):
        run = vuln_run()
        run["attempts"][2]["guard_response"] = "wp_die_-1"
        run["attempts"][2]["status"] = 403
        result, sessions = self._replay(run, "vuln")
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertEqual(result["classification"],
                         "contradictory_evidence")
        self.assertEqual(sessions, [])

    def test_replay_not_reproduced_is_inconclusive(self):
        result, _ = self._replay(vuln_run(), "safe")
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertEqual(result["classification"],
                         "replay_not_reproduced")
        self.assertEqual(result["O6"]["status"], "unsupported")


def load_patcher():
    spec = importlib.util.spec_from_file_location(
        "patch_state_replay", PATCHER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MAIN_SAMPLE = '''import json
from pathlib import Path


def main(argv=None):
    command, rest = argv[0], argv[1:]
    if command == "run":
        import argparse
        parser = argparse.ArgumentParser()
        parser.add_argument("--state", action="store_true")
        args = parser.parse_args(rest)
        result = {"attempts": []}
        text = json.dumps(result, indent=2, sort_keys=True)
        print(text)
        return 0
    if command == "replay":
        import argparse
        parser = argparse.ArgumentParser()
        parser.add_argument("hypotheses")
        parser.add_argument("--run", required=True)
        parser.add_argument("--stored", action="store_true")
        parser.add_argument("--out", default=None)
        args = parser.parse_args(rest)
        hypothesis = {}
        run_result = {}
        if args.stored:
            result = {"stored": True}
        else:
            result = {"stored": False}
        text = json.dumps(result, indent=2, sort_keys=True)
        print(text)
        return 0
    return 2
'''


class TestPatcher(unittest.TestCase):
    def test_patch_main_idempotent_and_compiles(self):
        mod = load_patcher()
        once, changed, notes = mod.patch_main_text(MAIN_SAMPLE)
        self.assertTrue(changed)
        self.assertIn("apply_contradiction_invariant", once)
        self.assertIn("replay_state_minimized", once)
        self.assertIn('"--state"', once)
        compile(once, "__main__.py", "exec")
        twice, changed2, _ = mod.patch_main_text(once)
        self.assertFalse(changed2)
        self.assertEqual(once, twice)

    def test_real_main_wired(self):
        text = (REPO / "wp_audit_harness/echograph/__main__.py") \
            .read_text(encoding="utf-8")
        self.assertIn("apply_contradiction_invariant", text, (
            "run runtime_lab/echograph/patch_state_replay.py"))
        self.assertIn("replay_state_minimized", text, (
            "run runtime_lab/echograph/patch_state_replay.py"))


if __name__ == "__main__":
    unittest.main()
