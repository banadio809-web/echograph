"""Phase 7: stored O6 replay, authz state differential,
compiler storage-chain fallback for unjoined writers."""
from __future__ import annotations

import json
import hashlib
import tempfile
import unittest
from pathlib import Path

from test_echograph_phase6 import FakeSession, hypothesis

from wp_audit_harness.echograph.compiler import (
    compile_candidates, load_candidates, load_policies)
from wp_audit_harness.echograph.state import run_state_differential
from wp_audit_harness.echograph.stored import (
    replay_stored_minimized, run_stored_differential)

ROOT = Path(__file__).resolve().parents[2]


def authz_hypothesis(slug):
    result = compile_candidates(
        load_candidates(
            ROOT / "tests/core/fixtures/echograph"
            / "candidates.example.jsonl"),
        load_policies(ROOT / "policies/echograph"))
    for item in result.hypotheses:
        if item.plugin_slug == slug:
            return item.to_dict()
    raise AssertionError(slug)


class TestCompilerStorageChain(unittest.TestCase):
    def test_unjoined_writer_keeps_container(self):
        for slug in ("eg-fixture-authz-vuln",
                     "eg-fixture-authz-safe"):
            item = authz_hypothesis(slug)
            self.assertEqual(
                list(item["storage_chain"]),
                ["option:eg_fixture_notice_message"])
            self.assertEqual(
                item["manifest"]["storage_observe"],
                ["option:eg_fixture_notice_message"])

    def test_joined_xss_chain_unchanged(self):
        item = hypothesis("eg-fixture-xss-vuln")
        self.assertEqual(list(item["storage_chain"]),
                         ["usermeta:eg_fixture_bio"])


class TestStoredReplay(unittest.TestCase):
    def _run(self, slug, safe):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        events = Path(tmp.name) / "events.jsonl"
        events.write_text("", encoding="utf-8")
        item = hypothesis(slug)
        session = FakeSession(events, safe=safe)
        result = run_stored_differential(
            item, "http://127.0.0.1:8080", events, session=session)
        return item, events, result

    def test_vuln_replay_confirms_and_minimizes(self):
        item, events, result = self._run(
            "eg-fixture-xss-vuln", safe=False)
        self.assertEqual(result["verdict"], "confirmed_candidate")
        replay = replay_stored_minimized(
            item, result, "http://127.0.0.1:8080", events,
            session=FakeSession(events, safe=False))
        self.assertEqual(replay["O6"]["status"], "supported")
        self.assertEqual(replay["verdict"], "confirmed")
        probe = replay["minimized_probe"]
        self.assertIn("tag_breakout", probe["oracle_states"])
        self.assertTrue(probe["value"].startswith(probe["token"]))
        self.assertLess(len(probe["value"]),
                        len(probe["token"]) + 22)
        self.assertTrue(probe["trim_attempts"])
        self.assertEqual(
            replay["benign"]["oracle_states"], ["text_node"])
        self.assertTrue(probe["curl_sequence"])

    def test_safe_replay_rejected(self):
        item, events, result = self._run(
            "eg-fixture-xss-safe", safe=True)
        self.assertEqual(result["verdict"], "refuted_candidate")
        with self.assertRaises(ValueError):
            replay_stored_minimized(
                item, result, "http://127.0.0.1:8080", events,
                session=FakeSession(events, safe=True))


class FakeStateSession:
    """One browser session against a fake authz fixture."""

    def __init__(self, events, slug, safe, shared):
        self.events = events
        self.slug = slug
        self.safe = safe
        self.shared = shared
        self.user = None
        self.seq = 0

    def login(self, username, password):
        self.user = username
        return True

    def _emit(self, kind, target, args=None, detail=None):
        self.seq += 1
        event = {"kind": kind, "target": target,
                 "seq": self.seq, "args": args or []}
        event.update(detail or {})
        with self.events.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")

    def get(self, path):
        if self.safe:
            return 200, ('<form><input type="hidden" '
                         'name="_wpnonce" value="abc123nonce">'
                         '</form>')
        return 200, "<form></form>"

    def post(self, path, params):
        if params.get("action") == "eg_guarded_control":
            self._emit("dispatch", "wp_ajax_nopriv_eg_guarded_control")
            return 403, json.dumps(
                {"success": False, "data": {"message": "forbidden"}})
        if self.user is None:
            return 200, "0"
        self._emit("dispatch", "wp_ajax_eg_fixture_update_notice")
        if self.safe:
            if params.get("_wpnonce") != "abc123nonce":
                return 403, "-1"
            if self.user != "eg_administrator":
                return 403, json.dumps(
                    {"success": False,
                     "data": {"message": "forbidden"}})
        value = params["message"]
        self.shared["notice"] = value
        site = {"file": "/var/www/html/wp-content/plugins/"
                + self.slug + "/" + self.slug + ".php",
                "line": 22}
        self._emit("sink", "update_option",
                   args=[{"preview": "eg_fixture_notice_message"},
                         {"preview": value}],
                   detail={"site": site})
        self._emit("storage_write", "option",
                   args=[{"preview": value}],
                   detail={"container":
                           "option:eg_fixture_notice_message",
                           "key": "eg_fixture_notice_message"})
        return 200, json.dumps(
            {"success": True, "data": {"saved": True}}) + "0"


class TestStateDifferential(unittest.TestCase):
    def _run(self, slug, safe):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        events = Path(tmp.name) / "events.jsonl"
        events.write_text("", encoding="utf-8")
        shared = {}
        state_hash = lambda state: hashlib.sha256(
            json.dumps(state, sort_keys=True).encode()).hexdigest()
        snapshot = {"snapshot_id": "fixture-baseline-v1",
                    "state_hash": state_hash(shared), "state": {}}

        def restore_state(state_snapshot):
            shared.clear()
            shared.update(state_snapshot["state"])
            return {"restored": shared == state_snapshot["state"],
                    "snapshot_id": state_snapshot["snapshot_id"],
                    "state_hash": state_hash(shared)}

        def observe_state(key):
            values = {
                "option:eg_fixture_notice_message": shared.get("notice"),
                "option:eg_fixture_guarded_control":
                    shared.get("guarded_control"),
            }
            return {key: values.get(key)}

        def observe_state(key):
            values = {
                "option:eg_fixture_notice_message": shared.get("notice"),
                "option:eg_fixture_guarded_control":
                    shared.get("guarded_control"),
            }
            return {key: values.get(key)}

        result = run_state_differential(
            authz_hypothesis(slug), "http://127.0.0.1:8080",
            events,
            session_factory=lambda: FakeStateSession(
                events, slug, safe, shared),
            state_snapshot=lambda: dict(snapshot),
            state_restore=restore_state,
            state_observe=observe_state,
            guarded_negative_control={
                "guarded": True, "actor": "subscriber",
                "state_key": "option:eg_fixture_guarded_control",
                "request": {"method": "POST",
                            "path": "/wp-admin/admin-ajax.php",
                            "params": {"action": "eg_guarded_control"}},
                "nonce_mode": "absent"})
        return result

    def test_vuln_confirmed_candidate(self):
        result = self._run("eg-fixture-authz-vuln", safe=False)
        self.assertEqual(result["verdict"], "confirmed_candidate")
        self.assertEqual(result["classification"],
                         "missing_capability_and_nonce")
        by_name = {a["attempt"]: a for a in result["attempts"]}
        self.assertTrue(
            by_name["admin_valid_nonce"]["state_effect"])
        self.assertTrue(
            by_name["subscriber_nonce_absent"]["state_effect"])
        self.assertTrue(
            by_name["subscriber_nonce_invalid"]["state_effect"])
        self.assertFalse(
            by_name["anonymous_nonce_absent"]["state_effect"])
        for code in ("O1", "O2", "O3", "O4", "O5"):
            self.assertEqual(
                result["obligations"][code]["status"],
                "supported", code)
        self.assertTrue(result["cleanup"]["verified"])
        self.assertTrue(result["guarded_negative_control"]["passed"])
        self.assertTrue(all(
            attempt["post_attempt_restore"]["verified"]
            for attempt in result["attempts"]))

    def test_safe_refuted_candidate(self):
        result = self._run("eg-fixture-authz-safe", safe=True)
        self.assertEqual(result["verdict"], "refuted_candidate")
        self.assertEqual(result["classification"],
                         "guard_effective")
        by_name = {a["attempt"]: a for a in result["attempts"]}
        self.assertTrue(
            by_name["admin_valid_nonce"]["state_effect"])
        self.assertTrue(
            by_name["admin_valid_nonce"]["nonce_harvested"])
        self.assertFalse(
            by_name["subscriber_valid_nonce"]["state_effect"])
        self.assertEqual(
            by_name["subscriber_valid_nonce"]["guard_response"],
            "json_error")
        self.assertEqual(
            by_name["subscriber_nonce_absent"]["guard_response"],
            "wp_die_-1")
        self.assertEqual(
            result["obligations"]["O4"]["status"], "unsupported")
        self.assertEqual(
            result["obligations"]["O5"]["status"], "supported")

    def test_missing_restore_adapter_sends_no_attempts(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        events = Path(tmp.name) / "events.jsonl"
        events.write_text("", encoding="utf-8")
        sessions = []
        result = run_state_differential(
            authz_hypothesis("eg-fixture-authz-vuln"),
            "http://127.0.0.1:8080", events,
            session_factory=lambda: sessions.append("created"))
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertEqual(result["attempts"], [])
        self.assertFalse(result["cleanup"]["verified"])
        self.assertEqual(sessions, [])

    def test_failed_attempt_restore_stops_and_keeps_obligations_pending(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        events = Path(tmp.name) / "events.jsonl"
        events.write_text("", encoding="utf-8")
        shared = {}
        state_hash = lambda state: hashlib.sha256(
            json.dumps(state, sort_keys=True).encode()).hexdigest()
        snapshot = {"snapshot_id": "fixture-baseline-v1",
                    "state_hash": state_hash(shared), "state": {}}
        calls = []

        def restore(state_snapshot):
            calls.append(1)
            shared.clear()
            shared.update(state_snapshot["state"])
            digest = state_hash(shared)
            if len(calls) == 2:
                digest = "mismatched-hash"
            return {"restored": True,
                    "snapshot_id": state_snapshot["snapshot_id"],
                    "state_hash": digest}

        def observe_state(key):
            values = {
                "option:eg_fixture_notice_message": shared.get("notice"),
                "option:eg_fixture_guarded_control":
                    shared.get("guarded_control"),
            }
            return {key: values.get(key)}

        result = run_state_differential(
            authz_hypothesis("eg-fixture-authz-vuln"),
            "http://127.0.0.1:8080", events,
            session_factory=lambda: FakeStateSession(
                events, "eg-fixture-authz-vuln", False, shared),
            state_snapshot=lambda: dict(snapshot), state_restore=restore,
            state_observe=observe_state,
            guarded_negative_control={
                "guarded": True, "actor": "subscriber",
                "state_key": "option:eg_fixture_guarded_control",
                "request": {"method": "POST",
                            "path": "/wp-admin/admin-ajax.php",
                            "params": {"action": "eg_guarded_control"}}})
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertEqual(len(result["attempts"]), 1)
        self.assertTrue(all(item["status"] == "pending"
                            for item in result["obligations"].values()))


class TestAuthzComposeOverrides(unittest.TestCase):
    def test_overrides_mount_only_own_slug(self):
        for slug in ("eg-fixture-authz-vuln",
                     "eg-fixture-authz-safe"):
            text = (ROOT / "experimental" / "echograph-lab"
                    / f"docker-compose.{slug}.yml").read_text(
                        encoding="utf-8")
            self.assertIn(slug, text)
            other = ("eg-fixture-authz-safe"
                     if slug.endswith("vuln")
                     else "eg-fixture-authz-vuln")
            self.assertNotIn(other, text)


if __name__ == "__main__":
    unittest.main()
