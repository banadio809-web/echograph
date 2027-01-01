import copy
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.echograph.safety import ResourceCaps
from wp_audit_harness.echograph.safety import SafetyError
from wp_audit_harness.echograph.sandbox import StateSnapshotAdapter


class TestStateSnapshotAdapter(unittest.TestCase):
    def test_restore_receipt_is_verified_against_live_readback(self):
        state = {"options": {"canary": "baseline"}}
        with tempfile.TemporaryDirectory() as tmp:
            adapter = StateSnapshotAdapter(
                Path(tmp) / "snapshots", lambda: copy.deepcopy(state),
                lambda restored: (state.clear(), state.update(restored)),
                "http://127.0.0.1:8080")
            snapshot = adapter.snapshot_state()
            state["options"]["canary"] = "attempt-token"
            receipt = adapter.restore_state(snapshot)
        self.assertTrue(receipt["restored"])
        self.assertEqual(receipt["snapshot_id"], snapshot["snapshot_id"])
        self.assertEqual(receipt["state_hash"], snapshot["state_hash"])
        self.assertEqual(state["options"]["canary"], "baseline")

    def test_failed_live_restore_is_not_accepted(self):
        state = {"options": {"canary": "baseline"}}
        with tempfile.TemporaryDirectory() as tmp:
            adapter = StateSnapshotAdapter(
                Path(tmp) / "snapshots", lambda: copy.deepcopy(state),
                lambda _restored: None, "http://127.0.0.1:8080")
            snapshot = adapter.snapshot_state()
            state["options"]["canary"] = "not-restored"
            receipt = adapter.restore_state(snapshot)
        self.assertFalse(receipt["restored"])
        self.assertNotEqual(receipt["state_hash"], snapshot["state_hash"])

    def test_snapshot_size_cap_fails_closed(self):
        state = {"payload": "x" * 256}
        with tempfile.TemporaryDirectory() as tmp:
            adapter = StateSnapshotAdapter(
                Path(tmp) / "snapshots", lambda: state, lambda _state: None,
                "http://127.0.0.1:8080",
                caps=ResourceCaps(max_event_bytes=64))
            with self.assertRaises(ValueError):
                adapter.snapshot_state()

    def test_external_provider_is_rejected_at_construction(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SafetyError):
                StateSnapshotAdapter(
                    Path(tmp) / "snapshots", lambda: {}, lambda _state: None,
                    "https://example.com")


if __name__ == "__main__":
    unittest.main()