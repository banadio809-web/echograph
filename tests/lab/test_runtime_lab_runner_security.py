"""Runtime lab refuses trace mounts that cannot persist bounded evidence."""

from __future__ import annotations

import unittest

from runtime_lab.runner import _verify_container


def _container(trace_rw: bool) -> dict:
    return {
        "Config": {"Image": "wordpress@sha256:abc"},
        "HostConfig": {
            "ReadonlyRootfs": True,
            "Privileged": False,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges:true"],
            "Memory": 512 * 1024 * 1024,
            "NanoCpus": 1_000_000_000,
            "PidsLimit": 128,
        },
        "Mounts": [{"Destination": "/trace/trace.json", "RW": trace_rw}],
        "NetworkSettings": {"Networks": {"audit-internal": {}}},
    }


class RuntimeTraceMountTests(unittest.TestCase):
    def test_trace_file_bind_must_be_writable(self) -> None:
        ok, reason = _verify_container(
            _container(False),
            expected_image="wordpress@sha256:abc",
            required_mount="/trace/trace.json",
        )
        self.assertFalse(ok)
        self.assertIn("not writable", reason)

    def test_writable_trace_file_bind_passes(self) -> None:
        ok, network = _verify_container(
            _container(True),
            expected_image="wordpress@sha256:abc",
            required_mount="/trace/trace.json",
        )
        self.assertTrue(ok)
        self.assertEqual(network, "audit-internal")


if __name__ == "__main__":
    unittest.main()
