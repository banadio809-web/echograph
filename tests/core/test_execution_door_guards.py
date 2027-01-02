"""Item 3/10 regression: execution-door guards.

- ExecutionRunner.run_command refuses non-allowlisted argv[0].
- LocalWordPressLab.activate/deactivate require WP_AUDIT_LOCAL_LAB_ENABLED=1.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wp_audit_harness.echograph.sandbox import ExecutionRunner, SnapshotManager


class ExecutionRunnerAllowlistTest(unittest.TestCase):
    def test_shell_argv_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            mgr = SnapshotManager(Path(tmp))
            sid = mgr.create({'options': {'a': 1}})
            runner = ExecutionRunner(mgr, sid)
            for argv in (['powershell', '-Command', 'dir'], ['cmd', '/c', 'dir'], ['rm', '-rf', '/'], []):
                out = runner.run_command(argv)
                self.assertEqual(out['status'], 'refused', argv)
            self.assertEqual(runner.executions, 0)

    def test_interpreter_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            mgr = SnapshotManager(Path(tmp))
            sid = mgr.create({'options': {'a': 1}})
            runner = ExecutionRunner(mgr, sid)
            out = runner.run_command([__import__('sys').executable, '-c', "print('ok')"])
            self.assertEqual(out['status'], 'ok')


class LocalLabGateTest(unittest.TestCase):
    def test_activate_requires_opt_in(self):
        from cog7_seven.local_lab import LocalWordPressLab, require_local_lab_enabled
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wp = root / 'wp'
            (wp / 'wp-content' / 'database').mkdir(parents=True)
            (wp / 'wp-content' / 'database' / '.ht.sqlite').write_bytes(b'x')
            lab = LocalWordPressLab(wp)
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop('WP_AUDIT_LOCAL_LAB_ENABLED', None)
                with self.assertRaises(PermissionError):
                    lab.activate('x.zip', 'demo')
                with self.assertRaises(PermissionError):
                    lab.deactivate('demo')
                with self.assertRaises(PermissionError):
                    require_local_lab_enabled()


if __name__ == '__main__':
    unittest.main()
