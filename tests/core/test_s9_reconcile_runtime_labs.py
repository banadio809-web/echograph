"""S9 guard: one authoritative lab, no patcher mutators, no tracked Lab B data.

Lab A (runtime_lab/runner.py) is authoritative. The former Lab B is
retired to experimental/echograph-lab/; its patch_*.py mutators are gone
(behaviour folded into recorded config) and its run data is untracked.
"""
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class TestS9Reconciliation(unittest.TestCase):
    def test_no_patcher_mutators_in_runtime_lab(self):
        offenders = sorted(
            str(p.relative_to(ROOT))
            for p in (ROOT / "runtime_lab").rglob("patch_*.py"))
        self.assertEqual(offenders, [])

    def test_no_patcher_mutators_in_retired_lab(self):
        lab_b = ROOT / "experimental" / "echograph-lab"
        if lab_b.exists():
            offenders = sorted(p.name for p in lab_b.rglob("patch_*.py"))
            self.assertEqual(offenders, [])

    def test_no_tracked_lab_b_run_data(self):
        out = subprocess.run(
            ["git", "ls-files", "runtime_lab/echograph",
             "experimental/echograph-lab/data"],
            cwd=ROOT, capture_output=True, text=True, check=True)
        tracked = [ln for ln in out.stdout.splitlines() if ln.strip()]
        self.assertEqual(tracked, [])

    def test_lab_a_declared_authoritative(self):
        readme = (ROOT / "runtime_lab" / "README.md").read_text(
            encoding="utf-8")
        self.assertIn("authoritative", readme)
        self.assertIn("wp_audit_runtime_lab_trace", readme)

    def test_lab_b_banner_points_to_lab_a(self):
        readme = (ROOT / "experimental" / "echograph-lab" / "README.md").read_text(
            encoding="utf-8")
        self.assertIn("retired", readme.lower())
        self.assertIn("runtime_lab", readme)


if __name__ == "__main__":
    unittest.main()
