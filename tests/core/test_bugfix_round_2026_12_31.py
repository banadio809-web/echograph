"""Regression tests for the 2026-12-31 bug-fix round (license-manager scan).

1. canonicalize_path must not eat ../ prefixes (lstrip('./') shredding).
2. Psalm SARIF URIs are relative to the report location: absolutize
   before relativizing to the workspace; noise types filtered like JSON.
3. Cog5 class gate must accept Cog4/Cog5 spellings (file_read) against
   Cog2 eligible_classes (arbitrary_file_read).
4. PHPStan witnesses are per-file summaries, not per-diagnostic flood.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from cog4_gates.engines import phpstan_runner, psalm_runner
from cog4_gates.gates import canonicalize_path
from cog5_agent.eligibility_merge import merge_eligibility
from cog5_agent.reachability import ReachabilityVerdict


def _reach() -> ReachabilityVerdict:
    return ReachabilityVerdict(
        entry_kind="ajax", entry_name="x", base_role="subscriber",
        min_role="subscriber", disposition="REACHABLE", gates=(),
    )


class TestCanonicalizePath(unittest.TestCase):
    def test_dotdot_prefix_preserved(self) -> None:
        self.assertEqual(canonicalize_path("../../AppData/x.php"), "../../AppData/x.php")

    def test_only_single_dot_slash_stripped(self) -> None:
        self.assertEqual(canonicalize_path("./includes/a.php"), "includes/a.php")
        self.assertEqual(canonicalize_path("../a.php"), "../a.php")
        self.assertEqual(canonicalize_path("includes/a.php"), "includes/a.php")


class TestPsalmSarifPaths(unittest.TestCase):
    def _sarif(self, uri: str, rule: str = "TaintedFile") -> dict:
        return {"runs": [{"results": [{
            "ruleId": rule,
            "message": {"text": "tainted file read"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {"startLine": 7, "snippet": {"text": "read"}},
            }}],
        }]}]}

    def test_relative_to_report_dir_relativizes_to_workspace(self) -> None:
        # Psalm emits URIs relative to the SARIF file location.
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace = root / "cog1" / "workspaces" / "ws"
            (workspace / "includes").mkdir(parents=True)
            (workspace / "includes" / "a.php").write_text("<?php", encoding="utf-8")
            report_dir = root / "cog4" / "analyzer_reports"
            report_dir.mkdir(parents=True)
            cands = psalm_runner.parse_psalm_sarif(
                self._sarif("../../cog1/workspaces/ws/includes/a.php"),
                workspace=workspace, report_dir=report_dir,
            )
            self.assertEqual(len(cands), 1)
            self.assertEqual(cands[0].canonical_file, "includes/a.php")

    def test_noise_rules_filtered_like_json_path(self) -> None:
        sarif = self._sarif("includes/a.php", rule="UndefinedFunction")
        self.assertEqual(psalm_runner.parse_psalm_sarif(sarif, workspace=None), [])
        sarif2 = self._sarif("includes/a.php", rule="UndefinedDocblockClass")
        self.assertEqual(psalm_runner.parse_psalm_sarif(sarif2, workspace=None), [])


class TestClassGateVocabularies(unittest.TestCase):
    ELIG = {"decision": "AUDIT", "eligible_classes": ["arbitrary_file_read", "sqli", "arbitrary_options_update"], "max_attacker_role": "SUBSCRIBER"}

    def test_cog4_file_read_matches_cog2_arbitrary_file_read(self) -> None:
        merged = merge_eligibility(eligibility=self.ELIG, reachability=_reach(), vuln_class="file_read", dedupe_status="CLEAR")
        self.assertEqual(merged.disposition, "SURVIVOR")

    def test_cog4_sql_injection_matches_sqli(self) -> None:
        merged = merge_eligibility(eligibility=self.ELIG, reachability=_reach(), vuln_class="sql_injection", dedupe_status="CLEAR")
        self.assertEqual(merged.disposition, "SURVIVOR")

    def test_options_update_matches_arbitrary_options_update(self) -> None:
        merged = merge_eligibility(eligibility=self.ELIG, reachability=_reach(), vuln_class="options_update", dedupe_status="CLEAR")
        self.assertEqual(merged.disposition, "SURVIVOR")

    def test_unrelated_class_still_parks(self) -> None:
        merged = merge_eligibility(eligibility=self.ELIG, reachability=_reach(), vuln_class="csrf", dedupe_status="CLEAR")
        self.assertEqual(merged.disposition, "PARK")


class TestPhpstanWitnessSummary(unittest.TestCase):
    def test_one_witness_per_file_with_histogram(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "plugin"
            (ws / "includes").mkdir(parents=True)
            src = ws / "includes" / "a.php"
            src.write_text("<?php", encoding="utf-8")
            msgs = [{"message": f"Function f{i} not found.", "line": i + 1, "identifier": "function.notFound"} for i in range(50)]
            data = {"files": {str(src): {"messages": msgs}}}
            witnesses = phpstan_runner.parse_phpstan_json(data, workspace=ws)
            self.assertEqual(len(witnesses), 1)
            self.assertEqual(witnesses[0].metadata["diagnostic_count"], 50)
            self.assertEqual(witnesses[0].metadata["identifier_counts"], {"function.notFound": 50})


if __name__ == "__main__":
    unittest.main()