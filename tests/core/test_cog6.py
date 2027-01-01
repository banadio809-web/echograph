"""Comprehensive offline unit and CLI tests for cog6_export."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cog6_export.dedupe import (
    DedupeEngine,
    DedupeVerdict,
    GitHubIssuesConnector,
    OSVAdvisoryConnector,
    WebSearchFallbackConnector,
    WordfenceFeedConnector,
    load_dedupe_cache,
    write_osv_snapshot,
)
from cog6_export.__main__ import _package_raw_analyzer_reports
from cog6_export.models import EligibilityDecision, SurvivorFinding, WorkspaceManifest
from cog6_export.packets import (
    PacketValidationError,
    PatchstackPacketBuilder,
    WordfencePacketBuilder,
    map_owasp_2021,
)
from cog6_export.sarif_export import build_sarif_document, export_remediation_jsonl, export_sarif
from cog6_export.workflow import WorkflowDB, WorkflowState, WorkflowTransitionError


def _sample_finding(
    finding_id: str = "surv-0001",
    *,
    slug: str = "sample-plugin",
    missing_control: str = "permission_callback + current_user_can",
    sink_type: str = "rest_route",
    cwe: str = "CWE-862",
    impact_summary: str = "",
) -> SurvivorFinding:
    return SurvivorFinding(
        finding_id=finding_id,
        plugin_slug=slug,
        software_name="Sample Plugin",
        version="1.2.3",
        file_path="includes/class-rest.php",
        line_start=42,
        line_end=50,
        sink_type=sink_type,
        missing_control=missing_control,
        auth_context="Subscriber",
        cwe_candidate=cwe,
        code_slice="register_rest_route('sample/v1', '/opt', ['methods' => 'POST']);",
        vulnerability_type="Missing Authorization",
        reachability_rationale="Route registers without an explicit permission_callback.",
        impact_summary=impact_summary,
        keywords=("register_rest_route", "update_opt"),
    )


def _sample_manifest() -> WorkspaceManifest:
    return WorkspaceManifest(
        workspace_id="ws-test-001",
        archive_sha256="a" * 64,
        repo_url="https://github.com/example/sample-plugin",
        wp_target_version="6.7",
        vcs_ref="v1.2.3",
        file_index=("includes/class-rest.php",),
    )


def _clear_engine() -> DedupeEngine:
    """Explicit fresh empty caches for all three sources (can CLEAR).

    DedupeEngine(offline=True) with no caches is UNKNOWN fail-closed;
    fixtures=[] is the explicit 'checked, nothing found' signal.
    """
    return DedupeEngine(
        connectors=[
            WordfenceFeedConnector(offline=True, fixtures=[]),
            OSVAdvisoryConnector(offline=True, fixtures=[]),
            GitHubIssuesConnector(offline=True, fixtures=[]),
        ],
        offline=True, pskey="", wpscan_token="",
    )


class TestDedupeEngine(unittest.TestCase):
    def test_dedupe_clear_and_gap_tracking(self) -> None:
        engine = _clear_engine()
        res = engine.run(_sample_finding(), _sample_manifest())
        self.assertEqual(res.verdict, DedupeVerdict.CLEAR)
        self.assertEqual(res.stamp, "")
        self.assertFalse(res.should_block_submission)
        self.assertTrue(any("PSKEY" in g for g in res.connector_gaps))
        self.assertTrue(any("WPSCAN_API_TOKEN" in g for g in res.connector_gaps))

    def test_dedupe_public_issue_stamps_do_not_submit(self) -> None:
        gh = GitHubIssuesConnector(
            offline=True,
            fixtures=[
                {
                    "number": 88,
                    "title": "Missing permission_callback in class-rest.php",
                    "body": "Tracks rest_route authorization fix.",
                    "html_url": "https://github.com/example/sample-plugin/issues/88",
                }
            ],
        )
        engine = DedupeEngine(
            connectors=[
                WordfenceFeedConnector(offline=True, fixtures=[]),
                OSVAdvisoryConnector(offline=True, fixtures=[]),
                gh,
                WebSearchFallbackConnector(offline=True, fixtures=[]),
            ],
            offline=True,
        )
        res = engine.run(_sample_finding(), _sample_manifest())
        self.assertEqual(res.verdict, DedupeVerdict.PUBLIC_ISSUE)
        self.assertEqual(res.stamp, "DO-NOT-SUBMIT")
        self.assertTrue(res.should_block_submission)

    def test_unorderable_git_range_remains_unknown_not_a_tail_clearance(self) -> None:
        osv = OSVAdvisoryConnector(
            offline=True,
            fixtures=[
                {
                    "id": "GHSA-xxxx-yyyy-zzzz",
                    "summary": "Incomplete patch in sample-plugin",
                    "affected": [
                        {
                            "package": {"name": "sample-plugin"},
                            "ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}],
                        }
                    ],
                }
            ],
        )
        engine = DedupeEngine(
            connectors=[
                WordfenceFeedConnector(offline=True, fixtures=[]),
                osv,
                GitHubIssuesConnector(offline=True, fixtures=[]),
            ],
            offline=True,
        )
        res = engine.run(_sample_finding(), _sample_manifest())
        self.assertEqual(res.verdict, DedupeVerdict.UNKNOWN)
        self.assertEqual(res.stamp, "")
        self.assertTrue(any("version applicability is unknown" in gap for gap in res.connector_gaps))

    def test_osv_alias_group_uses_package_version_and_separates_links(self) -> None:
        aliases = ["CVE-2025-1111", "GHSA-abcd-efgh-ijkl"]
        entries = [
            {
                "id": "OSV-ONE",
                "aliases": aliases,
                "summary": "Sample plugin vulnerability",
                "affected": [
                    {
                        "package": {"ecosystem": "WordPress", "name": "sample-plugin"},
                        "versions": ["1.2.3"],
                    }
                ],
                "references": [
                    {"type": "FIX", "url": "https://example.test/commit/fix"},
                    {"type": "WEB", "url": "https://example.test/advisory"},
                ],
            },
            {
                "id": "GHSA-abcd-efgh-ijkl",
                "aliases": ["CVE-2025-1111", "OSV-ONE"],
                "summary": "Duplicate advisory alias",
                "affected": [
                    {
                        "package": {"ecosystem": "WordPress", "name": "sample-plugin"},
                        "versions": ["1.2.3"],
                    }
                ],
            },
        ]
        response = OSVAdvisoryConnector(offline=True, fixtures=entries).check(
            _sample_finding(), _sample_manifest()
        )
        self.assertEqual(response.status, "ok")
        self.assertEqual(len(response.matches), 1)
        match = response.matches[0]
        self.assertEqual(set(match.aliases), {"OSV-ONE", *aliases})
        self.assertTrue(match.advisory_group_id)
        self.assertEqual(match.applicability, "affected")
        self.assertEqual(match.upstream_links, ("https://example.test/commit/fix",))
        self.assertEqual(match.related_links, ("https://example.test/advisory",))

    def test_osv_version_mismatch_does_not_match_and_git_versions_can_match(self) -> None:
        mismatch = OSVAdvisoryConnector(
            offline=True,
            fixtures=[
                {
                    "id": "OSV-MISMATCH",
                    "affected": [
                        {
                            "package": {"ecosystem": "WordPress", "name": "sample-plugin"},
                            "versions": ["1.0.0"],
                        }
                    ],
                }
            ],
        ).check(_sample_finding(), _sample_manifest())
        self.assertEqual(mismatch.status, "ok")
        self.assertEqual(mismatch.matches, ())

        git_match = OSVAdvisoryConnector(
            offline=True,
            fixtures=[
                {
                    "id": "OSV-GIT-VERSIONED",
                    "summary": "Verified affected version",
                    "affected": [
                        {
                            "package": {"ecosystem": "WordPress", "name": "sample-plugin"},
                            "versions": ["1.2.3"],
                            "ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}],
                        }
                    ],
                }
            ],
        ).check(_sample_finding(), _sample_manifest())
        self.assertEqual(git_match.status, "ok")
        self.assertEqual(git_match.matches[0].applicability, "affected")

    def test_versioned_osv_snapshot_integrity_is_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "osv-snapshot.json"
            entries = [{"id": "OSV-1", "aliases": ["CVE-2025-2222"]}]
            write_osv_snapshot(path, entries, fetched_at=datetime.now(timezone.utc).isoformat())
            loaded, error = load_dedupe_cache(path)
            self.assertEqual(error, "")
            self.assertEqual(loaded, entries)

            raw = json.loads(path.read_text(encoding="utf-8"))
            raw["entries"][0]["id"] = "OSV-TAMPERED"
            path.write_text(json.dumps(raw), encoding="utf-8")
            loaded, error = load_dedupe_cache(path)
            self.assertIsNone(loaded)
            self.assertIn("content hash mismatch", error)

    def test_wordfence_429_backoff_recovery(self) -> None:
        calls = 0
        sleeps: list[float] = []

        def fake_get(url: str, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, str], str]:
            nonlocal calls
            calls += 1
            if calls == 1:
                return 429, {"retry-after": "0.25"}, ""
            return 200, {}, json.dumps({})

        conn = WordfenceFeedConnector(
            offline=False,
            http_get=fake_get,
            sleep_fn=sleeps.append,
            max_retries=3,
        )
        resp = conn.check(_sample_finding(), _sample_manifest())
        self.assertEqual(resp.status, "ok")
        self.assertEqual(resp.attempts, 2)
        self.assertEqual(sleeps, [0.25])

    def test_wordfence_429_exhaustion_returns_unknown(self) -> None:
        sleeps: list[float] = []

        def always_429(url: str, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, str], str]:
            return 429, {}, ""

        wf = WordfenceFeedConnector(
            offline=False,
            http_get=always_429,
            sleep_fn=sleeps.append,
            max_retries=2,
            base_backoff=0.1,
        )
        engine = DedupeEngine(connectors=[wf], offline=False)
        res = engine.run(_sample_finding(), _sample_manifest())
        self.assertEqual(res.verdict, DedupeVerdict.UNKNOWN)
        self.assertEqual(len(sleeps), 1)
        self.assertTrue(any("429" in g for g in res.connector_gaps))



    def test_supplied_cache_wins_in_online_mode(self) -> None:
        # Regression: batch runs online (--online) yet passes caches; the
        # connectors used to ignore them and hit dead live endpoints
        # (Wordfence 410 / OSV 404), degrading everything to UNKNOWN.
        def boom(url, headers, timeout):
            raise AssertionError("live HTTP must not be called when a cache is supplied")

        wf = WordfenceFeedConnector(offline=False, fixtures=[], http_get=boom)
        osv = OSVAdvisoryConnector(offline=False, fixtures=[], http_get=boom)
        engine = DedupeEngine(connectors=[wf, osv], offline=False, pskey="", wpscan_token="")
        res = engine.run(_sample_finding(), _sample_manifest())
        self.assertEqual(res.verdict, DedupeVerdict.CLEAR)

    def test_stale_supplied_cache_fails_closed_online(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            stale = Path(td) / "wf.json"
            old = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat().replace("+00:00", "Z")
            stale.write_text(json.dumps({"fetched_at": old, "entries": []}), encoding="utf-8")
            wf = WordfenceFeedConnector(offline=False, cache_path=str(stale))
            engine = DedupeEngine(connectors=[wf], offline=False, pskey="", wpscan_token="")
            res = engine.run(_sample_finding(), _sample_manifest())
            self.assertEqual(res.verdict, DedupeVerdict.UNKNOWN)

    def test_unconfigured_github_source_does_not_poison_verdict(self) -> None:
        # Default engine with only WF+OSV caches configured must be able
        # to CLEAR: the always-built GitHub connector (no cache existed)
        # used to force UNKNOWN on every finding.
        with tempfile.TemporaryDirectory() as td:
            now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            wf_cache = Path(td) / "wf.json"
            osv_cache = Path(td) / "osv.json"
            wf_cache.write_text(json.dumps({"fetched_at": now, "entries": []}), encoding="utf-8")
            osv_cache.write_text(json.dumps({"fetched_at": now, "entries": []}), encoding="utf-8")
            engine = DedupeEngine(
                offline=False, wordfence_cache=str(wf_cache), osv_cache=str(osv_cache),
                pskey="", wpscan_token="",
            )
            self.assertEqual(
                [c.source_name for c in engine.connectors],
                ["wordfence_feed", "osv_unversioned"],
            )
            res = engine.run(_sample_finding(), _sample_manifest())
            self.assertEqual(res.verdict, DedupeVerdict.CLEAR)

class TestSarifAndJsonlExport(unittest.TestCase):
    def test_sarif_210_structure_and_jsonl(self) -> None:
        findings = [
            _sample_finding("surv-sql", missing_control="wpdb->prepare", sink_type="sql_query", cwe="CWE-89"),
            _sample_finding("surv-xss", missing_control="esc_html", sink_type="html_echo", cwe="CWE-79"),
        ]
        manifest = _sample_manifest()
        doc = build_sarif_document(findings, manifest)
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(len(doc["runs"]), 1)
        results = doc["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        self.assertIn("$wpdb->prepare", results[0]["fixes"][0]["artifactChanges"][0]["replacements"][0]["insertedContent"]["text"])
        self.assertIn("esc_html", results[1]["fixes"][0]["artifactChanges"][0]["replacements"][0]["insertedContent"]["text"])

        with tempfile.TemporaryDirectory() as tmp:
            sarif_file = export_sarif(findings, manifest, Path(tmp) / "findings.sarif")
            jsonl_file = export_remediation_jsonl(findings, manifest, Path(tmp) / "remediation.jsonl")
            self.assertTrue(sarif_file.exists())
            lines = [json.loads(line) for line in jsonl_file.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(lines), 2)
            self.assertEqual(lines[0]["review_target_seconds"], 30)
            self.assertIn("code_slice", lines[0])

    def test_sarif_and_jsonl_are_sorted_relative_and_line_hash_stable(self) -> None:
        z_finding = replace(
            _sample_finding("surv-z"),
            file_path="z.php",
            code_slice="echo $_GET['z'];\r\n",
        )
        a_finding = replace(
            _sample_finding("surv-a"),
            file_path="a.php",
            code_slice="echo $_GET['a'];\n",
        )
        doc = build_sarif_document([z_finding, a_finding], _sample_manifest())
        results = doc["runs"][0]["results"]
        self.assertEqual(
            [result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for result in results],
            ["a.php", "z.php"],
        )
        self.assertTrue(all("uriBaseId" in result["locations"][0]["physicalLocation"]["artifactLocation"] for result in results))
        expected_line_hash = hashlib.sha256(b"echo $_GET['z'];").hexdigest()
        self.assertEqual(results[1]["partialFingerprints"]["primaryLocationLineHash"], expected_line_hash)

        normalized = replace(z_finding, code_slice="echo $_GET['z'];\n")
        normalized_doc = build_sarif_document([normalized], _sample_manifest())
        repeated_doc = build_sarif_document([z_finding], _sample_manifest())
        self.assertEqual(
            normalized_doc["runs"][0]["results"][0]["partialFingerprints"],
            repeated_doc["runs"][0]["results"][0]["partialFingerprints"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "findings.sarif"
            export_sarif([z_finding, a_finding], _sample_manifest(), output)
            first = output.read_bytes()
            export_sarif([a_finding, z_finding], _sample_manifest(), output)
            self.assertEqual(first, output.read_bytes())
            jsonl = export_remediation_jsonl(
                [z_finding, a_finding], _sample_manifest(), Path(tmp) / "findings.jsonl"
            )
            jsonl_findings = [json.loads(line) for line in jsonl.read_text(encoding="utf-8").splitlines()]
            self.assertEqual([finding["file"] for finding in jsonl_findings], ["a.php", "z.php"])

    def test_raw_analyzer_sarif_is_hash_checked_and_byte_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_root = Path(tmp) / "run"
            source = run_root / "cog4" / "analyzer_reports" / "psalm.sarif"
            source.parent.mkdir(parents=True)
            raw_bytes = b'{"version":"2.1.0","runs":[]}\r\n'
            source.write_bytes(raw_bytes)
            digest = hashlib.sha256(raw_bytes).hexdigest()
            out_dir = run_root / "cog6"

            packaged, manifest_path, warnings = _package_raw_analyzer_reports(
                out_dir,
                {"psalm": {"path": str(source), "sha256": digest}},
                allowed_root=run_root,
            )

            self.assertEqual(warnings, [])
            attached = out_dir / packaged["psalm"]["path"]
            self.assertEqual(attached.read_bytes(), raw_bytes)
            self.assertEqual(packaged["psalm"]["sha256"], digest)
            manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
            self.assertEqual(manifest["reports"]["psalm"]["sha256"], digest)

            rejected, _, warnings = _package_raw_analyzer_reports(
                out_dir,
                {"opengrep": {"path": str(source), "sha256": "0" * 64}},
                allowed_root=run_root,
            )
            self.assertEqual(rejected, {})
            self.assertTrue(any("hash does not match" in warning for warning in warnings))


class TestPacketBuilders(unittest.TestCase):
    def test_wordfence_impact_length_limit_enforced(self) -> None:
        engine = _clear_engine()
        finding = _sample_finding()
        manifest = _sample_manifest()
        clear = engine.run(finding, manifest)
        builder = WordfencePacketBuilder()

        with self.assertRaises(PacketValidationError):
            builder.build(finding, manifest, clear, impact_statement="x" * 201)

        pkt = builder.build(finding, manifest, clear, impact_statement="Missing auth lets subscribers update options.")
        self.assertEqual(pkt["affected_version"], "<= 1.2.3")
        self.assertFalse(pkt["auto_submit"])
        self.assertEqual(pkt["video_poc_checklist"]["status"], "GATED_ON_LOCAL_LAB_CONFIRM")
        md = builder.render_markdown(pkt)
        self.assertIn("record only after lab CONFIRMED", md)
        self.assertIn("DO-NOT-PASTE", md)
        self.assertFalse(pkt["packet_ready"])

    def test_patchstack_four_fields_and_owasp_mapping(self) -> None:
        engine = _clear_engine()
        finding = _sample_finding(cwe="CWE-89", sink_type="sql_query")
        manifest = _sample_manifest()
        clear = engine.run(finding, manifest)
        builder = PatchstackPacketBuilder()

        pkt = builder.build(finding, manifest, clear)
        self.assertEqual(
            set(pkt["fields"].keys()),
            {
                "demonstrated_security_impact",
                "documented_usage_and_configuration",
                "how_to_reproduce",
                "additional_information",
            },
        )
        self.assertEqual(pkt["owasp_2021"], "A03:2021 - Injection")
        self.assertEqual(pkt["evidence_zip_checklist"]["max_files"], 5)
        self.assertEqual(map_owasp_2021("CWE-918"), "A10:2021 - Server-Side Request Forgery (SSRF)")
        self.assertEqual(map_owasp_2021("CWE-352"), "A01:2021 - Broken Access Control")

        with self.assertRaises(PacketValidationError):
            builder.build(finding, manifest, clear, how_to_reproduce="a" * 50_001)


class TestWorkflowAndCircuitBreakers(unittest.TestCase):
    def test_state_machine_blocks_skipping_states(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with WorkflowDB(Path(tmp) / "wf.db") as db:
                db.register_survivor("f-1", "sample-plugin")
                with self.assertRaises(WorkflowTransitionError):
                    db.transition("f-1", WorkflowState.HUMAN_APPROVED)
                with self.assertRaises(WorkflowTransitionError):
                    db.transition("f-1", WorkflowState.LOCAL_LAB_VERIFIED)

                db.transition("f-1", WorkflowState.DEDUPE_CLEAR)
                db.transition("f-1", WorkflowState.LOCAL_LAB_VERIFIED)
                db.transition("f-1", WorkflowState.PACKET_READY, program="wordfence")
                db.transition("f-1", WorkflowState.HUMAN_APPROVED, program="wordfence")
                db.transition("f-1", WorkflowState.SUBMITTED_MANUAL)
                self.assertEqual(db.get_state("f-1"), WorkflowState.SUBMITTED_MANUAL)

    def test_wordfence_circuit_breakers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with WorkflowDB(Path(tmp) / "wf.db") as db:
                for _ in range(10):
                    db.record_submission_event("wordfence", "pending")
                status = db.check_circuit_breaker("wordfence")
                self.assertTrue(status.blocked)
                self.assertTrue(any("pending cap" in r for r in status.reasons))

                # Verify advancement to PACKET_READY is blocked
                db.register_survivor("f-cap", "sample-plugin")
                db.transition("f-cap", WorkflowState.DEDUPE_CLEAR)
                db.transition("f-cap", WorkflowState.LOCAL_LAB_VERIFIED)
                with self.assertRaises(WorkflowTransitionError):
                    db.transition("f-cap", WorkflowState.PACKET_READY, program="wordfence")

        with tempfile.TemporaryDirectory() as tmp:
            with WorkflowDB(Path(tmp) / "wf_fp.db") as db:
                now = datetime.now(timezone.utc)
                for _ in range(5):
                    db.record_submission_event("wordfence", "fp", occurred_at=now - timedelta(days=2))
                for _ in range(2):
                    db.record_submission_event("wordfence", "ai_hallucinated", occurred_at=now)
                status = db.check_circuit_breaker("wordfence", now=now)
                self.assertTrue(status.blocked)
                self.assertEqual(status.cooldown_days, 30)

                for _ in range(2):
                    db.record_submission_event("wordfence", "ai_hallucinated", occurred_at=now)
                status_perm = db.check_circuit_breaker("wordfence", now=now)
                self.assertTrue(any("permanent ban" in r for r in status_perm.reasons))

    def test_patchstack_circuit_breakers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with WorkflowDB(Path(tmp) / "ps.db") as db:
                for _ in range(5):
                    db.record_submission_event("patchstack", "accepted")
                for _ in range(5):
                    db.record_submission_event("patchstack", "rejected")
                status = db.check_circuit_breaker("patchstack")
                self.assertTrue(status.blocked)
                self.assertEqual(status.cooldown_days, 30)

                db.record_submission_event("patchstack", "ai_assumption")
                status_ai = db.check_circuit_breaker("patchstack")
                self.assertTrue(any("AI-assumption" in r for r in status_ai.reasons))


class TestCLIEndToEnd(unittest.TestCase):
    def test_cli_offline_end_to_end(self) -> None:
        pkg_root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            survivors_path = tmp_path / "survivors.jsonl"
            elig_path = tmp_path / "eligibility_decision.json"
            manifest_path = tmp_path / "workspace_manifest.json"
            out_dir = tmp_path / "out"
            db_path = tmp_path / "workflow.db"

            survivors_path.write_text(
                json.dumps(
                    {
                        "finding_id": "surv-cli-1",
                        "plugin_slug": "cli-demo-plugin",
                        "software_name": "CLI Demo Plugin",
                        "version": "2.0.1",
                        "file_path": "admin/settings.php",
                        "line_start": 18,
                        "line_end": 26,
                        "sink_type": "admin_post_handler",
                        "missing_control": "wp_verify_nonce + current_user_can",
                        "auth_context": "Subscriber",
                        "cwe_candidate": "CWE-352",
                        "vulnerability_type": "Reflected XSS",
                        "code_slice": "update_option('cli_demo_opt', $_POST['v']);",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            elig_path.write_text(
                json.dumps(
                    {
                        "eligible_programs": ["wordfence", "patchstack"],
                        "in_scope_flag": True,
                        "version_bounds": "<= 2.0.1",
                    }
                ),
                encoding="utf-8",
            )
            manifest_path.write_text(
                json.dumps(
                    {
                        "workspace_id": "ws-cli-test",
                        "archive_sha256": "b" * 64,
                        "repo_url": "https://github.com/example/cli-demo-plugin",
                        "wp_target_version": "6.7",
                        "vcs_ref": "v2.0.1",
                        "file_index": ["admin/settings.php"],
                        # Canonical gate evidence (item 2): packaging is now
                        # decided by evaluate_scope, not the Cog2 flag.
                        # Small plugin + reflected XSS 6.1 routes Patchstack only.
                        "scope_evidence": {
                            "plugin": {"active_installs": 5000, "last_updated_at": "2026-11-01", "patchstack_mvdp": "no", "tested_version_is_latest": True},
                            "finding": {"xss_auto_execute": True, "cvss_score": 6.1, "known_duplicate": "no", "working_exploit": True, "demonstrated_impact": True, "default_config": True},
                        },
                    }
                ),
                encoding="utf-8",
            )

            from datetime import datetime, timezone

            cache_paths = []
            for name in ("wf-cache.json", "osv-cache.json", "gh-cache.json"):
                cp = tmp_path / name
                cp.write_text(json.dumps({
                    "fetched_at": datetime.now(timezone.utc).isoformat(),
                    "entries": [],
                }), encoding="utf-8")
                cache_paths.append(cp)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "cog6_export",
                    "--survivors",
                    str(survivors_path),
                    "--eligibility",
                    str(elig_path),
                    "--manifest",
                    str(manifest_path),
                    "--out-dir",
                    str(out_dir),
                    "--offline",
                    "--wordfence-cache", str(cache_paths[0]),
                    "--osv-cache", str(cache_paths[1]),
                    "--github-cache", str(cache_paths[2]),
                    "--scaffold-lab-packs",
                    "--state-db",
                    str(db_path),
                ],
                cwd=str(pkg_root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertTrue((out_dir / "findings.sarif").exists())
            self.assertTrue((out_dir / "remediation.jsonl").exists())
            # Gate+route is exclusive: Patchstack-only routing packages one packet.
            self.assertFalse((out_dir / "wordfence" / "surv-cli-1.wordfence.json").exists())
            self.assertTrue((out_dir / "patchstack" / "surv-cli-1.patchstack.json").exists())
            self.assertTrue((out_dir / "patchstack" / "surv-cli-1.patchstack.md").exists())
            self.assertTrue(db_path.exists())

            summary = json.loads((out_dir / "dedupe_summary.json").read_text(encoding="utf-8"))
            self.assertFalse(summary["auto_submitted"])
            self.assertEqual(summary["findings_count"], 1)
            self.assertEqual(summary["items"][0]["state"], "DEDUPE_CLEAR")
            self.assertEqual(len(summary["lab_packs"]), 1)
            self.assertTrue((out_dir / "lab" / "surv-cli-1" / "README.md").exists())
            self.assertTrue((out_dir / "lab" / "surv-cli-1" / "video" / "README.md").exists())



class TestEligibilityDecisionParsing(unittest.TestCase):
    def test_scope_flag_requires_explicit_boolean_true(self) -> None:
        self.assertTrue(EligibilityDecision.from_dict({"in_scope_flag": True}).in_scope_flag)
        for raw in ({}, {"in_scope_flag": False}, {"in_scope_flag": "false"}, {"in_scope_flag": "true"}):
            with self.subTest(raw=raw):
                self.assertFalse(EligibilityDecision.from_dict(raw).in_scope_flag)


if __name__ == "__main__":
    unittest.main()
