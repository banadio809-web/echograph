"""Exact-form packets, lab-pack scaffolding, npm exact-110 gating."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cog6_export.dedupe import (
    DedupeEngine,
    DedupeVerdict,
    GitHubIssuesConnector,
    OSVAdvisoryConnector,
    WordfenceFeedConnector,
)
from cog6_export.lab_pack import scaffold_lab_pack
from cog6_export.models import SurvivorFinding, WorkspaceManifest
from cog6_export.packets import (
    DO_NOT_PASTE_MARKER,
    PacketValidationError,
    PatchstackPacketBuilder,
    WordfencePacketBuilder,
)
from npm_leg import NpmCandidate, evaluate_npm_candidate, load_npm_scope
from npm_leg.scope import RULES_PAGE_ONLY_UNVERIFIED, NpmScopeError


def _finding() -> SurvivorFinding:
    return SurvivorFinding(
        finding_id="surv-0001", plugin_slug="sample-plugin",
        software_name="Sample Plugin", version="1.2.3",
        file_path="includes/class-rest.php", line_start=42, line_end=50,
        sink_type="options_update", missing_control="permission_callback",
        auth_context="subscriber", cwe_candidate="CWE-862",
        code_slice="update_option('x', $v);",
        vulnerability_type="Missing Authorization",
        reachability_rationale="REST route is public.",
    )


def _manifest(repo_url: str = "https://github.com/example/sample-plugin") -> WorkspaceManifest:
    return WorkspaceManifest(
        workspace_id="ws-1", archive_sha256="a" * 64, repo_url=repo_url,
        wp_target_version="6.7", vcs_ref="v1.2.3",
        file_index=("includes/class-rest.php",),
    )


def _clear():
    engine = DedupeEngine(connectors=[
        WordfenceFeedConnector(offline=True, fixtures=[]),
        OSVAdvisoryConnector(offline=True, fixtures=[]),
        GitHubIssuesConnector(offline=True, fixtures=[]),
    ], offline=True)
    result = engine.run(_finding(), _manifest())
    assert result.verdict == DedupeVerdict.CLEAR
    return result


class TestWordfencePacketExactFields(unittest.TestCase):
    def test_form_fields_in_scope_doc_order_and_not_ready_by_default(self) -> None:
        pkt = WordfencePacketBuilder().build(_finding(), _manifest(), _clear())
        self.assertEqual(list(pkt["form_fields"].keys()), [
            "type_of_software", "software_name", "software_slug",
            "affected_versions", "description_of_vulnerability",
            "vulnerability_type", "impact_statement",
            "common_weakness_cwe_type", "authentication_level_required",
            "references_to_affected_code", "references",
            "contributing_researchers", "proof_of_concept", "other_details",
            "video_demonstration", "ai_use_disclosure",
        ])
        self.assertEqual(pkt["form_fields"]["affected_versions"], "<= 1.2.3")
        self.assertEqual(pkt["form_fields"]["authentication_level_required"], "Subscriber")
        self.assertFalse(pkt["packet_ready"])
        self.assertTrue(any("video" in m for m in pkt["missing_fields"]))
        md = WordfencePacketBuilder().render_markdown(pkt)
        self.assertLess(md.index("## Proof of Concept"), md.index(DO_NOT_PASTE_MARKER))
        self.assertIn("### Show environment that it was exploited in", md)

    def test_ready_only_with_lab_poc_video_and_answers(self) -> None:
        pkt = WordfencePacketBuilder().build(
            _finding(), _manifest(), _clear(), local_lab_verified=True,
            poc_type="php", poc_text="[lab-confirmed steps]",
            poc_environment="WP 6.7 / PHP 8.2 / plugin 1.2.3, local lab",
            cve_from_another_cna=False, reported_to_another_vendor=False,
            agreement_accepted=True, video_poc_recorded=True,
        )
        self.assertTrue(pkt["packet_ready"], pkt["missing_fields"])
        self.assertEqual(pkt["missing_fields"], [])

    def test_dropdown_and_url_validation(self) -> None:
        builder = WordfencePacketBuilder()
        with self.assertRaises(PacketValidationError):
            builder.build(_finding(), _manifest(), _clear(), software_type="Plugin")
        with self.assertRaises(PacketValidationError):
            builder.build(_finding(), _manifest(), _clear(), poc_type="curl")
        with self.assertRaises(PacketValidationError):
            builder.build(_finding(), _manifest(), _clear(),
                          references=["not-a-url"])
        # No repo URL -> code refs missing, never a fabricated/local:// URL.
        pkt = builder.build(_finding(), _manifest(repo_url=""), _clear())
        self.assertEqual(pkt["form_fields"]["references_to_affected_code"], [])
        self.assertTrue(any("references_to_affected_code" in m
                            for m in pkt["missing_fields"]))

    def test_unknown_dedupe_never_builds_packet(self) -> None:
        unknown = DedupeEngine(offline=True).run(_finding(), _manifest())
        self.assertEqual(unknown.verdict, DedupeVerdict.UNKNOWN)
        with self.assertRaises(PacketValidationError):
            WordfencePacketBuilder().build(_finding(), _manifest(), unknown)
        with self.assertRaises(PacketValidationError):
            PatchstackPacketBuilder().build(_finding(), _manifest(), unknown)


class TestPatchstackPacketExactFields(unittest.TestCase):
    def test_description_then_four_fields_owasp_and_attachments(self) -> None:
        pkt = PatchstackPacketBuilder().build(
            _finding(), _manifest(), _clear(), variant="npm")
        self.assertTrue(pkt["vulnerability_description"])
        self.assertEqual(list(pkt["fields"].keys()), [
            "demonstrated_security_impact",
            "documented_usage_and_configuration",
            "how_to_reproduce",
            "additional_information",
        ])
        self.assertEqual(pkt["owasp_2021"], "A01:2021 - Broken Access Control")
        self.assertEqual(pkt["evidence_attachments"]["mode"],
                         "one_zip_or_up_to_5_files")
        self.assertFalse(pkt["packet_ready"])
        md = PatchstackPacketBuilder().render_markdown(pkt)
        self.assertLess(md.index("## Vulnerability description"),
                        md.index("## Demonstrated security impact"))
        self.assertLess(md.index("## Additional information"),
                        md.index(DO_NOT_PASTE_MARKER))

    def test_char_limits_and_owasp_dropdown(self) -> None:
        builder = PatchstackPacketBuilder()
        with self.assertRaises(PacketValidationError):
            builder.build(_finding(), _manifest(), _clear(),
                          additional_information="a" * 50_001)
        with self.assertRaises(PacketValidationError):
            builder.build(_finding(), _manifest(), _clear(),
                          owasp_2021="A11:2021 - Nope")
        pkt = builder.build(
            _finding(), _manifest(), _clear(), local_lab_verified=True,
            how_to_reproduce="[complete lab-confirmed steps]",
            documented_usage_and_configuration="[quoted from plugin readme]")
        self.assertTrue(pkt["packet_ready"], pkt["missing_fields"])
        # Without supplied documented usage the packet is honestly not ready:
        # it carries a TODO placeholder, never invented text.
        pkt2 = builder.build(
            _finding(), _manifest(), _clear(), local_lab_verified=True,
            how_to_reproduce="[complete lab-confirmed steps]")
        self.assertFalse(pkt2["packet_ready"], pkt2["missing_fields"])
        self.assertIn("[TODO:", pkt2["fields"]["documented_usage_and_configuration"])


class TestLabPackScaffold(unittest.TestCase):
    def test_generates_dirs_readmes_no_execution_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = scaffold_lab_pack(tmp, _finding(), _manifest(),
                                       programs=("wordfence", "patchstack"))
            self.assertFalse(result.to_dict()["executed"])
            for rel in ("README.md", "CHECKLIST.md", "environment.md",
                        "evidence/README.md", "video/README.md", "notes/README.md"):
                self.assertTrue((result.root / rel).is_file(), rel)
            readme = (result.root / "README.md").read_text()
            self.assertIn("NOT lab-verified", readme)
            self.assertIn("Never test against live sites", readme)
            video = (result.root / "video" / "README.md").read_text()
            self.assertIn("ONLY after a lab CONFIRMED", video)
            # Human evidence placed in the pack survives a re-scaffold.
            (result.root / "README.md").write_text("human notes")
            again = scaffold_lab_pack(tmp, _finding(), _manifest())
            self.assertEqual((result.root / "README.md").read_text(), "human notes")
            self.assertEqual(again.created, ())


def _npm_ok(**overrides) -> NpmCandidate:
    base = dict(
        package="ufo", version="1.6.4", vuln_class="xss",
        in_listed_package_itself=True, supported_stable=True,
        documented_default_usage=True, package_alone_causes_impact=True,
        app_mistake=False, attack_complexity_high=False,
        xss_click_required=False,
    )
    base.update(overrides)
    return NpmCandidate(**base)


class TestNpmLeg(unittest.TestCase):
    def test_exact_110_list_loads_and_validates(self) -> None:
        scope = load_npm_scope()
        self.assertEqual(len(scope.packages), 110)
        self.assertTrue(scope.is_listed("@supabase/supabase-js"))
        self.assertFalse(scope.is_listed("UFO"))  # exact, no case-folding
        for pkg in RULES_PAGE_ONLY_UNVERIFIED:
            self.assertFalse(scope.is_listed(pkg), pkg)
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text('{"package_count": 2, "packages": ["a", "b"]}')
            with self.assertRaises(NpmScopeError):
                load_npm_scope(bad)

    def test_listed_pass_and_unknown_fact_review(self) -> None:
        decision = evaluate_npm_candidate(_npm_ok())
        self.assertEqual((decision.disposition, decision.route),
                         ("PASS", "patchstack-npm"))
        unknown = evaluate_npm_candidate(_npm_ok(documented_default_usage=None))
        self.assertEqual(unknown.disposition, "REVIEW")

    def test_rules_page_only_and_unlisted_out(self) -> None:
        for pkg in ("@auth/core", "@prisma/client", "left-pad"):
            decision = evaluate_npm_candidate(_npm_ok(package=pkg))
            self.assertEqual(decision.disposition, "OUT", pkg)

    def test_class_and_usage_exclusions(self) -> None:
        self.assertEqual(evaluate_npm_candidate(
            _npm_ok(vuln_class="redos")).disposition, "OUT")
        self.assertEqual(evaluate_npm_candidate(
            _npm_ok(xss_click_required=True)).disposition, "OUT")
        self.assertEqual(evaluate_npm_candidate(
            _npm_ok(app_mistake=True)).disposition, "OUT")
        self.assertEqual(evaluate_npm_candidate(
            _npm_ok(attack_complexity_high=True)).disposition, "OUT")
        self.assertEqual(evaluate_npm_candidate(_npm_ok(
            vuln_class="prototype_pollution",
            has_working_exploit=None)).disposition, "REVIEW")
        self.assertEqual(evaluate_npm_candidate(_npm_ok(
            vuln_class="prototype_pollution",
            has_working_exploit=True)).disposition, "PASS")

    def test_supply_chain_leg(self) -> None:
        base = dict(package="some-unlisted-pkg",
                    supply_chain_kind="dependency_confusion")
        self.assertEqual(evaluate_npm_candidate(
            NpmCandidate(**base)).disposition, "REVIEW")  # downloads unknown
        self.assertEqual(evaluate_npm_candidate(
            NpmCandidate(weekly_downloads=99_999, **base)).disposition, "OUT")
        decision = evaluate_npm_candidate(
            NpmCandidate(weekly_downloads=100_000, **base))
        self.assertEqual((decision.disposition, decision.route),
                         ("PASS", "patchstack-npm-supply-chain"))


if __name__ == "__main__":
    unittest.main()
