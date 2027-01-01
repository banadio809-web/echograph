"""Comprehensive unit and CLI tests for Cog 2 Stage 0 Eligibility & Scope Routing Engine."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

from cog2_eligibility import (
    evaluate_finding,
    evaluate_plugin,
    load_policy_bundle,
    validate_decision_dict,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY_DIR = REPO_ROOT / "policies"


def _make_manifest(
    slug: str = "acme-plugin",
    version: str = "1.2.3",
    active_installs: int = 50000,
    last_updated: str = "2026-11-01",
    is_wp_org_listed: bool = True,
) -> dict:
    return {
        "slug": slug,
        "version": version,
        "active_installs": active_installs,
        "last_updated": last_updated,
        "is_wp_org_listed": is_wp_org_listed,
    }


def _make_finding(
    vuln_class: str = "sqli",
    attacker_role: str = "unauth",
    cvss: float = 9.8,
    attack_complexity: str = "L",
    near_default: bool = True,
) -> dict:
    return {
        "vuln_class": vuln_class,
        "attacker_role": attacker_role,
        "cvss": cvss,
        "attack_complexity": attack_complexity,
        "near_default": near_default,
    }


class TestCog2Engine(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.policy_dir = self.tmp_dir / "policies"
        shutil.copytree(DEFAULT_POLICY_DIR, self.policy_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_mvdp_cache(self, updated_at: str, slugs: list[str]) -> Path:
        path = self.policy_dir / "mvdp-index.json"
        path.write_text(
            json.dumps({"updated_at": updated_at, "slugs": slugs}),
            encoding="utf-8",
        )
        return path

    def test_wordfence_slowdown_window(self) -> None:
        as_of = date(2026, 12, 19)
        bundle = load_policy_bundle(self.policy_dir, as_of=as_of)
        self.assertEqual(bundle.wordfence_window_name, "wordfence-slowdown")

        # SQLi is Common/Dangerous, NOT High Threat: slow-down excludes it,
        # routes to Patchstack Standard at >=1,000 installs (2026-12-19 fix).
        manifest_ok = _make_manifest(active_installs=1500)
        dec_sqli = evaluate_finding(
            manifest_ok, _make_finding("sqli", "unauth", cvss=9.8), bundle
        )
        self.assertEqual(dec_sqli.decision, "ROUTE_PATCHSTACK")
        # True High Threat >= 1,000 passes Wordfence slow-down.
        dec_rce = evaluate_finding(
            manifest_ok, _make_finding("rce", "unauth", cvss=9.8), bundle
        )
        self.assertEqual(dec_rce.decision, "ROUTE_WORDFENCE")
        self.assertEqual(dec_sqli.install_risk_flag, "INSTALL-ELIGIBILITY-RISK")

        # Stored XSS excluded from Wordfence slow-down routes to Patchstack Standard.
        dec_xss = evaluate_finding(
            manifest_ok,
            _make_finding("stored_xss", "subscriber", cvss=6.4),
            bundle,
        )
        self.assertEqual(dec_xss.decision, "ROUTE_PATCHSTACK")

        # < 1,000 installs with CVSS < 8.5 parks outside mVDP.
        manifest_small = _make_manifest(active_installs=500)
        dec_park = evaluate_finding(
            manifest_small,
            _make_finding("sqli", "unauth", cvss=7.5),
            bundle,
        )
        self.assertEqual(dec_park.decision, "PARK")

        # < 1,000 installs (100-999) with CVSS >= 8.5 routes to Patchstack Standard.
        dec_ps_cvss = evaluate_finding(
            manifest_small,
            _make_finding("sqli", "unauth", cvss=8.8),
            bundle,
        )
        self.assertEqual(dec_ps_cvss.decision, "ROUTE_PATCHSTACK")

    def test_wordfence_normal_window(self) -> None:
        as_of = date(2027, 1, 20)
        bundle = load_policy_bundle(self.policy_dir, as_of=as_of)
        self.assertEqual(bundle.wordfence_window_name, "wordfence-normal")

        # High Threat 25+ WP.org listed passes Wordfence normal.
        manifest_tiny = _make_manifest(
            active_installs=30, is_wp_org_listed=True
        )
        dec_ht = evaluate_finding(
            manifest_tiny, _make_finding("rce", "unauth", cvss=9.8), bundle
        )
        self.assertEqual(dec_ht.decision, "ROUTE_WORDFENCE")

        # Stored XSS 500+ passes Wordfence normal.
        manifest_500 = _make_manifest(
            active_installs=500, is_wp_org_listed=True
        )
        dec_xss = evaluate_finding(
            manifest_500,
            _make_finding("stored_xss", "subscriber", cvss=6.4),
            bundle,
        )
        self.assertEqual(dec_xss.decision, "ROUTE_WORDFENCE")

    def test_install_eligibility_risk_flag(self) -> None:
        as_of = date(2027, 1, 20)
        bundle = load_policy_bundle(self.policy_dir, as_of=as_of)
        manifest = _make_manifest(
            slug="wp-post-author", active_installs=10000
        )
        dec = evaluate_plugin(manifest, bundle)
        self.assertEqual(dec.decision, "AUDIT")
        self.assertEqual(dec.install_risk_flag, "INSTALL-ELIGIBILITY-RISK")
        self.assertTrue(
            any("wp-post-author" in r for r in dec.reasons),
            f"Expected wp-post-author note in reasons: {dec.reasons}",
        )

    def test_own_bounty_routing(self) -> None:
        bundle = load_policy_bundle(self.policy_dir, as_of=date(2026, 12, 19))
        manifest = _make_manifest(
            slug="kadence-blocks", active_installs=400000
        )
        dec_a = evaluate_plugin(manifest, bundle)
        self.assertEqual(dec_a.decision, "ROUTE_OWN_PROGRAM")
        dec_b = evaluate_finding(
            manifest, _make_finding("sqli", "unauth"), bundle
        )
        self.assertEqual(dec_b.decision, "ROUTE_OWN_PROGRAM")

    def test_automattic_routing(self) -> None:
        bundle = load_policy_bundle(self.policy_dir, as_of=date(2026, 12, 19))
        for slug in ("jetpack", "woocommerce-extra", "akismet"):
            manifest = _make_manifest(slug=slug, active_installs=5000000)
            dec = evaluate_plugin(manifest, bundle)
            self.assertEqual(dec.decision, "ROUTE_HACKERONE")

    def test_fail_closed_mvdp_cache(self) -> None:
        as_of = date(2026, 12, 19)
        manifest = _make_manifest(
            slug="sample-mvdp-plugin", active_installs=200
        )
        finding = _make_finding("stored_xss", "contributor", cvss=6.4)

        # Missing cache (live index ships in policies/ since 2026-12-19).
        (self.policy_dir / "mvdp-index.json").unlink(missing_ok=True)
        bundle_missing = load_policy_bundle(self.policy_dir, as_of=as_of)
        dec_missing = evaluate_finding(manifest, finding, bundle_missing)
        self.assertEqual(dec_missing.mvdp_status, "MISSING")
        # Unknown routing evidence -> REVIEW, never default PARK.
        self.assertEqual(dec_missing.decision, "REVIEW")
        self.assertTrue(any("FAIL_CLOSED" in r for r in dec_missing.reasons))

        # Corrupt cache.
        cache_path = self.policy_dir / "mvdp-index.json"
        cache_path.write_text("{not valid json", encoding="utf-8")
        bundle_corrupt = load_policy_bundle(self.policy_dir, as_of=as_of)
        dec_corrupt = evaluate_finding(manifest, finding, bundle_corrupt)
        self.assertEqual(dec_corrupt.mvdp_status, "CORRUPT")
        self.assertEqual(dec_corrupt.decision, "REVIEW")

        # Stale cache (> 7 days old).
        self._write_mvdp_cache(
            "2026-12-01T00:00:00Z", ["sample-mvdp-plugin"]
        )
        bundle_stale = load_policy_bundle(self.policy_dir, as_of=as_of)
        dec_stale = evaluate_finding(manifest, finding, bundle_stale)
        self.assertEqual(dec_stale.mvdp_status, "STALE_LISTED")
        self.assertTrue(any("MVDP_CACHE_STALE" in r for r in dec_stale.reasons))
        self.assertEqual(dec_stale.decision, "REVIEW")

    def test_valid_mvdp_contributor_and_rejected_class(self) -> None:
        as_of = date(2026, 12, 19)
        self._write_mvdp_cache(
            "2026-12-18T00:00:00Z", ["sample-mvdp-plugin"]
        )
        bundle = load_policy_bundle(self.policy_dir, as_of=as_of)
        manifest = _make_manifest(
            slug="sample-mvdp-plugin", active_installs=10
        )

        # Valid mVDP Contributor stored XSS routes to Patchstack with 0.75x XP note.
        dec_ok = evaluate_finding(
            manifest,
            _make_finding(
                "stored_xss",
                "contributor",
                cvss=5.4,
                attack_complexity="H",
                near_default=False,
            ),
            bundle,
        )
        self.assertEqual(dec_ok.decision, "ROUTE_PATCHSTACK")
        self.assertEqual(dec_ok.mvdp_status, "LISTED")
        self.assertTrue(any("0.75x XP" in r for r in dec_ok.reasons))

        # mVDP cache-clearing still parks.
        dec_rej = evaluate_finding(
            manifest,
            _make_finding("cache_clearing", "contributor", cvss=4.3),
            bundle,
        )
        self.assertEqual(dec_rej.decision, "PARK")

    def test_pr_high_hard_park(self) -> None:
        self._write_mvdp_cache("2026-12-18T00:00:00Z", ["mvdp-slug"])
        bundle = load_policy_bundle(self.policy_dir, as_of=date(2026, 12, 19))
        manifest = _make_manifest(slug="mvdp-slug", active_installs=100000)

        for role in (
            "author",
            "editor",
            "shop_manager",
            "administrator",
            "unfiltered_html",
        ):
            dec = evaluate_finding(
                manifest, _make_finding("sqli", role, cvss=9.0), bundle
            )
            self.assertEqual(dec.decision, "PARK", f"Role {role} must park")
            self.assertEqual(dec.max_attacker_role, "NONE")

    def test_rejected_classes(self) -> None:
        bundle = load_policy_bundle(self.policy_dir, as_of=date(2027, 1, 20))
        manifest = _make_manifest(active_installs=100000)
        for cls in (
            "open_redirect",
            "business_logic_pricing",
            "svg_upload_xss",
            "admin_notice_dismissal",
            "csv_injection",
            "standalone_missing_auth",
            "blind_ssrf",
            "click_required_xss",
            "minor_subscriber_write",
        ):
            dec = evaluate_finding(
                manifest, _make_finding(cls, "unauth", cvss=7.5), bundle
            )
            self.assertEqual(dec.decision, "PARK", f"Class {cls} must park")

    def test_cli_end_to_end_phase_a_and_b(self) -> None:
        manifest_path = self.tmp_dir / "workspace_manifest.json"
        finding_path = self.tmp_dir / "finding.json"
        out_a = self.tmp_dir / "decision_a.json"
        out_b = self.tmp_dir / "decision_b.json"

        manifest_path.write_text(
            json.dumps(_make_manifest(slug="acme-forms", active_installs=2500)),
            encoding="utf-8",
        )
        finding_path.write_text(
            json.dumps(_make_finding("rce", "unauth", cvss=9.8)),
            encoding="utf-8",
        )

        # Phase A
        res_a = subprocess.run(
            [
                sys.executable,
                "-m",
                "cog2_eligibility",
                "--manifest",
                str(manifest_path),
                "--policy-dir",
                str(self.policy_dir),
                "--out",
                str(out_a),
                "--as-of",
                "2026-12-19",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_a.returncode, 0, res_a.stderr)
        data_a = json.loads(out_a.read_text(encoding="utf-8"))
        validate_decision_dict(data_a)
        self.assertEqual(data_a["phase"], "PHASE_A")
        self.assertEqual(data_a["decision"], "AUDIT")

        # Phase B
        res_b = subprocess.run(
            [
                sys.executable,
                "-m",
                "cog2_eligibility",
                "--manifest",
                str(manifest_path),
                "--finding",
                str(finding_path),
                "--policy-dir",
                str(self.policy_dir),
                "--out",
                str(out_b),
                "--as-of",
                "2026-12-19",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_b.returncode, 0, res_b.stderr)
        data_b = json.loads(out_b.read_text(encoding="utf-8"))
        validate_decision_dict(data_b)
        self.assertEqual(data_b["phase"], "PHASE_B")
        self.assertEqual(data_b["decision"], "ROUTE_WORDFENCE")


if __name__ == "__main__":
    unittest.main()
