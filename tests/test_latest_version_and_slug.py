"""Regression tests: package-directory slug extension + latest-version checker."""

from __future__ import annotations

from pathlib import Path

import pytest

from cog1_intake.canonicalizer import compare_versions, resolve_canonical_plugin
from cog1_intake.pipeline import check_latest_version, run_intake, IntakeRequest
from cog1_intake.manifest import build_manifest, validate_manifest
from cog6_export.dedupe import OSVAdvisoryConnector
from cog6_export.models import SurvivorFinding, WorkspaceManifest


def _plugin(root: Path, *, slug_dir: str, text_domain: str, version: str = "6.7.6") -> None:
    d = root / slug_dir
    d.mkdir(parents=True)
    (d / "main.php").write_text(
        "<?php\n/*\n"
        "Plugin Name: Get a Quote Button for WooCommerce\n"
        f"Version: {version}\n"
        f"Text Domain: {text_domain}\n"
        "*/\n",
        encoding="utf-8",
    )


def test_directory_extension_overrides_short_text_domain(tmp_path: Path) -> None:
    root = tmp_path / "extract"
    root.mkdir()
    _plugin(root, slug_dir="get-a-quote-button-for-woocommerce", text_domain="get-a-quote-button")
    slug, _c, warnings = resolve_canonical_plugin(root)
    assert slug == "get-a-quote-button-for-woocommerce"
    assert any("package directory" in w for w in warnings)


def test_renamed_root_does_not_override_unrelated_text_domain(tmp_path: Path) -> None:
    root = tmp_path / "repo-main"
    root.mkdir()
    _plugin(root, slug_dir=".", text_domain="my-plugin") if False else None
    (root / "my-plugin.php").write_text(
        "<?php\n/*\nPlugin Name: My Plugin\nVersion: 3.0.0\nText Domain: my-plugin\n*/\n",
        encoding="utf-8",
    )
    slug, _c, _w = resolve_canonical_plugin(root)
    assert slug == "my-plugin"


def test_compare_versions_numeric() -> None:
    assert compare_versions("1.4", "1.4.0") == 0
    assert compare_versions("1.9", "1.10") == -1
    assert compare_versions("2.0", "1.9.9") == 1
    assert compare_versions("1.0-beta", "1.0") is None


def test_latest_version_current_outdated_ahead_unknown() -> None:
    cur = check_latest_version("p", "1.2.0", override_version="1.2")
    assert cur["status"] == "current" and cur["source"] == "metadata_override"
    old = check_latest_version("p", "1.0.0", override_version="1.2.0")
    assert old["status"] == "outdated"
    ahead = check_latest_version("p", "2.0.0", override_version="1.2.0")
    assert ahead["status"] == "ahead"
    def boom(slug, timeout):
        raise RuntimeError("down")
    unk = check_latest_version("p", "1.0.0", fetcher=boom)
    assert unk["status"] == "unknown" and "lookup_failed" in unk["reason"]
    none = check_latest_version("p", "1.0.0", fetcher=lambda s, t: None)
    assert none["status"] == "unknown" and none["reason"] == "not_found_on_wp_org"


def test_manifest_carries_latest_check_and_validates() -> None:
    m = build_manifest(
        slug="demo", version="1.0.0", zip_sha256=None, main_plugin_file="demo.php",
        plugin_name="Demo", active_installs_live=None, last_updated=None, wp_org_listed=False,
        workspace_path="/tmp/ws", included_php_files=[], excluded_paths=[], vendor_hashes=[],
        warnings=[],
        latest_version_check={"status": "outdated", "reason": "scanned_version_older_than_latest", "scanned_version": "1.0.0", "latest_version": "1.2.0", "source": "wp_org", "checked_at": "2026-12-29T00:00:00Z"},
    )
    validate_manifest(m)
    assert m["latest_version_check"]["status"] == "outdated"


def test_intake_records_outdated_warning(tmp_path: Path) -> None:
    src = tmp_path / "get-a-quote-button-for-woocommerce"
    src.mkdir()
    (src / "main.php").write_text(
        "<?php\n/*\nPlugin Name: Get a Quote Button for WooCommerce\nVersion: 6.7.6\nText Domain: get-a-quote-button\n*/\n",
        encoding="utf-8",
    )
    res = run_intake(IntakeRequest(out_dir=tmp_path / "out", source_dir=src, offline=True, latest_version_override="7.0.0"))
    assert res.slug == "get-a-quote-button-for-woocommerce"
    assert res.latest_version_check["status"] == "outdated"
    assert any("outdated" in w for w in res.manifest["warnings"])


def test_intake_offline_unknown_without_override(tmp_path: Path) -> None:
    src = tmp_path / "demo"
    src.mkdir()
    (src / "demo.php").write_text("<?php\n/*\nPlugin Name: Demo\nVersion: 1.0.0\nText Domain: demo\n*/\n", encoding="utf-8")
    res = run_intake(IntakeRequest(out_dir=tmp_path / "out2", source_dir=src, offline=True))
    assert res.latest_version_check["status"] == "unknown"
    assert res.latest_version_check["reason"] == "offline_not_checked"


def _finding(slug: str = "get-a-quote-button") -> SurvivorFinding:
    return SurvivorFinding(finding_id="f1", plugin_slug=slug, version="6.7.6", file_path="main.php", line_start=1, line_end=2, sink_type="update_option", missing_control="missing_capability_check", auth_context="Subscriber", cwe_candidate="CWE-862", code_slice="update_option($k,$v);", keywords=("update_option",))


def _manifest() -> WorkspaceManifest:
    return WorkspaceManifest(workspace_id="ws1", archive_sha256="a"*64, repo_url="", wp_target_version="6.7", vcs_ref="", file_index=("main.php",))


def test_osv_longer_slug_is_not_a_prefix_mention() -> None:
    entries = [{"id": "CVE-2024-11034", "summary": "Quote <= 1.4", "affected": [{"package": {"name": "get-a-quote-button-for-woocommerce", "ecosystem": "WordPress:Plugin"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "1.4"}]}]}]}]
    # Short slug finding: longer package must NOT be flagged as mentioning it.
    resp = OSVAdvisoryConnector(offline=True, fixtures=entries).check(_finding(), _manifest())
    assert "mentions the plugin slug" not in resp.gap_note
    assert resp.matches == ()
    # Exact slug + unaffected version: no match, no uncertainty.
    resp2 = OSVAdvisoryConnector(offline=True, fixtures=entries).check(_finding("get-a-quote-button-for-woocommerce"), _manifest())
    assert resp2.status == "ok" and resp2.matches == ()
    # Exact slug + affected version: public issue match.
    f = _finding("get-a-quote-button-for-woocommerce")
    from dataclasses import replace
    f = replace(f, version="1.4")
    resp3 = OSVAdvisoryConnector(offline=True, fixtures=entries).check(f, _manifest())
    assert resp3.matches and resp3.matches[0].applicability == "affected"
