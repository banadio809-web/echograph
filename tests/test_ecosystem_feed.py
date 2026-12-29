"""Tests for ecosystem_feed.py (OSV/Wordfence/Patchstack/WPScan joins)."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

import pytest

pytestmark = [pytest.mark.plan_04_new]


# ── Version range parsing ───────────────────────────────────────────────

class TestVersionRanges:
    def test_exact_version_match(self):
        from cog4_gates.ecosystem_feed import _version_in_range
        assert _version_in_range("1.2.3", "1.2.3")

    def test_range_ge_lt(self):
        from cog4_gates.ecosystem_feed import _version_in_range
        assert _version_in_range("1.5.0", ">=1.0,<2.0")
        assert not _version_in_range("2.0.0", ">=1.0,<2.0")

    def test_gt_lt(self):
        from cog4_gates.ecosystem_feed import _version_in_range
        assert _version_in_range("1.1.0", ">1.0.0,<2.0.0")

    def test_all(self):
        from cog4_gates.ecosystem_feed import _version_in_range
        assert _version_in_range("99.99.99", "all")

    def test_prerelease(self):
        from cog4_gates.ecosystem_feed import _version_in_range
        assert _version_in_range("1.0.0-beta", ">=1.0.0-alpha,<1.0.1")


# ── OSV parsing ─────────────────────────────────────────────────────────

class TestOSVParsing:
    def test_parse_osv_basic(self):
        from cog4_gates.ecosystem_feed import parse_osv_advisory
        data = {
            "id": "GHSA-1234-5678-9012",
            "summary": "SQL injection in test plugin",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{
                "package": {"name": "test-plugin", "ecosystem": "WordPress"},
                "ranges": [{"events": [
                    {"introduced": "0"},
                    {"fixed": "1.2.3"},
                ]}],
            }],
            "aliases": ["CVE-2024-0001"],
            "published": "2024-01-15T00:00:00Z",
        }
        entry = parse_osv_advisory(data, plugin_slug="test-plugin")
        assert entry is not None
        assert entry.id == "GHSA-1234-5678-9012"
        assert entry.severity is not None
        assert "1.2.3" in entry.patched_versions
        assert entry.cve == "CVE-2024-0001"

    def test_parse_osv_no_id(self):
        from cog4_gates.ecosystem_feed import parse_osv_advisory
        entry = parse_osv_advisory({"summary": "no id"}, plugin_slug="x")
        assert entry is None

    def test_enrich_with_vulnerable_version(self):
        from cog4_gates.ecosystem_feed import enrich_finding, parse_osv_advisory
        entry = parse_osv_advisory({
            "id": "GHSA-TEST",
            "summary": "Test vuln",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{
                "package": {"name": "test-plugin", "ecosystem": "WordPress"},
                "ranges": [{"events": [
                    {"introduced": "0"},
                    {"fixed": "1.2.3"},
                ]}],
            }],
        }, plugin_slug="test-plugin")

        enriched = enrich_finding("cand-1", "test-plugin", "1.1.0", [entry])
        assert enriched.has_known_vuln is True
        assert enriched.max_cvss > 0

    def test_enrich_not_vulnerable(self):
        from cog4_gates.ecosystem_feed import enrich_finding, parse_osv_advisory
        entry = parse_osv_advisory({
            "id": "GHSA-TEST2",
            "summary": "Test vuln 2",
            "affected": [{
                "package": {"name": "test-plugin", "ecosystem": "WordPress"},
                "ranges": [{"events": [
                    {"introduced": "0"},
                    {"fixed": "1.0.0"},
                ]}],
            }],
        }, plugin_slug="test-plugin")

        enriched = enrich_finding("cand-2", "test-plugin", "2.0.0", [entry])
        assert enriched.has_known_vuln is False


# ── Feed loading ─────────────────────────────────────────────────────────

class TestFeedLoading:
    def test_load_json_array(self, tmp_path):
        from cog4_gates.ecosystem_feed import load_feed
        feed = tmp_path / "osv.json"
        feed.write_text(json.dumps([
            {"id": "GHSA-A", "summary": "Test A"},
            {"id": "GHSA-B", "summary": "Test B"},
        ]), encoding="utf-8")
        entries = load_feed(feed, "osv")
        assert len(entries) == 2
        assert entries[0].id == "GHSA-A"
        assert entries[1].id == "GHSA-B"

    def test_load_jsonl(self, tmp_path):
        from cog4_gates.ecosystem_feed import load_feed
        feed = tmp_path / "osv.jsonl"
        feed.write_text('{"id": "GHSA-C"}\n{"id": "GHSA-D"}\n', encoding="utf-8")
        entries = load_feed(feed, "osv")
        assert len(entries) == 2
        assert entries[0].id == "GHSA-C"

    def test_load_missing_file(self, tmp_path):
        from cog4_gates.ecosystem_feed import load_feed
        entries = load_feed(tmp_path / "nonexistent.json", "osv")
        assert entries == []


# ── CLI ──────────────────────────────────────────────────────────────────

class TestCLI:
    def test_cli_load_feed(self, capsys, tmp_path):
        from cog4_gates.ecosystem_feed import main
        feed = tmp_path / "test.json"
        feed.write_text(json.dumps([{"id": "GHSA-X", "summary": "Test"}]), encoding="utf-8")
        ret = main(["--feed", str(feed), "--source", "osv"])
        assert ret == 0
        out = capsys.readouterr().out
        assert "GHSA-X" in out


# ── Feature flag ─────────────────────────────────────────────────────────

class TestFeatureFlags:
    def test_ecosystem_feed_flag(self):
        from cog4_gates.ecosystem_feed import feature_enabled
        old = os.environ.pop("WP_AUDIT_ECOSYSTEM_FEED", None)
        try:
            assert not feature_enabled()
            os.environ["WP_AUDIT_ECOSYSTEM_FEED"] = "1"
            assert feature_enabled()
        finally:
            if old is not None:
                os.environ["WP_AUDIT_ECOSYSTEM_FEED"] = old
            else:
                os.environ.pop("WP_AUDIT_ECOSYSTEM_FEED", None)
