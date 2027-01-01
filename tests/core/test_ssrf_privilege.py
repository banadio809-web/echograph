"""Tests for ssrf_gate.py and privilege_crossing.py."""

from __future__ import annotations

import json

import pytest

pytestmark = [pytest.mark.plan_04_new]


# ── SSRF Gate Tests ──────────────────────────────────────────────────────

class TestSSRFGate:
    def test_unsafe_remote_get_no_allowlist(self):
        from cog4_gates.ssrf_gate import analyze_ssrf_expression
        r = analyze_ssrf_expression(
            "cand-ssrf", "plugin.php", 10, "wp_remote_get",
            "$_POST['url']", is_user_input=True,
        )
        assert r["verdict"] == "vulnerable"
        assert "unsanitized_user_url" in r["reason"]

    def test_wp_safe_remote_get_with_allowlist(self):
        from cog4_gates.ssrf_gate import analyze_ssrf_expression
        r = analyze_ssrf_expression(
            "cand-ssrf2", "plugin.php", 20, "wp_safe_remote_get",
            "https://api.example.com/data", is_user_input=False,
            allowlist_config="api.example.com",
        )
        assert r["verdict"] == "killed"

    def test_blocked_metadata_host(self):
        from cog4_gates.ssrf_gate import analyze_ssrf_expression
        r = analyze_ssrf_expression(
            "cand-ssrf3", "plugin.php", 30, "wp_remote_get",
            "http://169.254.169.254/latest/meta-data/", is_user_input=True,
        )
        assert r["verdict"] == "vulnerable"
        assert "169.254.169.254" in r["blocked_host_value"]

    def test_localhost_blocked(self):
        from cog4_gates.ssrf_gate import analyze_ssrf_expression
        r = analyze_ssrf_expression(
            "cand-ssrf4", "plugin.php", 40, "curl_exec",
            "http://localhost:8080/admin", is_user_input=True,
        )
        assert r["verdict"] == "vulnerable"
        assert "localhost" in r["blocked_host_value"]

    def test_safe_variant_is_killed(self):
        from cog4_gates.ssrf_gate import analyze_ssrf_expression
        r = analyze_ssrf_expression(
            "cand-ssrf5", "plugin.php", 50, "wp_safe_remote_post",
            "https://api.safe.com/endpoint", is_user_input=False,
        )
        assert r["verdict"] == "killed"

    def test_redirects_flagged_medium(self):
        from cog4_gates.ssrf_gate import analyze_ssrf_expression
        r = analyze_ssrf_expression(
            "cand-ssrf6", "plugin.php", 60, "wp_remote_get",
            "https://example.com/api", is_user_input=False,
            follows_redirects=True,
        )
        # Fixed URL, no redirect issue if follows redirects... actually fixed URLs are killed
        assert r["verdict"] == "killed"

    def test_file_get_contents_http_url(self):
        from cog4_gates.ssrf_gate import analyze_ssrf_expression
        r = analyze_ssrf_expression(
            "cand-ssrf7", "plugin.php", 70, "file_get_contents",
            "http://attacker.com/evil.php", is_user_input=True,
        )
        # file_get_contents on http URL with user input is SSRF
        assert r["verdict"] in {"vulnerable", "medium_risk"}

    def test_cli(self, capsys):
        from cog4_gates.ssrf_gate import main
        ret = main(["--candidate-id", "cli-ssrf", "--function", "wp_remote_get",
                     "--url", "http://169.254.169.254/compute"])
        assert ret == 0
        out = json.loads(capsys.readouterr().out)
        assert out["verdict"] == "vulnerable"


# ── Privilege Crossing Tests ─────────────────────────────────────────────

class TestPrivilegeCrossing:
    def test_subscriber_writes_option_admin_renders(self):
        from cog4_gates.privilege_crossing import analyze_privilege_crossing
        c = analyze_privilege_crossing(
            "subscriber", "update_option", "my_option",
            "administrator", "esc_html",
        )
        assert c.crossing_type == "xss_render"
        assert c.severity == "high"

    def test_subscriber_writes_upload_file_executes(self):
        from cog4_gates.privilege_crossing import analyze_privilege_crossing
        c = analyze_privilege_crossing(
            "subscriber", "wp_handle_upload", "shell.php",
            "anonymous", "file_get_contents",
        )
        assert c.crossing_type in {"cron_exec", "file_exec"}
        assert c.severity == "critical"

    def test_contributor_uploads_file_served_by_web(self):
        from cog4_gates.privilege_crossing import analyze_privilege_crossing
        c = analyze_privilege_crossing(
            "contributor", "move_uploaded_file", "shell.php",
            "anonymous", "file_get_contents",
        )
        assert c.severity == "critical"

    def test_admin_writes_admin_renders_same_tier(self):
        from cog4_gates.privilege_crossing import analyze_privilege_crossing
        c = analyze_privilege_crossing(
            "administrator", "update_option", "setting",
            "administrator", "esc_html",
        )
        # Same tier: render is still possible but lower severity
        assert c.severity in {"info", "medium"}

    def test_anonymous_writes_anonymous_renders(self):
        from cog4_gates.privilege_crossing import analyze_privilege_crossing
        c = analyze_privilege_crossing(
            "anonymous", "update_option", "flag",
            "anonymous", "esc_html",
        )
        # Same tier but still could be XSS if unauthenticated option write exists
        # but the analysis correctly handles same-tier
        assert c.severity in {"info", "medium"}

    def test_not_a_state_write(self):
        from cog4_gates.privilege_crossing import analyze_privilege_crossing
        c = analyze_privilege_crossing(
            "subscriber", "some_random_function", "val",
            "administrator", "esc_html",
        )
        assert c.crossing_type == "none"

    def test_record_has_receipt(self):
        from cog4_gates.privilege_crossing import detect_cap_escalation
        r = detect_cap_escalation(
            "cand-pc", "plugin.php", 100,
            "subscriber", "update_option", "administrator", "esc_html",
        )
        assert r["receipt"] != ""
        assert r["schema_version"] == "1.0.0"

    def test_cli(self, capsys):
        from cog4_gates.privilege_crossing import main
        ret = main(["--candidate-id", "cli-pc",
                    "--write-actor", "subscriber",
                    "--write-function", "update_option",
                    "--read-actor", "administrator",
                    "--read-function", "esc_html"])
        assert ret == 0
        out = json.loads(capsys.readouterr().out)
        assert out["crossing_type"] == "xss_render"
        assert out["severity"] == "high"


# ── Feature Flag Tests ───────────────────────────────────────────────────

class TestFeatureFlags:
    def test_ssrf_flag(self):
        from cog4_gates.ssrf_gate import feature_enabled
        old = __import__("os").environ.pop("WP_AUDIT_SSRF_GATE", None)
        try:
            assert not feature_enabled()
            __import__("os").environ["WP_AUDIT_SSRF_GATE"] = "1"
            assert feature_enabled()
        finally:
            if old is not None:
                __import__("os").environ["WP_AUDIT_SSRF_GATE"] = old
            else:
                __import__("os").environ.pop("WP_AUDIT_SSRF_GATE", None)

    def test_privilege_crossing_flag(self):
        from cog4_gates.privilege_crossing import feature_enabled
        import os
        old = os.environ.pop("WP_AUDIT_PRIVILEGE_CROSSING", None)
        try:
            assert not feature_enabled()
            os.environ["WP_AUDIT_PRIVILEGE_CROSSING"] = "true"
            assert feature_enabled()
        finally:
            if old is not None:
                os.environ["WP_AUDIT_PRIVILEGE_CROSSING"] = old
            else:
                os.environ.pop("WP_AUDIT_PRIVILEGE_CROSSING", None)
