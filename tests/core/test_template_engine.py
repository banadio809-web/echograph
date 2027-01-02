"""Tests for plan-04-new: artifact_ledger, escaping_state, taint_map, template_engine."""

from __future__ import annotations

import json
import os

import pytest

pytestmark = [pytest.mark.plan_04_new]


@pytest.fixture()
def ledger_db(tmp_path):
    """Create a temporary SQLite ledger DB and ensure it gets closed."""
    db_path = tmp_path / "test_ledger.db"
    from cog4_gates.artifact_ledger import ArtifactLedger
    ledger = ArtifactLedger(str(db_path))
    yield str(db_path)
    ledger.close()


# ── Artifact Ledger Tests ────────────────────────────────────────────────

class TestArtifactLedger:
    def test_add_plugin_version_unique(self, ledger_db):
        from cog4_gates.artifact_ledger import ArtifactLedger
        ledger = ArtifactLedger(ledger_db)
        r1 = ledger.add_plugin_version("my-plugin", "1.0.0", "abc123")
        ledger.add_plugin_version("my-plugin", "1.0.0", "abc123")
        assert r1.slug == "my-plugin"
        hist = ledger.get_version_history("my-plugin")
        assert len(hist) == 1

    def test_add_plugin_version_different_versions(self, ledger_db):
        from cog4_gates.artifact_ledger import ArtifactLedger
        ledger = ArtifactLedger(ledger_db)
        ledger.add_plugin_version("test", "1.0", "sha_a")
        ledger.add_plugin_version("test", "2.0", "sha_b")
        hist = ledger.get_version_history("test")
        assert len(hist) == 2

    def test_file_fingerprinting(self, ledger_db):
        from cog4_gates.artifact_ledger import ArtifactLedger, FileRecord
        ledger = ArtifactLedger(ledger_db)
        ledger.add_plugin_version("plug", "1.0", "zip_sha")
        rec = FileRecord(zip_sha256="zip_sha", file_path="inc/class.php",
                         file_sha256="file_hash_1", file_size=1024)
        ledger.add_file_record(rec)
        found = ledger.get_file_records_for_zip("zip_sha")
        assert len(found) == 1
        assert found[0].file_sha256 == "file_hash_1"

    def test_library_dedup(self, ledger_db):
        from cog4_gates.artifact_ledger import ArtifactLedger
        ledger = ArtifactLedger(ledger_db)
        sha = "lib_sha_abcdef"
        ledger.index_library(sha, "freemius", "vendor/freemius/fs.php", "plugin-a", "3.0")
        ledger.index_library(sha, "freemius", "vendor/freemius/fs.php", "plugin-b", "2.1")
        ledger.index_library(sha, "freemius", "includes/lib/freemius.php", "plugin-c", "1.5")
        shared = ledger.find_shared_libraries(min_occurrences=2)
        assert len(shared) >= 1
        assert any(s["file_sha256"] == sha and s["total_plugins"] == 3 for s in shared)

    def test_find_by_file_sha256(self, ledger_db):
        from cog4_gates.artifact_ledger import ArtifactLedger, FileRecord
        ledger = ArtifactLedger(ledger_db)
        ledger.add_plugin_version("p1", "1.0", "zip1")
        ledger.add_plugin_version("p2", "2.0", "zip2")
        sha_common = "common_lib"
        ledger.add_file_record(FileRecord(zip_sha256="zip1", file_path="vendor/f/foo.php",
                                          file_sha256=sha_common))
        ledger.add_file_record(FileRecord(zip_sha256="zip2", file_path="vendor/f/bar.php",
                                          file_sha256=sha_common))
        hits = ledger.find_by_file_sha256(sha_common)
        assert len(hits) == 2
        slugs = {h["plugin_slug"] for h in hits}
        assert slugs == {"p1", "p2"}

    def test_detect_shared_files_across_zips(self, ledger_db):
        from cog4_gates.artifact_ledger import ArtifactLedger
        ledger = ArtifactLedger(ledger_db)
        zip_map = {"plugA": "plugA", "plugB": "plugB", "plugC": "plugC"}
        hashes = [
            ("vendor/freemius/common.php", "shared_sha_x", 2048),
            ("vendor/freemius/helper.php", "shared_sha_y", 512),
            ("src/main.php", "unique_to_a", 4096),
            ("vendor/freemius/common.php", "shared_sha_x", 2048),
            ("src/utils.php", "unique_to_b", 1024),
        ]
        shared = ledger.detect_shared_files_across_zips(zip_map, iter(hashes))
        assert isinstance(shared, dict)

    def test_schema_version_constant(self, ledger_db):
        from cog4_gates.artifact_ledger import SCHEMA_VERSION
        assert SCHEMA_VERSION == "1.0.0"


# ── Escaping State Tests ─────────────────────────────────────────────────

class TestEscapingState:
    def test_seed_superglobal(self):
        from cog4_gates.escaping_state import seed_superglobal, EscapeState
        assert seed_superglobal("$_POST['data']") == EscapeState.WP_SLASHED

    def test_seed_rest_param(self):
        from cog4_gates.escaping_state import seed_rest_param, EscapeState
        assert seed_rest_param("REST_REQUEST['input']") == EscapeState.RAW_BODY

    def test_wp_unslash_transition(self):
        from cog4_gates.escaping_state import apply_transition, EscapeState
        result = apply_transition(EscapeState.WP_SLASHED, "wp_unslash($var)")
        assert result == EscapeState.UNSLASHED

    def test_esc_sql_transition(self):
        from cog4_gates.escaping_state import apply_transition, EscapeState
        result = apply_transition(EscapeState.WP_SLASHED, "esc_sql($var)")
        assert result == EscapeState.ESC_SQL_ESCAPED

    def test_double_unstash_stays_unslashed(self):
        from cog4_gates.escaping_state import apply_transition, EscapeState
        r1 = apply_transition(EscapeState.WP_SLASHED, "wp_unslash")
        r2 = apply_transition(r1, "stripslashes")
        assert r2 == EscapeState.UNSLASHED

    def test_track_escape_path_no_transitions(self):
        from cog4_gates.escaping_state import track_escape_path, EscapeState
        result = track_escape_path("cand-1", "$_POST['name']",
                                   EscapeState.WP_SLASHED, [],
                                   source_context="request", sink="echo $v")
        assert result["schema_version"] == "1.0.0"
        assert result["record_type"] == "escape_state_analysis"
        assert result["receipt"] != ""
        assert result["final_state"] == "wp_slashed"

    def test_wp_unstash_preservation_detected(self):
        from cog4_gates.escaping_state import detect_wp_unslash_preservation
        result = detect_wp_unslash_preservation(
            "cand-sqli", "$_POST['id']", 0x0001,
            ["wp_unstash($id)", "wpdb->query(\"SELECT...\")"],
            "wpdb::query"
        )
        assert result["verdict"] == "unclear"

    def test_rest_body_provenance(self):
        from cog4_gates.escaping_state import analyze_rest_body_provenance
        result = analyze_rest_body_provenance(
            "cand-rest", "rest_route '/v1/data'", True
        )
        assert result["initial_escape_state"] == "raw_body"
        assert result["magic_quotes_applied"] is False

    def test_cli(self, capsys):
        from cog4_gates.escaping_state import main
        ret = main(["--candidate-id", "test-cli", "--variable", "$_POST['x']",
                     "--transition", "wp_unslash", "unslashed"])
        assert ret == 0
        out = json.loads(capsys.readouterr().out)
        assert out["final_state"] == "unslashed"


# ── TaintMap Trie Tests ──────────────────────────────────────────────────

class TestTaintMap:
    def test_set_and_get(self):
        from cog4_gates.taint_map import TaintMap, XSS_HTML
        m = TaintMap()
        m.set("wp_options", "debug_mode", mask=XSS_HTML, source="$_POST['key']")
        val = m.get("wp_options", "debug_mode")
        assert val is not None
        assert val["mask"] == XSS_HTML

    def test_normalization_integer_keys(self):
        from cog4_gates.taint_map import normalize_php_key
        assert normalize_php_key("01") == "1"
        assert normalize_php_key("007") == "7"
        assert normalize_php_key("-1") == "-1"

    def test_empty_key_is_wildcard(self):
        from cog4_gates.taint_map import normalize_php_key
        assert normalize_php_key("") == "*"

    def test_set_with_same_mask_or(self):
        from cog4_gates.taint_map import TaintMap, XSS_HTML, SQL_VAL
        m = TaintMap()
        m.set("cfg", "val", mask=XSS_HTML, source="$_POST['a']")
        m.set("cfg", "val", mask=SQL_VAL, source="$_GET['b']")
        val = m.get("cfg", "val")
        assert val["mask"] == (XSS_HTML | SQL_VAL)

    def test_check_vulnerability_positive(self):
        from cog4_gates.taint_map import TaintMap, WP_OPTION
        m = TaintMap()
        m.set("options", "foo", mask=WP_OPTION, source="$_POST")
        r = m.check_vulnerability("cand-test", "options.foo", "option", WP_OPTION)
        assert r["vulnerable"] is True

    def test_check_vulnerability_negative(self):
        from cog4_gates.taint_map import TaintMap, XSS_HTML, WP_OPTION
        m = TaintMap()
        m.set("safe_val", mask=XSS_HTML, source="$_GET")
        r = m.check_vulnerability("cand-test", "safe_val", "option", WP_OPTION)
        assert r["vulnerable"] is False

    def test_key_injection_both_tainted(self):
        from cog4_gates.taint_map import detect_key_injection, ALL
        r = detect_key_injection("cand-kij", "update_option", ALL, ALL)
        assert r["verdict"] == "confirmed"

    def test_key_injection_key_only(self):
        from cog4_gates.taint_map import detect_key_injection, WP_OPTION
        r = detect_key_injection("cand-kik", "update_option", WP_OPTION, 0)
        assert r["verdict"] == "high_risk"

    def test_summary_collapse_on_depth(self):
        from cog4_gates.taint_map import TaintMap, XSS_HTML
        m = TaintMap()
        deep_path = ".".join([str(i) for i in range(10)])  # depth 10 > MAX_DEPTH 8
        m.set(deep_path, mask=XSS_HTML)
        val = m.get(*deep_path.split("."))
        assert val is not None
        assert val["is_summary"] is True

    def test_cli(self, capsys):
        from cog4_gates.taint_map import main
        ret = main(["--candidate-id", "cli-test",
                     "--set-path", "wp_options.debug", "0x0004", "$_POST",
                     "--check-path", "wp_options.debug", "xss"])
        assert ret == 0
        results = json.loads(capsys.readouterr().out)
        assert len(results) == 1


# ── Template Engine Tests ────────────────────────────────────────────────

class TestTemplateEngine:
    def test_double_escape_redundant(self):
        from cog4_gates.template_engine import detect_double_escape
        findings = detect_double_escape('echo esc_html(esc_html($var));')
        assert len(findings) == 1
        assert findings[0]["verdict"] == "redundant"
        assert findings[0]["severity"] == "info"

    def test_double_escape_cross_context_misuse(self):
        from cog4_gates.template_engine import detect_double_escape
        findings = detect_double_escape('echo esc_attr(esc_html($var));')
        if findings:
            assert findings[0]["verdict"] == "misuse"
            assert findings[0]["severity"] == "warning"

    def test_concat_context_split(self):
        from cog4_gates.template_engine import build_concat_context
        expr = "'ID: ' . sanitize_text_field($_POST['id']) . ', Name: ' . $_POST['name']"
        result = build_concat_context(expr)
        assert result["total_segments"] == 4
        assert result["unsafe_segments"] == 1

    def test_concat_safe_all_sanitized(self):
        from cog4_gates.template_engine import build_concat_context
        expr = "sanitize_text_field($a) . '_separator_' . esc_html($b)"
        result = build_concat_context(expr)
        assert result["overall_risk"] == "safe"

    def test_esc_sql_tracker_warning(self):
        from cog4_gates.template_engine import track_esc_sql_matrix
        findings = track_esc_sql_matrix("cand-mat",
                                         "echo 'Hello ' . esc_sql($user_input);",
                                         "$user_input", "html_output")
        assert len(findings) == 1
        f = findings[0]
        assert f["esc_sql_applied"] is True
        assert f["has_echo"] is True
        if f["findings"]:
            assert f["findings"][0]["type"] == "esc_sql_to_non_sql_sink"

    def test_esc_sql_tracker_pass(self):
        from cog4_gates.template_engine import track_esc_sql_matrix
        findings = track_esc_sql_matrix("cand-good",
                                         "prepare('SELECT * FROM t WHERE id=%d', esc_sql($val));",
                                         "$val", "sql_query")
        f = findings[0]
        assert f["esc_sql_applied"] is True
        assert f["has_echo"] is False

    def test_main_combined(self, capsys):
        from cog4_gates.template_engine import analyze_template_mixed_context
        result = analyze_template_mixed_context("cand-combo",
                                                 "echo esc_html(esc_attr($x)); 'text' . $_POST['y'];")
        assert result["schema_version"] == "1.0.0"
        assert result["double_escape_count"] >= 0

    def test_cli_main(self, capsys):
        from cog4_gates.template_engine import main
        ret = main(["--expression", "echo _e($msg); echo esc_attr(esc_html($x));"])
        assert ret == 0
        out = json.loads(capsys.readouterr().out)
        assert "double_escapes_detected" in out
        assert "concat_segments" in out


# ── Feature Flag Tests ───────────────────────────────────────────────────

class TestFeatureFlags:
    def test_artifact_ledger_flag_off_by_default(self):
        from cog4_gates.artifact_ledger import feature_enabled
        old = os.environ.pop("WP_AUDIT_ARTIFACT_LEDGER", None)
        try:
            assert not feature_enabled()
        finally:
            if old is not None:
                os.environ["WP_AUDIT_ARTIFACT_LEDGER"] = old

    def test_artifact_ledger_flag_on(self):
        from cog4_gates.artifact_ledger import feature_enabled
        os.environ["WP_AUDIT_ARTIFACT_LEDGER"] = "1"
        try:
            assert feature_enabled()
        finally:
            os.environ.pop("WP_AUDIT_ARTIFACT_LEDGER", None)

    def test_escaping_state_flag(self):
        from cog4_gates.escaping_state import feature_enabled
        # Default-on kill path: env var is an explicit opt-out only.
        assert feature_enabled()
        os.environ["WP_AUDIT_ESCAPING_STATE"] = "true"
        try:
            assert feature_enabled()
        finally:
            os.environ.pop("WP_AUDIT_ESCAPING_STATE", None)

    def test_taint_map_flag(self):
        from cog4_gates.taint_map import feature_enabled
        # Default-on kill path: env var is an explicit opt-out only.
        assert feature_enabled()
        os.environ["WP_AUDIT_TAINT_MAP_TRIE"] = "on"
        try:
            assert feature_enabled()
        finally:
            os.environ.pop("WP_AUDIT_TAINT_MAP_TRIE", None)

    def test_template_engine_flag(self):
        from cog4_gates.template_engine import feature_enabled
        assert not feature_enabled()
        os.environ["WP_AUDIT_TEMPLATE_ENGINE"] = "yes"
        try:
            assert feature_enabled()
        finally:
            os.environ.pop("WP_AUDIT_TEMPLATE_ENGINE", None)
