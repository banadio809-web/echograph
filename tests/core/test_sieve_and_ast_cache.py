"""Tests for Plan 02: ZIP-stream sieve and global AST cache."""

from __future__ import annotations

import os
import zipfile
from pathlib import Path

import pytest

from cog1_intake.sieve import (
    FLAG_ENV,
    feature_enabled,
    sieve_plugin_zip,
    validate_sieve_record,
)
from wp_audit_harness.cache.ast_cache import AstCache


def _make_zip(path: Path, files: dict[str, str]) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return path


def test_admin_only_plugin_is_parked_with_evidence(tmp_path: Path) -> None:
    zip_path = _make_zip(
        tmp_path / "admin-only.1.0.0.zip",
        {
            "admin-only/admin.php": (
                "<?php\n"
                "add_action('admin_menu', 'admin_only_menu');\n"
                "function admin_only_menu() {\n"
                "  add_menu_page('Admin', 'Admin', 'manage_options', 'admin', 'admin_only_render');\n"
                "}\n"
                "function admin_only_render() {\n"
                "  if ( current_user_can('manage_options') ) {\n"
                "    update_option('admin_only_option', $_POST['value']);\n"
                "  }\n"
                "}\n"
            )
        },
    )
    record, occurrences = sieve_plugin_zip(zip_path)
    validate_sieve_record(record)
    assert record["decision"] == "park"
    assert record["entrypoint_hits"]
    assert not any(hit["low_privilege"] for hit in record["entrypoint_hits"])
    assert record["sink_hits"]
    assert record["guard_hits"]
    assert record["receipt"]
    assert occurrences and occurrences[0]["is_vendor"] is False


def test_low_privilege_entrypoint_with_sink_is_deep_scanned(tmp_path: Path) -> None:
    zip_path = _make_zip(
        tmp_path / "lowpriv.2.0.0.zip",
        {
            "lowpriv/main.php": (
                "<?php\n"
                "add_action('wp_ajax_nopriv_lowpriv_save', 'lowpriv_save');\n"
                "function lowpriv_save() {\n"
                "  update_option('lowpriv_setting', $_POST['value']);\n"
                "}\n"
            )
        },
    )
    record, _ = sieve_plugin_zip(zip_path)
    validate_sieve_record(record)
    assert record["decision"] == "deep_scan"
    assert any(hit["kind"] == "wp_ajax_nopriv" for hit in record["entrypoint_hits"])
    assert any(hit["kind"] == "option_write" for hit in record["sink_hits"])


def test_corrupt_zip_and_traversal_fail_closed(tmp_path: Path) -> None:
    corrupt = tmp_path / "corrupt.zip"
    corrupt.write_bytes(b"not a zip")
    corrupt_record, _ = sieve_plugin_zip(corrupt)
    validate_sieve_record(corrupt_record)
    assert corrupt_record["decision"] == "kill"
    assert corrupt_record["kill_reason"] == "ERR_CORRUPT_ZIP"

    traversal = _make_zip(tmp_path / "traversal.1.0.0.zip", {"../evil.php": "<?php echo 1;"})
    traversal_record, _ = sieve_plugin_zip(traversal)
    validate_sieve_record(traversal_record)
    assert traversal_record["decision"] == "kill"
    assert traversal_record["kill_reason"] == "ERR_UNSAFE_ARCHIVE"


def test_sieve_is_deterministic(tmp_path: Path) -> None:
    zip_path = _make_zip(
        tmp_path / "det.1.0.0.zip",
        {"det/main.php": "<?php\nadd_action('wp_ajax_det', 'det_h');\nfunction det_h(){ update_option('x', 1); }\n"},
    )
    first, files_first = sieve_plugin_zip(zip_path)
    second, files_second = sieve_plugin_zip(zip_path)
    assert first == second
    assert files_first == files_second


def test_validate_sieve_record_rejects_malformed() -> None:
    with pytest.raises(ValueError, match="missing fields"):
        validate_sieve_record({"schema_version": "1.0.0"})


def test_sieve_reports_vendor_files_but_skips_token_scanning(tmp_path: Path) -> None:
    zip_path = _make_zip(
        tmp_path / "vendored.1.0.0.zip",
        {
            "vendored/main.php": "<?php\n",
            "vendored/vendor/lib/sink.php": "<?php\nupdate_option('x', $_POST['v']);\n",
        },
    )
    record, occurrences = sieve_plugin_zip(zip_path)
    assert record["php_files"] == 2
    assert not record["sink_hits"]  # vendor sink was not scanned
    assert any(item["is_vendor"] for item in occurrences)


def test_ast_cache_parses_once_and_hits_nineteen_times(tmp_path: Path) -> None:
    source = b"<?php function shared_vendor_fn() { return 1; }"
    cache = AstCache(tmp_path / "cache")
    calls = 0

    def parse(data: bytes) -> dict:
        nonlocal calls
        calls += 1
        return {"size": len(data), "symbol_summary": {"functions": ["shared_vendor_fn"]}}

    try:
        results = [
            cache.get_or_parse(
                source, parse, parser_version="php-parser-5.3.0", stub_version="wp-stubs-1"
            )
            for _ in range(20)
        ]
        assert calls == 1
        assert results[0][1] is False
        assert all(hit for _, hit in results[1:])
        assert cache.stats()["entries"] == 1
        assert cache.stats()["hits"] == 19

        # A parser version change invalidates the cache key.
        _, hit = cache.get_or_parse(
            source, parse, parser_version="php-parser-5.4.0", stub_version="wp-stubs-1"
        )
        assert hit is False
        assert calls == 2
    finally:
        cache.close()


def test_feature_flag_defaults_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(FLAG_ENV, raising=False)
    assert feature_enabled() is False
    monkeypatch.setenv(FLAG_ENV, "1")
    assert feature_enabled() is True


def test_pipeline_records_flag_gated_sieve_summary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    from wp_audit_harness.pipeline import PipelineConfig, run_pipeline

    plugin_zip = _make_zip(
        tmp_path / "flagtest.1.0.0.zip",
        {
            "flagtest/main.php": (
                "<?php\n"
                "/*\nPlugin Name: Flag Test\nVersion: 1.0.0\n*/\n"
                "add_action('wp_ajax_nopriv_flagtest', 'flagtest_h');\n"
                "function flagtest_h() { update_option('x', $_POST['v']); }\n"
            )
        },
    )
    monkeypatch.setenv(FLAG_ENV, "1")
    summary = run_pipeline(
        PipelineConfig(
            out_dir=tmp_path / "out-on",
            plugin_zip=plugin_zip,
            slug="flagtest",
            offline=True,
            stop_after="cog1",
            wpharness_home=tmp_path / "home-on",
        )
    )
    sieve_path = summary.artifacts.get("sieve_result")
    assert sieve_path and Path(sieve_path).is_file()
    sieve = json.loads(Path(sieve_path).read_text(encoding="utf-8"))
    assert sieve["decision"] == "deep_scan"
    assert summary.counts["sieve_decision"] == "deep_scan"
    manifest = json.loads(Path(summary.run_manifest_path).read_text(encoding="utf-8"))
    assert manifest["execution"]["zip_stream_sieve_ast_cache"] is True

    monkeypatch.delenv(FLAG_ENV, raising=False)
    summary_off = run_pipeline(
        PipelineConfig(
            out_dir=tmp_path / "out-off",
            plugin_zip=plugin_zip,
            slug="flagtest",
            offline=True,
            stop_after="cog1",
            wpharness_home=tmp_path / "home-off",
        )
    )
    assert "sieve_result" not in summary_off.artifacts
    assert "sieve_decision" not in summary_off.counts
