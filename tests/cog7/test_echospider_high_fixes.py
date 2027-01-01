"""Regression tests for the four EchoSpider High findings.

H1: http_probe must refuse non-sandbox base URLs and off-origin redirects
    before issuing any credentialed request.
H2: batch drivers must not bookmark blocked_setup plugins as done.
H3: nonce values must be redacted in artifacts; probe outputs are 0600;
    worker credentials travel via env, not argv.
H4: requests is declared in pyproject dependencies.
"""
from __future__ import annotations

import json
import os
import stat
import tomllib
from pathlib import Path
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------- H1
def test_probe_rejects_production_base_url():
    from cog7_seven.http_probe import validate_base_url

    with pytest.raises(ValueError):
        validate_base_url("https://victim-site.example.com")
    with pytest.raises(ValueError):
        validate_base_url("http://192.168.1.50:8080")  # private IP, not allowlisted
    with pytest.raises(ValueError):
        validate_base_url("http://localhost:8089?x=1")
    with pytest.raises(ValueError):
        validate_base_url("http://user:pass@localhost:8089")


def test_probe_accepts_sandbox_base_urls():
    from cog7_seven.http_probe import validate_base_url

    assert validate_base_url("http://localhost:8089") == "http://localhost:8089"
    assert validate_base_url("http://127.0.0.1:8089/") == "http://127.0.0.1:8089"
    assert validate_base_url("http://wordpress:80") == "http://wordpress:80"
    assert validate_base_url("http://lab.sandbox.local:8089") == "http://lab.sandbox.local:8089"
    assert validate_base_url("http://site.test:8089") == "http://site.test:8089"


def test_probe_login_never_posts_to_disallowed_host():
    from cog7_seven import http_probe

    session = http_probe.requests.Session()
    posted = []
    session.post = lambda *a, **k: posted.append(a)  # type: ignore[method-assign]
    ok = http_probe._login(session, "https://production.example.com", "u", "p")
    assert ok is False
    assert posted == []


def test_probe_redirect_hook_blocks_off_origin():
    from cog7_seven import http_probe

    session = http_probe._sandbox_session("http://localhost:8089")
    assert session.hooks["response"]

    class Resp:
        is_redirect = True
        is_permanent_redirect = False
        url = "http://localhost:8089/wp-admin/"
        headers = {"Location": "https://evil.example.com/steal"}

    hook = session.hooks["response"][0]
    with pytest.raises(ValueError):
        hook(Resp(), None, None)

    class RespOk:
        is_redirect = True
        is_permanent_redirect = False
        url = "http://localhost:8089/wp-login.php"
        headers = {"Location": "http://localhost:8089/wp-admin/"}

    hook(RespOk(), None, None)  # same-origin sandbox hop: allowed


def test_probe_plugin_validates_before_any_session():
    from cog7_seven import http_probe

    with pytest.raises(ValueError):
        http_probe.probe_plugin("s", "1", [], "https://prod.example.com", {}, ("/",))


# ---------------------------------------------------------------- H2
def test_cog7_batch_blocked_setup_not_marked_processed(tmp_path):
    """run_batch with a plugin_zip but no snapshot provider: the pipeline
    returns blocked_setup; the bookmark must NOT contain the key."""
    from cog7_seven.batch import run_batch
    from cog7_seven.http_probe import _write_json_atomic
    import zipfile

    plugins_dir = tmp_path / "plugins"
    plugins_dir.mkdir()
    slug, version = "demo-plugin", "1.0.0"
    zip_path = plugins_dir / f"{slug}.{version}.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(f"{slug}/{slug}.php", "<?php // demo")

    findings = tmp_path / "findings.jsonl"
    findings.write_text(json.dumps({
        "plugin_slug": slug, "plugin_version": version,
        "entrypoint": {"kind": "ajax", "id": "wp_ajax_demo_act"},
    }) + "\n", encoding="utf-8")
    out = tmp_path / "out"
    bookmark = run_batch(
        findings, plugins_dir, out,
        accounts_path=tmp_path / "accounts.json",
        daemon_path=Path("nonexistent-daemon"),
        worker_path=Path("worker.js"),
        base_url="http://localhost:8089",
    )
    processed = set(bookmark.get("processed_plugin_keys") or [])
    assert f"{slug}@{version}" not in processed
    failed = bookmark.get("failed_plugins") or []
    assert f"{slug}@{version}" in failed


def test_harness_batch_blocked_setup_is_error_not_completed():
    src = (ROOT / "wp_audit_harness" / "batch.py").read_text(encoding="utf-8")
    assert "echospider_blocked_setup" in src
    pipe = (ROOT / "wp_audit_harness" / "pipeline.py").read_text(encoding="utf-8")
    hooks = (ROOT / "wp_audit_harness" / "pipeline_cog7_hooks.py").read_text(encoding="utf-8")
    assert "echospider_blocked_setup" in (pipe + hooks)


# ---------------------------------------------------------------- H3
def test_probe_nonce_values_redacted():
    from cog7_seven.http_probe import _redact_nonce

    out = _redact_nonce("live-nonce-value-123456")
    assert out.startswith("sha256:")
    assert "live-nonce-value" not in out
    assert len(out) == len("sha256:") + 16
    assert _redact_nonce("") == ""


def test_probe_output_files_are_private(tmp_path):
    from cog7_seven.http_probe import _write_private

    p = tmp_path / "events.jsonl"
    _write_private(p, "{}\n")
    if os.name == "posix":
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert p.read_text(encoding="utf-8") == "{}\n"


def test_worker_credentials_not_in_argv():
    go = (ROOT / "tools" / "echospider" / "daemon" / "main.go").read_text(encoding="utf-8")
    assert '"--password"' not in go
    assert '"--username"' not in go
    assert "ECHOSPIDER_WORKER_PASSWORD" in go
    ts = (ROOT / "tools" / "echospider" / "workers" / "src" / "worker.ts").read_text(encoding="utf-8")
    assert "ECHOSPIDER_WORKER_PASSWORD" in ts
    assert "redactNonce" in ts


# ---------------------------------------------------------------- H4
def test_requests_declared_in_pyproject():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps = " ".join(data["project"]["dependencies"])
    assert "requests" in deps