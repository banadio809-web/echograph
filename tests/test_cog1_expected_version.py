"""Targeted tests for Cog 1 latest-version and --expected-version semantics."""

from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

import cog1_intake.fetcher as fetcher_module
import cog1_intake.pipeline as pipeline_module
from cog1_intake import (
    FetchError,
    IntakeRequest,
    PluginMetadata,
    UnsafeArchiveError,
    compute_sha256,
    run_intake,
)

PINNED_LINK = "https://downloads.example/demo-plugin.1.2.3.zip"
LATEST_LINK = "https://downloads.example/demo-plugin.2.0.0.zip"
_VERSION_IN_URL_RE = re.compile(r"([0-9][0-9.]*)\.zip$")


def _write_plugin_zip(
    path: Path,
    version: str,
    *,
    slug: str = "demo-plugin",
    traversal: bool = False,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    header = (
        "<?php\n/*\n"
        "Plugin Name: Demo Plugin\n"
        f"Version: {version}\n"
        f"Text Domain: {slug}\n"
        "*/\n"
    )
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if traversal:
            zf.writestr("../evil.php", "<?php echo 1;")
        zf.writestr(f"{slug}/{slug}.php", header)
        zf.writestr(f"{slug}/readme.txt", "=== Demo Plugin ===\n")
    return path


def _version_from_download_url(url: str) -> str:
    match = _VERSION_IN_URL_RE.search(url)
    assert match is not None, url
    return match.group(1)


def _metadata(slug: str, version: str, link: str) -> PluginMetadata:
    return PluginMetadata(
        slug=slug,
        name="Demo Plugin",
        version=version,
        active_installs=123,
        last_updated="2026-01-02 3:04am GMT",
        download_link=link,
        wp_org_listed=True,
    )


def _make_fetch(
    *,
    pinned: tuple[str, str] | None = None,
    latest: str = "2.0.0",
    unpinned: list[str] | None = None,
    calls: list[tuple[str, str | None]] | None = None,
):
    state = {"unpinned_calls": 0}

    def fetch(
        slug: str,
        timeout: int = 30,
        *,
        version: str | None = None,
        api_url: str | None = None,
    ) -> PluginMetadata:
        if calls is not None:
            calls.append((slug, version))
        if version is None:
            if unpinned is not None:
                state["unpinned_calls"] += 1
                index = min(state["unpinned_calls"] - 1, len(unpinned) - 1)
                version = unpinned[index]
            else:
                version = latest
            return _metadata(slug, version, f"https://downloads.example/{slug}.{version}.zip")
        if pinned is not None and version == pinned[0]:
            return _metadata(slug, pinned[0], pinned[1])
        raise AssertionError(f"unexpected pinned version {version!r}")

    return fetch


def _fake_download(require_pinned_link: str | None = None):
    def download(
        download_url: str,
        dest_path,
        *,
        timeout: int = 30,
        **kwargs,
    ) -> str:
        if require_pinned_link is not None and download_url != require_pinned_link:
            raise AssertionError(f"unexpected download URL: {download_url}")
        _write_plugin_zip(dest_path, _version_from_download_url(download_url))
        return compute_sha256(dest_path)

    return download


def _install_fake_api(monkeypatch, payload: dict) -> dict[str, str]:
    captured: dict[str, str] = {}

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc_info):
            return False

        def read(self, n=-1):
            return json.dumps(payload).encode("utf-8")

    def fake_urlopen(req, timeout=None):
        captured["url"] = req.full_url
        return FakeResponse()

    monkeypatch.setattr(fetcher_module.urllib.request, "urlopen", fake_urlopen)
    return captured


def test_fetch_plugin_metadata_pins_exact_version(monkeypatch) -> None:
    payload = {
        "slug": "demo-plugin",
        "name": "Demo Plugin",
        "version": "2.0.0",
        "download_link": LATEST_LINK,
        "active_installs": 123,
        "last_updated": "2026-01-02 3:04am GMT",
        "versions": {
            "1.2.3": PINNED_LINK,
            "1.6.0": "https://downloads.example/demo-plugin.1.6.0.zip",
        },
    }
    captured = _install_fake_api(monkeypatch, payload)

    meta = fetcher_module.fetch_plugin_metadata("demo-plugin", version="1.6")

    assert meta.version == "1.6.0"  # canonical WP.org key, not the requested spelling
    assert meta.download_link == "https://downloads.example/demo-plugin.1.6.0.zip"
    assert meta.active_installs == 123
    parsed = parse_qs(urlparse(captured["url"]).query)
    assert parsed["request[slug]"] == ["demo-plugin"]
    assert parsed["request[fields][versions]"] == ["1"]


def test_fetch_plugin_metadata_unpinned_does_not_request_versions(monkeypatch) -> None:
    payload = {
        "slug": "demo-plugin",
        "name": "Demo Plugin",
        "version": "2.0.0",
        "download_link": LATEST_LINK,
        "active_installs": 123,
        "last_updated": "2026-01-02 3:04am GMT",
        "versions": {"1.2.3": PINNED_LINK},
    }
    captured = _install_fake_api(monkeypatch, payload)

    meta = fetcher_module.fetch_plugin_metadata("demo-plugin")

    assert meta.version == "2.0.0"
    assert meta.download_link == LATEST_LINK
    parsed = parse_qs(urlparse(captured["url"]).query)
    assert "request[fields][versions]" not in parsed


def test_fetch_plugin_metadata_rejects_unavailable_version(monkeypatch) -> None:
    payload = {
        "slug": "demo-plugin",
        "name": "Demo Plugin",
        "version": "2.0.0",
        "download_link": LATEST_LINK,
        "active_installs": 123,
        "last_updated": "2026-01-02 3:04am GMT",
        "versions": {"1.2.3": PINNED_LINK},
    }
    _install_fake_api(monkeypatch, payload)

    with pytest.raises(FetchError, match="not available"):
        fetcher_module.fetch_plugin_metadata("demo-plugin", version="9.9.9")


def test_slug_expected_version_pins_download_and_checks_against_latest(
    tmp_path: Path, monkeypatch
) -> None:
    calls: list[tuple[str, str | None]] = []
    monkeypatch.setattr(
        pipeline_module,
        "fetch_plugin_metadata",
        _make_fetch(pinned=("1.2.3", PINNED_LINK), latest="2.0.0", calls=calls),
    )
    downloads: list[str] = []

    def fake_download(download_url: str, dest_path, *, timeout: int = 30, **kwargs) -> str:
        downloads.append(download_url)
        _write_plugin_zip(dest_path, _version_from_download_url(download_url))
        return compute_sha256(dest_path)

    monkeypatch.setattr(pipeline_module, "download_zip", fake_download)

    res = run_intake(
        IntakeRequest(
            out_dir=tmp_path / "out",
            slug="demo-plugin",
            expected_version="1.2.3",
            offline=False,
        )
    )

    assert downloads == [PINNED_LINK]
    assert res.version == "1.2.3"
    assert res.latest_version_check["status"] == "outdated"
    assert res.latest_version_check["latest_version"] == "2.0.0"
    assert res.latest_version_check["source"] == "wp_org"
    assert calls == [("demo-plugin", "1.2.3"), ("demo-plugin", None)]
    assert any("outdated" in warning for warning in res.manifest["warnings"])


def test_slug_unpinned_latest_check_uses_separate_lookup(
    tmp_path: Path, monkeypatch
) -> None:
    calls: list[tuple[str, str | None]] = []
    monkeypatch.setattr(
        pipeline_module,
        "fetch_plugin_metadata",
        _make_fetch(unpinned=["1.0.0", "2.0.0"], calls=calls),
    )
    downloads: list[str] = []

    def fake_download(download_url: str, dest_path, *, timeout: int = 30, **kwargs) -> str:
        downloads.append(download_url)
        _write_plugin_zip(dest_path, _version_from_download_url(download_url))
        return compute_sha256(dest_path)

    monkeypatch.setattr(pipeline_module, "download_zip", fake_download)

    res = run_intake(
        IntakeRequest(out_dir=tmp_path / "out", slug="demo-plugin", offline=False)
    )

    assert res.version == "1.0.0"
    assert res.latest_version_check["status"] == "outdated"
    assert res.latest_version_check["latest_version"] == "2.0.0"
    assert res.latest_version_check["source"] == "wp_org"
    assert len(downloads) == 1
    assert downloads[0].endswith("demo-plugin.1.0.0.zip")
    assert calls == [("demo-plugin", None), ("demo-plugin", None)]


def test_local_expected_version_is_validation_only_and_does_not_download(
    tmp_path: Path, monkeypatch
) -> None:
    zip_path = _write_plugin_zip(tmp_path / "demo-plugin-1.0.0.zip", "1.0.0")
    calls: list[tuple[str, str | None]] = []
    monkeypatch.setattr(
        pipeline_module,
        "fetch_plugin_metadata",
        _make_fetch(latest="2.0.0", calls=calls),
    )

    def fake_download(*args, **kwargs):
        raise AssertionError("download_zip must not be called for a local source")

    monkeypatch.setattr(pipeline_module, "download_zip", fake_download)

    res = run_intake(
        IntakeRequest(
            out_dir=tmp_path / "out",
            slug="demo-plugin",
            zip_path=zip_path,
            expected_version="1.0.0",
            offline=False,
        )
    )

    assert res.version == "1.0.0"
    assert res.latest_version_check["status"] == "outdated"
    assert res.latest_version_check["latest_version"] == "2.0.0"
    assert calls == [("demo-plugin", None)]
    assert any("validation-only" in warning for warning in res.manifest["warnings"])


def test_slug_expected_version_unavailable_fails_closed(
    tmp_path: Path, monkeypatch
) -> None:
    def fake_fetch(
        slug: str,
        timeout: int = 30,
        *,
        version: str | None = None,
        api_url: str | None = None,
    ) -> PluginMetadata:
        if version is not None:
            raise FetchError(f"Version {version!r} for plugin {slug!r} is not available")
        return _metadata(slug, "2.0.0", LATEST_LINK)

    monkeypatch.setattr(pipeline_module, "fetch_plugin_metadata", fake_fetch)

    def fake_download(*args, **kwargs):
        raise AssertionError("must not download when the pinned version is unavailable")

    monkeypatch.setattr(pipeline_module, "download_zip", fake_download)

    with pytest.raises(FetchError, match="not available"):
        run_intake(
            IntakeRequest(
                out_dir=tmp_path / "out",
                slug="demo-plugin",
                expected_version="9.9.9",
                offline=False,
            )
        )


def test_pinned_download_still_safely_extracts(tmp_path: Path, monkeypatch) -> None:
    calls: list[tuple[str, str | None]] = []
    monkeypatch.setattr(
        pipeline_module,
        "fetch_plugin_metadata",
        _make_fetch(pinned=("1.2.3", PINNED_LINK), latest="2.0.0", calls=calls),
    )

    def fake_download(
        download_url: str,
        dest_path,
        *,
        timeout: int = 30,
        **kwargs,
    ) -> str:
        if download_url == PINNED_LINK:
            _write_plugin_zip(dest_path, "1.2.3", traversal=True)
        else:
            _write_plugin_zip(dest_path, _version_from_download_url(download_url))
        return compute_sha256(dest_path)

    monkeypatch.setattr(pipeline_module, "download_zip", fake_download)

    with pytest.raises(UnsafeArchiveError, match="Path traversal"):
        run_intake(
            IntakeRequest(
                out_dir=tmp_path / "out",
                slug="demo-plugin",
                expected_version="1.2.3",
                offline=False,
            )
        )

    assert not (tmp_path / "out" / "manifests").exists()