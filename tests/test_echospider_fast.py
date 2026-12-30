"""Safety tests for echospider_fast: local-target gate, login failure, no fabrication."""
from __future__ import annotations

import pytest

from cog7_seven import echospider_fast as fast


FINDINGS = [{
    "plugin_slug": "demo", "plugin_version": "1.0.0",
    "entry": {"kind": "ajax", "id": "wp_ajax_demo_act", "file": "demo.php"},
    "sink": {"name": "update_option", "file": "demo.php"},
    "evidence": {},
    "actor": "subscriber",
}]


class FakeResp:
    status_code = 200
    text = "<html><body>hi</body></html>"


class FakeCookies(dict):
    def keys(self):  # noqa: D102
        return super().keys()


class FakeSession:
    def __init__(self):
        self.calls = []
        self.cookies = FakeCookies()

    def get(self, url, **kw):
        self.calls.append(("GET", url))
        return FakeResp()

    def post(self, url, data=None, **kw):
        self.calls.append(("POST", url, data or {}))
        return FakeResp()


def _loopback_resolver(host, port, *a, **k):
    return [(2, 1, 6, "", ("127.0.0.1", port))]


@pytest.mark.parametrize("url", [
    "http://example.com",
    "https://8.8.8.8:8080",
    "http://192.168.1.5",
    "http://user:pass@localhost:8080",
    "http://localhost:8080/?x=1",
    "ftp://localhost:8080",
])
def test_nonlocal_refused_before_credentials(monkeypatch, url):
    created = []

    def factory():
        s = FakeSession()
        created.append(s)
        return s

    monkeypatch.setattr(fast.requests, "Session", factory)
    with pytest.raises(ValueError):
        fast.probe_plugin("demo", "1.0.0", FINDINGS, url,
                          {"subscriber": {"username": "u", "password": "p"}})
    # No session was ever created/used => no login request, no credentials sent.
    assert created == []


def test_dns_failure_refuses(monkeypatch):
    def boom(host, port, *a, **k):
        raise OSError("nxdomain")
    with pytest.raises(ValueError, match="DNS"):
        fast.validate_local_target("http://wp.lab.test:8080", resolver=boom)


def test_dns_mixed_loopback_and_public_refuses():
    def mixed(host, port, *a, **k):
        return [(2, 1, 6, "", ("127.0.0.1", port)), (2, 1, 6, "", ("93.184.216.34", port))]
    with pytest.raises(ValueError):
        fast.validate_local_target("http://wp.lab.test:8080", resolver=mixed)


def test_loopback_hostname_and_ips_allowed():
    assert fast.validate_local_target("http://localhost:8089/") == "http://localhost:8089"
    assert fast.validate_local_target("http://127.0.0.2:8089") == "http://127.0.0.2:8089"
    assert fast.validate_local_target("http://[::1]:8089") == "http://[::1]:8089"
    assert fast.validate_local_target("http://wp.lab.test:8080", resolver=_loopback_resolver) == "http://wp.lab.test:8080"


def test_failed_login_produces_no_role_labels(monkeypatch):
    # _login always fails; sessions return a page containing the ajax action+nonce
    # so the old code would have labelled subscriber observations.
    def factory():
        s = FakeSession()
        return s
    monkeypatch.setattr(fast.requests, "Session", factory)
    monkeypatch.setattr(fast, "_login", lambda *a, **k: False)
    orig_get = FakeSession.get

    def rich_get(self, url, **kw):
        self.calls.append(("GET", url))
        r = FakeResp()
        r.text = ('<form><input name="action" value="demo_act">'
                  '<input name="nonce" value="abc"></form>')
        return r
    monkeypatch.setattr(FakeSession, "get", rich_get)
    events, labels, joined, obligations = fast.probe_plugin(
        "demo", "1.0.0", FINDINGS, "http://localhost:8089",
        {"subscriber": {"username": "u", "password": "p"}})
    assert any(e["event_type"] == "role.login_failed" and e["data"]["status"] == "login_failed"
               for e in events)
    assert not [e for e in events if e["role"] == "subscriber"
                and e["event_type"] in ("state.observed", "action.discovered", "nonce.observed", "exploration.completed")]
    assert not [l for l in labels if l.get("role") == "subscriber"]
    assert not [j for j in joined if (j.get("role") or j.get("actor")) == "subscriber"]


def test_no_fabricated_introspection_events(monkeypatch):
    monkeypatch.setattr(fast.requests, "Session", FakeSession)
    monkeypatch.setattr(fast, "_login", lambda s, *a, **k: True)
    events, labels, joined, obligations = fast.probe_plugin(
        "demo", "1.0.0", FINDINGS, "http://localhost:8089",
        {"subscriber": {"username": "u", "password": "p"}})
    assert not [e for e in events if e["event_type"] == "surface.registered"]
    assert not [e for e in events if (e.get("provenance") or {}).get("source") == "introspection_agent"]
    assert not [e for e in events if (e.get("provenance") or {}).get("source") == "browser_probe"]
    assert all((e.get("provenance") or {}).get("source") == "browser_worker" for e in events)


def test_event_provenance_normalizes_browser_probe():
    e = fast._event("demo", "1.0.0", "subscriber", "state.observed", {}, source="browser_probe")
    assert e["provenance"]["source"] == "browser_worker"