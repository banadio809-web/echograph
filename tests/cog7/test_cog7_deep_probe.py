"""Route contracts + deep probe (Cog7 gaps 1/2/4/5/6/7).

Covers: php-parser contract extraction (helper/parent expansion,
REST reads), regex fallback equivalence on the same fixture,
route-specific payload generation (never splicing strings into file
slots), payloads carry only handler-real params, authenticated
Subscriber probing with blind oracles against fake sessions, and
the coverage verdict (never silent-complete).
"""
from __future__ import annotations


import pytest

pytest.importorskip("requests")

from cog7_seven import route_contracts as rc
from cog7_seven.coverage_report import build_coverage_report
from cog7_seven.deep_probe import CallbackServer, probe_contracts

FIXTURE_PHP = r"""<?php
/* Plugin Name: Fixture
   Requires Plugins: woocommerce */
class Mini_Evil {
    function save($r) {
        $id = intval($_POST["user_id"]);
        $q = sanitize_text_field($_POST["q"]);
        $amt = $r->get_param("amount");
        $this->helper();
        global $wpdb;
        $wpdb->query("SELECT 1 FROM t WHERE x = '" . $q . "'");
    }
    function helper() {
        $f = $_FILES["import"];
        $u = $_POST["url"];
    }
}
function mini_public() { echo $_GET["q"]; }
add_action("wp_ajax_evil_save", ["Mini_Evil", "save"]);
add_action("wp_ajax_nopriv_evil_save", "mini_public");
register_rest_route("ns/v1", "/items", ["callback" => ["Mini_Evil", "save"],
    "permission_callback" => "__return_true"]);
"""


@pytest.fixture()
def plugin_dir(tmp_path):
    d = tmp_path / "fixture"
    d.mkdir()
    (d / "p.php").write_text(FIXTURE_PHP, encoding="utf-8")
    return d


def _by_action(contracts):
    return {(c["entry_kind"], c["action"]): c for c in contracts}


def test_contracts_ajax_reads_include_helper_expand(plugin_dir):
    contracts = rc.extract_contracts(plugin_dir)
    by = _by_action(contracts)
    c = by[("ajax", "evil_save")]
    names = {(r["source"], r["name"]) for r in c["reads"]}
    assert ("POST", "user_id") in names
    assert ("POST", "q") in names
    assert ("REST", "amount") in names
    assert ("FILES", "import") in names          # helper() expansion
    assert ("POST", "url") in names
    assert "sql" in c["sinks"]
    assert c["handler"] == "Mini_Evil::save"
    assert not c["unresolved"]
    assert c["engine"] == "php-parser"


def test_contracts_rest_and_nopriv_reads(plugin_dir):
    by = _by_action(rc.extract_contracts(plugin_dir))
    rest = by[("rest", "ns/v1/items")]
    assert rest["permission_callback"] == "__return_true"
    assert {r["name"] for r in rest["reads"]} >= {"amount", "user_id"}
    pub = by[("ajax_nopriv", "evil_save")]
    assert {r["name"] for r in pub["reads"]} == {"q"}


def test_contracts_regex_fallback_agrees(plugin_dir):
    contracts = rc.extract_contracts(plugin_dir, use_php_parser=False)
    by = _by_action(contracts)
    c = by[("ajax", "evil_save")]
    names = {(r["source"], r["name"]) for r in c["reads"]}
    assert ("POST", "user_id") in names and ("FILES", "import") in names
    assert ("REST", "amount") in names


def test_sanitizer_recorded(plugin_dir):
    by = _by_action(rc.extract_contracts(plugin_dir))
    uid = next(r for r in by[("ajax", "evil_save")]["reads"] if r["name"] == "user_id")
    assert uid["sanitizer"] == "intval"
    q = next(r for r in by[("ajax", "evil_save")]["reads"] if r["name"] == "q")
    assert q["sanitizer"] == "sanitize_text_field"


def test_baseline_params_only_real_reads_and_typed(plugin_dir):
    by = _by_action(rc.extract_contracts(plugin_dir))
    c = by[("ajax", "evil_save")]
    params = rc.baseline_params(c, "tok")
    assert "status" not in params and "data" not in params   # no guessed fields
    assert params["action"] == "evil_save"
    assert params["user_id"] == "1"                          # intval evidence
    assert params["amount"] == "10.00"
    assert params["url"].startswith("https://")


def test_variants_file_slot_only_uploads_and_complete(plugin_dir):
    by = _by_action(rc.extract_contracts(plugin_dir))
    variants = rc.build_variants(by[("ajax", "evil_save")], "tok")
    kinds = [v["kind"] for v in variants]
    assert kinds[0] == "baseline"
    for v in variants:
        assert v["params"]["action"] == "evil_save"          # every variant complete
        if v.get("param") == "import":
            assert v["kind"].startswith("upload_")
    assert "upload_zip_traversal" in kinds
    assert "upload_xxe_xml" in kinds
    assert "sqli_boolean_true" in kinds
    ssrf = [v for v in variants if v["kind"] == "ssrf_callback"]
    assert ssrf and "{CALLBACK}" in ssrf[0]["params"][ssrf[0]["param"]]


def test_dependencies_header_and_cues(plugin_dir):
    deps = rc.plugin_dependencies(plugin_dir)
    assert deps["requires_plugins"] == ["woocommerce"]
    assert "woocommerce" in deps["hard_dependencies"]


# ---------------------------------------------------------------- fake lab

class FakeResp:
    def __init__(self, status_code=200, text=""):
        self.status_code = status_code
        self.text = text
        self.headers = {}


class FakeSession:
    """Simulates a WP lab: Subscriber login succeeds; the ajax handler
    reflects q unescaped (XSS oracle), differs on boolean SQLi, stores
    the canary (re-read finds it), and calls the SSRF URL back.
    Each instance is one browser session; the factory below hands out
    a fresh one per role so state (stored canary) is lab-global only
    through the shared LabState, like a real WP install."""

    def __init__(self, lab, fail_login=False):
        self.lab = lab
        self.cookies = {}
        self.fail_login = fail_login
        self.requests = 0

    def get(self, url, timeout=15):
        self.requests += 1
        if url.endswith("/wp-login.php"):
            if not self.fail_login:
                self.cookies["wordpress_logged_in"] = "1"
            return FakeResp(200, "<form>login</form>")
        if "/wp-admin/admin-ajax.php" in url or "admin-ajax" in url:
            return FakeResp(200, "")
        return FakeResp(200, f"<html>{self.lab.stored}</html>")

    def post(self, url, data=None, files=None, json=None, timeout=25):
        self.requests += 1
        params = json if json is not None else (data or {})
        q = str(params.get("q") or "")
        if '"><svg' in q:
            self.lab.stored = q  # only the XSS canary is stored by the app
        if "{CALLBACK}" in str(params.get("url") or ""):
            pass
        cb = str(params.get("url") or "")
        if cb.startswith("http://127.0.0.1:") and "/cb/" in cb:
            import urllib.request
            try:
                urllib.request.urlopen(cb, timeout=3).read()
            except Exception:
                pass
        if "' AND '1'='1" in q:
            body = "rows:1 tok"
        elif "' AND '1'='2" in q:
            body = "rows:0"
        elif '"><svg' in q:
            body = f"out: {q}"
        else:
            body = "ok base"
        return FakeResp(200, body)


def _contract():
    return {"entry_kind": "ajax", "action": "evil_save", "handler": "Mini_Evil::save",
            "reads": [{"source": "POST", "name": "q", "sanitizer": None, "cast": None, "nested": None},
                      {"source": "POST", "name": "url", "sanitizer": None, "cast": None, "nested": None},
                      {"source": "POST", "name": "user_id", "sanitizer": "intval", "cast": None, "nested": None}],
            "capability_gate": [], "nonce_gate": False, "sinks": ["sql", "remote"],
            "permission_callback": None, "unresolved": []}


class _LabState:
    def __init__(self):
        self.stored = ""


def _fake_factory(lab, fail_login=False):
    return lambda base: FakeSession(lab, fail_login=fail_login)


def test_probe_contracts_subscriber_oracle_hits(monkeypatch):
    from cog7_seven import deep_probe

    monkeypatch.setattr(deep_probe, "_sandbox_session", _fake_factory(_LabState()))
    monkeypatch.setattr(deep_probe, "_login", lambda s, b, u, p: True)

    events, cov = probe_contracts(
        "fixture", "1.0", [_contract()], "http://localhost:8089",
        {"subscriber": {"username": "sub", "password": "x"},
         "customer": {"username": "cust", "password": "x"}},
        pages=("/",),
    )
    kinds = {e["event_type"] for e in events}
    assert "endpoint.called" in kinds
    hit_oracles = {e["data"]["oracle"] for e in events if e["event_type"] == "probe.oracle_hit"}
    assert "xss_reflected_unescaped" in hit_oracles
    assert "stored_xss_unescaped" in hit_oracles
    assert "ssrf_callback" in hit_oracles
    assert "sqli_boolean_differential" in hit_oracles
    assert cov["oracle_hits"] >= 4
    assert "subscriber" in cov["roles_attempted"]
    # Every request carried the real params, incl. action.
    for e in events:
        if e["event_type"] == "endpoint.called":
            assert "q" in e["data"]["params"]


def test_probe_contracts_login_failure_no_labelable_events(monkeypatch):
    from cog7_seven import deep_probe

    monkeypatch.setattr(deep_probe, "_sandbox_session", _fake_factory(_LabState(), fail_login=True))
    monkeypatch.setattr(deep_probe, "_login", lambda s, b, u, p: False)

    events, cov = probe_contracts(
        "fixture", "1.0", [_contract()], "http://localhost:8089",
        {"subscriber": {"username": "sub", "password": "wrong"}},
        pages=("/",),
    )
    # Anonymous probing is legitimate; nothing may be attributed to
    # the failed-login role.
    bad = [e for e in events
           if e["event_type"] == "endpoint.called" and e["role"] == "subscriber"]
    assert not bad, "no probing may happen (or be labeled) under a failed login"
    assert not [e for e in events
                if e["event_type"] == "probe.oracle_hit" and e["role"] == "subscriber"]
    assert any(e["event_type"] == "role.login_failed" for e in events)
    assert "subscriber" in cov["login_failed_roles"]


def test_callback_server_records_only_matching_token():
    with CallbackServer() as cb:
        import urllib.request
        urllib.request.urlopen(cb.url_for("tok123"), timeout=3).read()
        assert cb.wait("tok123", timeout_s=1.0) is True
        assert cb.wait("tok-other", timeout_s=0.3) is False


def test_coverage_missing_dependency_not_exercised():
    report = build_coverage_report(
        "needs-woo", "1.0", activation_status="activation_failed",
        contracts=[{"entry_kind": "ajax", "action": "x"}],
        dependencies={"requires_plugins": ["woocommerce"],
                      "hard_dependencies": ["woocommerce"]},
        active_plugins=[],
    )
    assert report["verdict"] == "not_exercised"
    assert "woocommerce" in report["missing_dependencies"]
    assert report["silent_complete"] is False


def test_coverage_complete_and_partial():
    complete = build_coverage_report(
        "ok", "1.0", activation_status="ok",
        contracts=[{"entry_kind": "ajax", "action": "save"}],
        probed_actions=["save"], roles_ok=["subscriber"],
        dependencies={"hard_dependencies": []},
    )
    assert complete["verdict"] == "complete"
    partial = build_coverage_report(
        "ok", "1.0", activation_status="ok",
        contracts=[{"entry_kind": "ajax", "action": "save"},
                   {"entry_kind": "rest", "action": "ns/v1/items"}],
        probed_actions=["save"], roles_ok=["subscriber"],
        roles_login_failed=["customer"],
        dependencies={"hard_dependencies": []},
    )
    assert partial["verdict"] == "partial"
    assert partial["unprobed_routes"]