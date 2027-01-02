"""Runtime gate tests for the EchoSpider PHP introspection agent.

Disposable WordPress lab: downloads a pinned WordPress core into a temp dir,
installs the introspection plugin as an mu-plugin, boots PHP's built-in
server on loopback with the SQLite drop-in, and exercises the permission
gate over real HTTP. No Docker required. Everything is created under a
temp directory and deleted afterwards.

Scenarios (constants are rewritten in wp-config.php per scenario and the
server restarted, since PHP constants are immutable per process):
  lab_undefined      WP_ECHOSPIDER_LAB undefined          -> 404, no leaks
  lab_false          WP_ECHOSPIDER_LAB = false            -> 404, no leaks
  no_token_anon      lab on, no token configured, anon    -> 403, no leaks
  no_token_subscriber lab on, no token, subscriber cookie -> 403, no leaks
  no_token_admin     lab on, no token, admin cookie       -> 200 + data
  token_valid        token set, valid X-Echospider-Lab-Token -> 200 + data
  token_invalid      token set, wrong token, anon         -> 403, no leaks
  token_missing      token set, no header, anon           -> 403, no leaks
  token_admin_fallback token set, admin cookie, no header -> 200 + data

Env overrides: ECHOSPIDER_LAB_WP_VERSION (default 6.8.3),
ECHOSPIDER_LAB_KEEP (keep temp dir for debugging).
Run directly:  python tests/lab/echospider_gate_lab.py
Or via pytest: tests/test_echospider_gate_lab.py (skips without php/network).
"""
from __future__ import annotations

import http.cookiejar
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PLUGIN = ROOT / "tools" / "echospider" / "php" / "echospider-introspection.php"
WP_ZIP_URL = "https://wordpress.org/wordpress-{v}.zip"
SQLITE_PLUGIN_ZIP = "https://downloads.wordpress.org/plugin/sqlite-database-integration.zip"
ADMIN_USER, ADMIN_PASS = "lab_admin", "LabAdmin-pass-9f3!"
SUB_USER, SUB_PASS = "lab_sub", "LabSub-pass-9f3!"
LAB_TOKEN = "lab-token-test-9f3c1e"
LEAK_MARKERS = [
    "wp_ajax_", "echospider_introspect", "active_plugins", "rest_routes",
    "ajax_priv", "localized_scripts", "get_stylesheet", "Fatal error",
    "Parse error", "Warning:", "Notice:", "Deprecated:",
]

WP_CONFIG_TEMPLATE = """<?php
define('DB_NAME', 'wp');
define('DB_USER', 'root');
define('DB_PASSWORD', '');
define('DB_HOST', 'localhost');
define('DB_CHARSET', 'utf8');
define('DB_COLLATE', '');
define('DB_PATH', __DIR__ . '/wp-content/database/db.sqlite');
$table_prefix = 'wp_';
define('AUTH_KEY', 'gate-lab-auth-key-9f3c1e');
define('SECURE_AUTH_KEY', 'gate-lab-secure-auth-key-9f3c1e');
define('LOGGED_IN_KEY', 'gate-lab-logged-in-key-9f3c1e');
define('NONCE_KEY', 'gate-lab-nonce-key-9f3c1e');
define('AUTH_SALT', 'gate-lab-auth-salt-9f3c1e');
define('SECURE_AUTH_SALT', 'gate-lab-secure-auth-salt-9f3c1e');
define('LOGGED_IN_SALT', 'gate-lab-logged-in-salt-9f3c1e');
define('NONCE_SALT', 'gate-lab-nonce-salt-9f3c1e');
define('WP_DEBUG', false);
{extra_constants}
if (!defined('ABSPATH')) define('ABSPATH', __DIR__ . '/');
require_once ABSPATH . 'wp-settings.php';
"""


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _download(url: str, dest: Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "echospider-gate-lab"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as fh:
        shutil.copyfileobj(resp, fh, length=1024 * 256)


def _bootstrap(lab_dir: Path, wp_version: str) -> Path:
    """Download WordPress + SQLite drop-in; return wordpress/ dir."""
    wp_dir = lab_dir / "wordpress"
    cache = Path(os.environ.get("ECHOSPIDER_LAB_CACHE", lab_dir / ".cache"))
    cache.mkdir(parents=True, exist_ok=True)
    wp_zip = cache / f"wordpress-{wp_version}.zip"
    if not wp_zip.is_file():
        _download(WP_ZIP_URL.format(v=wp_version), wp_zip)
    with zipfile.ZipFile(wp_zip) as zf:
        zf.extractall(lab_dir)
    lite_zip = cache / "sqlite-database-integration.zip"
    if not lite_zip.is_file():
        _download(SQLITE_PLUGIN_ZIP, lite_zip)
    with zipfile.ZipFile(lite_zip) as zf:
        zf.extractall(lab_dir / "sqlite-src")
    src = lab_dir / "sqlite-src" / "sqlite-database-integration"
    (wp_dir / "wp-content" / "plugins" / "sqlite-database-integration").mkdir(
        parents=True, exist_ok=True)
    shutil.copytree(src, wp_dir / "wp-content" / "plugins" / "sqlite-database-integration",
                    dirs_exist_ok=True)
    # The SQLite drop-in must live in wp-content/ (WP_CONTENT_DIR/db.php);
    # its fallback path resolves plugins/ relative to its own directory.
    shutil.copy2(src / "db.copy", wp_dir / "wp-content" / "db.php")
    # Pre-create the SQLite data dir + file: the drop-in's mkdir path fails
    # on some PHP builds ("Failed to create the SQLite database directory").
    db_dir = wp_dir / "wp-content" / "database"
    db_dir.mkdir(parents=True, exist_ok=True)
    (db_dir / "db.sqlite").touch(exist_ok=True)
    (db_dir / ".htaccess").write_text("Deny from all" + chr(10), encoding="utf-8")
    (db_dir / "index.php").write_text("<?php // Silence is golden." + chr(10), encoding="utf-8")
    # Introspection agent as mu-plugin (always loaded, like production lab use).
    mu = wp_dir / "wp-content" / "mu-plugins"
    mu.mkdir(parents=True, exist_ok=True)
    shutil.copy2(PLUGIN, mu / "echospider-introspection.php")
    return wp_dir


def _write_config(wp_dir: Path, constants: dict[str, str]) -> None:
    extra = chr(10).join(f"define('{k}', {v});" for k, v in constants.items())
    (wp_dir / "wp-config.php").write_text(
        WP_CONFIG_TEMPLATE.format(extra_constants=extra), encoding="utf-8")


def _probe_server(port: int) -> bool:
    # TCP-connect-only probe: startup just needs "listening". An HTTP
    # probe is unreliable here — the first /wp-login.php render can take
    # >2s on a slow/AV-scanned machine, so recv timed out forever even
    # though the server was up. Closing immediately frees the
    # single-threaded PHP server for the real requests (180s timeouts).
    import socket as _sock
    try:
        with _sock.create_connection(("127.0.0.1", port), timeout=2):
            return True
    except OSError:
        return False


def _start_server(wp_dir: Path, port: int) -> subprocess.Popen:
    php = shutil.which("php") or "php"
    err_path = Path(tempfile.gettempdir()) / f"echospider-gate-lab-{port}.err.log"
    err_fh = open(err_path, "wb")
    proc = subprocess.Popen(
        [php, "-d", "display_errors=0", "-S", f"127.0.0.1:{port}", "-t", str(wp_dir)],
        cwd=str(wp_dir), stdout=subprocess.DEVNULL, stderr=err_fh,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    deadline = time.time() + 30
    last_err = ""
    while time.time() < deadline:
        if _probe_server(port):
            return proc
        if proc.poll() is not None:
            break
        time.sleep(0.3)
    err_fh.flush()
    try:
        last_err = err_path.read_text(encoding="utf-8", errors="replace")[-2000:]
    except OSError:
        last_err = ""
    proc.kill()
    raise RuntimeError(f"lab server did not start (php stderr tail): {last_err!r}")


def _request(port: int, method: str, path: str, headers: dict | None = None,
             data: bytes | None = None) -> tuple[int, dict, str]:
    url = f"http://127.0.0.1:{port}{path}"
    req = urllib.request.Request(url, data=data, method=method,
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=180) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read().decode("utf-8", "replace")


def _login_cookie(port: int, user: str, password: str) -> str:
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    form = urllib.parse.urlencode({
        "log": user, "pwd": password, "wp-submit": "Log In",
        "redirect_to": "/", "testcookie": "1",
    }).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/wp-login.php", data=form, method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "Cookie": "wordpress_test_cookie=WP+Cookie+check"})
    body = ""
    try:
        with opener.open(req, timeout=180) as resp:
            status = resp.status
            body = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        status = exc.code
        body = exc.read().decode("utf-8", "replace")
    auth = [f"{c.name}={c.value}" for c in jar
            if c.name.startswith("wordpress_") and "test_cookie" not in c.name]
    if status not in (200, 302) or not any("logged_in" in c for c in auth):
        text = re.sub(r"<[^>]+>", " ", body)
        text = " ".join(text.split())
        raise RuntimeError(
            f"login failed for {user}: HTTP {status}, cookies={[c.name for c in jar]}, body={text[:300]!r}")
    return "; ".join(auth)


def _rest_nonce(port: int, cookie: str) -> str:
    """Mint a wp_rest nonce for cookie-authenticated REST calls.

    WordPress REST treats a cookie request without X-WP-Nonce as
    unauthenticated (rest_cookie_check_errors), so the lab must send one.
    Scraped from an authenticated page when available; otherwise computed
    deterministically from the fixed lab salts (wp_create_nonce formula).
    """
    for path in ("/wp-admin/", "/wp-admin/profile.php", "/wp-admin/post-new.php"):
        status, _, body = _request(port, "GET", path, headers={"Cookie": cookie})
        m = re.search(r'"nonce":"([0-9a-f]{10})"', body)
        if m:
            return m.group(1)
    return _compute_rest_nonce(cookie)


def _compute_rest_nonce(cookie: str) -> str:
    """wp_create_nonce('wp_rest') without a server round-trip.

    Nonce = substr(hash_hmac(md5, tick|action|uid|token, NONCE_KEY.NONCE_SALT), -12, 10).
    The login cookie carries user|expiry|token|hash, and the lab salts are
    fixed in wp-config, so this is exact. tick turns over every 12h; the
    previous tick is accepted too, and we send the current one.
    """
    import hashlib
    import hmac as hmac_mod
    import math
    pairs = dict(pair.split("=", 1) for pair in cookie.split("; ") if "=" in pair)
    logged = urllib.parse.unquote(next(v for k, v in pairs.items() if "logged_in" in k))
    user_login, _expiry, token, _h = logged.split("|")
    # uid lookup needs a DB path; derive from lab temp via env-independent glob is
    # fragile, so callers pass uid through the cookie user login -> resolve here
    # by scanning the lab DBs created by this process is avoided: the nonce
    # formula needs the numeric uid, recovered from the sqlite file path
    # stored in the module-level cache set by _bootstrap.
    uid = _LAB_UIDS.get(user_login)
    if uid is None:
        raise RuntimeError(f"unknown lab user {user_login!r} for nonce computation")
    tick = math.ceil(time.time() / 43200)
    msg = f"{tick}|wp_rest|{uid}|{token}"
    digest = hmac_mod.new(b"gate-lab-nonce-key-9f3c1egate-lab-nonce-salt-9f3c1e",
                          msg.encode(), hashlib.md5).hexdigest()
    return digest[-12:-2]


_LAB_UIDS: dict[str, int] = {}

def _auth_entry(port: int, cookie: str) -> dict[str, str]:
    return {"cookie": cookie, "nonce": _rest_nonce(port, cookie)}


def _auth_headers(entry: dict[str, str]) -> dict[str, str]:
    return {"Cookie": entry["cookie"], "X-WP-Nonce": entry["nonce"]}


def _wp_password_hash(password: str) -> str:
    """Hash with the same PHP WordPress uses (password_hash bcrypt)."""
    php = shutil.which("php") or "php"
    code = "echo password_hash($argv[1], PASSWORD_BCRYPT);"
    out = subprocess.run([php, "-r", code, "--", password],
                         capture_output=True, text=True, timeout=30)
    digest = out.stdout.strip()
    if out.returncode != 0 or not digest.startswith("$2y$"):
        raise RuntimeError(f"password_hash failed: {out.stderr[:200]}")
    return digest


def _create_subscriber_sqlite(wp_dir: Path) -> None:
    """Create the subscriber directly in SQLite (deterministic)."""
    import sqlite3

    db = wp_dir / "wp-content" / "database" / "db.sqlite"
    con = sqlite3.connect(str(db))
    try:
        cur = con.cursor()
        cur.execute("SELECT ID FROM wp_users WHERE user_login = ?", (SUB_USER,))
        if cur.fetchone():
            return
        cur.execute(
            "INSERT INTO wp_users (user_login, user_pass, user_nicename, user_email,"
            " user_url, user_registered, user_status, display_name)"
            " VALUES (?, ?, ?, ?, '', datetime('now'), 0, ?)",
            (SUB_USER, _wp_password_hash(SUB_PASS), SUB_USER, "sub@example.test", SUB_USER))
        user_id = cur.lastrowid
        caps = 'a:1:{s:12:"subscriber";b:1;}'
        cur.execute(
            "INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (?, 'wp_capabilities', ?)",
            (user_id, caps))
        cur.execute(
            "INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES (?, 'wp_user_level', '0')",
            (user_id,))
        con.commit()
    finally:
        con.close()


def _record_uids(wp_dir: Path) -> None:
    import sqlite3
    db = wp_dir / "wp-content" / "database" / "db.sqlite"
    con = sqlite3.connect(str(db))
    try:
        for uid, login in con.execute("SELECT ID, user_login FROM wp_users"):
            _LAB_UIDS[login] = int(uid)
    finally:
        con.close()

def _install(wp_dir: Path, port: int) -> dict[str, str]:
    """First-run WP install via the web installer, then create a subscriber."""
    status, _, body = _request(port, "GET", "/wp-admin/install.php?step=1")
    m = re.search(r'name="language"[^>]*value="([^"]+)"', body)
    language = m.group(1) if m else ""
    status, _, body = _request(port, "POST", "/wp-admin/install.php?step=2", data=urllib.parse.urlencode({
        "weblog_title": "Gate Lab", "user_name": ADMIN_USER, "admin_password": ADMIN_PASS,
        "admin_password2": ADMIN_PASS, "admin_email": "admin@example.test",
        "pw_weak": "1", "blog_public": "0", "language": language,
    }).encode(), headers={"Content-Type": "application/x-www-form-urlencoded"})
    if "Success" not in body:
        raise RuntimeError(f"WP install failed: HTTP {status}: {body[:300]}")
    admin_cookie = _login_cookie(port, ADMIN_USER, ADMIN_PASS)
    _create_subscriber_sqlite(wp_dir)
    _record_uids(wp_dir)
    admin_entry = _auth_entry(port, admin_cookie)
    # Sanity: cookie+nonce auth must work over REST (admin scenarios).
    status, _, body = _request(port, "GET", "/?rest_route=/wp/v2/users/me",
                               headers=_auth_headers(admin_entry))
    if status != 200 or ADMIN_USER not in body:
        raise RuntimeError(
            f"admin cookie REST auth broken: HTTP {status}: {body[:200]}; "
            f"cookie={admin_cookie[:120]!r}")
    return {"admin": admin_entry}


def _introspect(port: int, headers: dict | None = None) -> tuple[int, str]:
    status, _, body = _request(port, "GET", "/?rest_route=/echospider/v1/introspect",
                               headers=headers or {})
    return status, body


def _assert_no_leaks(name: str, body: str) -> None:
    for marker in LEAK_MARKERS:
        assert marker not in body, f"{name}: response leaks {marker!r}"


def _assert_introspection_data(name: str, body: str) -> None:
    doc = json.loads(body)
    for key in ("agent", "ajax_priv", "ajax_nopriv", "rest_routes", "roles",
                "active_plugins", "active_theme"):
        assert key in doc, f"{name}: missing key {key}"
    assert doc["agent"] == "echospider"
    assert "administrator" in doc["roles"]


SCENARIOS = [
    # name, constants in wp-config, request headers builder, expected status
    ("lab_undefined", {}, lambda c: {}, 404),
    ("lab_false", {"WP_ECHOSPIDER_LAB": "false"}, lambda c: {}, 404),
    ("no_token_anon", {"WP_ECHOSPIDER_LAB": "true"}, lambda c: {}, 403),
    ("no_token_subscriber", {"WP_ECHOSPIDER_LAB": "true"},
     lambda c: _auth_headers(c["subscriber"]), 403),
    ("no_token_admin", {"WP_ECHOSPIDER_LAB": "true"},
     lambda c: _auth_headers(c["admin"]), 200),
    ("token_valid", {"WP_ECHOSPIDER_LAB": "true", "ECHOSPIDER_LAB_TOKEN": repr(LAB_TOKEN)},
     lambda c: {"X-Echospider-Lab-Token": LAB_TOKEN}, 200),
    ("token_invalid", {"WP_ECHOSPIDER_LAB": "true", "ECHOSPIDER_LAB_TOKEN": repr(LAB_TOKEN)},
     lambda c: {"X-Echospider-Lab-Token": "wrong-token"}, 403),
    ("token_missing", {"WP_ECHOSPIDER_LAB": "true", "ECHOSPIDER_LAB_TOKEN": repr(LAB_TOKEN)},
     lambda c: {}, 403),
    ("token_admin_fallback",
     {"WP_ECHOSPIDER_LAB": "true", "ECHOSPIDER_LAB_TOKEN": repr(LAB_TOKEN)},
     lambda c: _auth_headers(c["admin"]), 200),
]


def _stop(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def run_gate_lab(verbose: bool = True) -> dict[str, dict]:
    wp_version = os.environ.get("ECHOSPIDER_LAB_WP_VERSION", "6.8.3")
    keep = bool(os.environ.get("ECHOSPIDER_LAB_KEEP"))
    lab_dir = Path(tempfile.mkdtemp(prefix="echospider-gate-lab-"))
    results: dict[str, dict] = {}
    proc: subprocess.Popen | None = None
    try:
        wp_dir = _bootstrap(lab_dir, wp_version)
        _write_config(wp_dir, {"WP_ECHOSPIDER_LAB": "true"})
        port = _free_port()
        proc = _start_server(wp_dir, port)
        cookies = _install(wp_dir, port)
        cookies["subscriber"] = _auth_entry(port, _login_cookie(port, SUB_USER, SUB_PASS))
        if verbose:
            print(f"lab up at http://127.0.0.1:{port} (WP {wp_version})", file=sys.stderr)

        group: dict[str, list] = {}
        for name, constants, headers_for, expected in SCENARIOS:
            group.setdefault(tuple(sorted(constants.items())), []).append(
                (name, headers_for, expected))

        for constants_tuple, cases in group.items():
            _write_config(wp_dir, dict(constants_tuple))
            _stop(proc)
            time.sleep(0.5)
            # Reuse the same port: siteurl/home are baked in at install, so a
            # new port would break login redirects and cookie auth.
            proc = _start_server(wp_dir, port)
            # Fresh logins against this process (cookies minted by an
            # earlier process's installer session are not reused).
            cookies["admin"] = _auth_entry(port, _login_cookie(port, ADMIN_USER, ADMIN_PASS))
            cookies["subscriber"] = _auth_entry(port, _login_cookie(port, SUB_USER, SUB_PASS))
            for name, headers_for, expected in cases:
                status, body = _introspect(port, headers_for(cookies))
                record = {"status": status, "expected": expected, "ok": status == expected}
                results[name] = record
                try:
                    assert status == expected, f"HTTP {status} != {expected}: {body[:200]}"
                    if expected == 200:
                        _assert_introspection_data(name, body)
                    else:
                        _assert_no_leaks(name, body)
                except AssertionError as exc:
                    record["ok"] = False
                    record["error"] = str(exc)
                if verbose:
                    print(f"[{'PASS' if record['ok'] else 'FAIL'}] {name}: HTTP {status} "
                          f"(expected {expected})", file=sys.stderr)
                    if not record["ok"]:
                        print(f"    body[:300]: {body[:300]!r}", file=sys.stderr)
        failed = [n for n, r in results.items() if not r["ok"]]
        if failed:
            raise AssertionError(f"gate lab failures: {failed}")
        return results
    finally:
        _stop(proc)
        if keep:
            print(f"lab kept at {lab_dir}", file=sys.stderr)
        else:
            shutil.rmtree(lab_dir, ignore_errors=True)


if __name__ == "__main__":
    run_gate_lab()
    print("echospider gate lab: all scenarios passed")
