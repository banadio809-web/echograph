import sqlite3

import duckdb

from cog3_graph.duckdb_bridge import (
    attach_sqlite_ro,
    build_central,
    discover_stores,
    health_check,
    prove_cross_store,
)


def _make_plugin(root, flavor="50 Vanilla", slug="demo-plugin"):
    base = root / flavor / slug
    (base / "cog3").mkdir(parents=True)
    (base / "cog4").mkdir(parents=True)
    (base / "cog6").mkdir(parents=True)
    c = sqlite3.connect(str(base / "cog3" / "code_graph.db"))
    c.execute(
        "CREATE TABLE entry_points (id INTEGER, hook_type TEXT, hook_name TEXT, "
        "callback_symbol_id INTEGER, auth_context TEXT, permission_callback TEXT)"
    )
    c.execute("INSERT INTO entry_points VALUES (1,'wp_ajax_nopriv_demo','demo_action',NULL,'public',NULL)")
    c.commit()
    c.close()
    c = sqlite3.connect(str(base / "cog4" / "gates.db"))
    c.execute(
        "CREATE TABLE candidate_paths (id TEXT, class_id TEXT, canonical_file TEXT, "
        "line INTEGER, sink_node TEXT, hook TEXT, status TEXT)"
    )
    c.execute(
        "INSERT INTO candidate_paths VALUES ('c1','sql_injection','demo.php',42,"
        "'wpdb_query','demo_action','OPEN')"
    )
    c.execute("INSERT INTO candidate_paths VALUES ('c2','xss','demo.php',7,'echo','nohook','CLOSED')")
    c.commit()
    c.close()
    c = sqlite3.connect(str(base / "cog6" / "workflow.db"))
    c.execute("CREATE TABLE findings (finding_id TEXT, plugin_slug TEXT, state TEXT, dedupe_verdict TEXT)")
    c.execute("INSERT INTO findings VALUES ('f1','demo-plugin','OPEN','DEDUPE_CLEAR')")
    c.commit()
    c.close()
    return base


def _make_lab(root):
    db = root / "wp-content" / "database" / ".ht.sqlite"
    db.parent.mkdir(parents=True)
    c = sqlite3.connect(str(db))
    c.execute("CREATE TABLE wp_users (ID INTEGER, user_login TEXT, user_pass TEXT, user_email TEXT)")
    c.execute("CREATE TABLE wp_usermeta (umeta_id INTEGER, user_id INTEGER, meta_key TEXT, meta_value TEXT)")
    c.execute("CREATE TABLE wp_options (option_id INTEGER, option_name TEXT, option_value TEXT)")
    c.execute("INSERT INTO wp_users VALUES (1,'echospider_admin','SECRET_HASH','a@example.invalid')")
    c.execute("INSERT INTO wp_usermeta VALUES (1,1,'wp_capabilities','a:1:{s:13:administrator;b:1;}')")
    c.execute("INSERT INTO wp_options VALUES (1,'siteurl','http://127.0.0.1:8089')")
    c.commit()
    c.close()
    return db


def test_health_check_missing_and_corrupt(tmp_path):
    missing = health_check(tmp_path / "nope.db")
    assert missing["ok"] is False and missing["error"] == "missing"
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"not a database at all" * 64)
    report = health_check(bad)
    assert report["ok"] is False  # never raises


def test_bridge_build_join_and_no_password_leak(tmp_path):
    _make_plugin(tmp_path)
    lab = _make_lab(tmp_path)
    duck = tmp_path / "central.duckdb"
    manifest = build_central(tmp_path, duck, lab)
    assert manifest["health"]["ok"] == manifest["health"]["total"] == 5  # 3 cog DBs + lab listed twice-free + lab DB
    assert manifest["bridge_rows"]["entry_points"] == 1
    assert manifest["bridge_rows"]["candidates"] == 2
    assert manifest["bridge_rows"]["lab_users"] == 1
    proof = prove_cross_store(duck)
    assert proof["open_candidates"] == 1
    assert proof["open_candidates_with_entrypoint"] == 1
    assert proof["lab_users"] == 1
    con = duckdb.connect(str(duck), read_only=True)
    try:
        joined = con.execute("SELECT hook_name, auth_context FROM bridge.open_candidates_with_entrypoints").fetchone()
        assert joined == ("demo_action", "public")
        leaks = con.execute(
            "SELECT COUNT(*) FROM bridge.lab_users WHERE user_login LIKE '%SECRET%' "
            "OR roles LIKE '%SECRET%'"
        ).fetchone()[0]
        assert leaks == 0
        roles = con.execute("SELECT roles FROM bridge.lab_users").fetchone()[0]
        assert "administrator" in roles
    finally:
        con.close()


def test_attach_read_only_and_discovery_skips_backup(tmp_path):
    _make_plugin(tmp_path)
    backup = tmp_path / "_cog6_backup_pre_dedupe" / "demo-plugin" / "cog6"
    backup.mkdir(parents=True)
    c = sqlite3.connect(str(backup / "workflow.db"))
    c.execute("CREATE TABLE findings (finding_id TEXT)")
    c.commit()
    c.close()
    stores = discover_stores(tmp_path, lab_db=None)
    assert all("_cog6_backup" not in s["path"] for s in stores)
    con = duckdb.connect(":memory:")
    try:
        con.execute("LOAD sqlite")
        path = next(s["path"] for s in stores if s["kind"] == "cog3")
        assert attach_sqlite_ro(con, "cog3demo", path) is True
        assert con.execute("SELECT COUNT(*) FROM cog3demo.entry_points").fetchone()[0] == 1
    finally:
        con.close()
