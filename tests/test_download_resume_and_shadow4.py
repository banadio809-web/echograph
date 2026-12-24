"""Download range-resume/eviction + shadow-3 precision/recall (2026-12-20).

Shadow-3 (20 targets, work/wp-audit-harness-shadow2-2026-12-19.md):
125 open on known-clean/gated plugins, paid-member outlier 31, and 0 open
on APEX-plausible metasync/wp-letsencrypt-ssl/user-verification/toocheke.
Root recall cause: WP.org last_updated format unparseable -> Patchstack
standard skipped -> only Wordfence slow-down classes scanned.
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
import urllib.error
import urllib.request
import zipfile
from datetime import date
from pathlib import Path
from unittest import mock

from cog1_intake.errors import FetchError, UnsafeArchiveError
from cog1_intake.fetcher import (
    download_zip,
    evict_cached_zip,
    is_valid_zip_archive,
    validate_zip_archive,
)
from cog2_eligibility import evaluate_plugin, load_policy_bundle
from cog2_eligibility.policy_loader import parse_iso_date
from cog4_gates.engines.builtin_scanner import scan_workspace_builtin
from cog4_gates.gates import evaluate_all_gates
from cog4_gates.models import CandidatePath
from wp_audit_harness.batch import BatchConfig, MetadataCache, run_batch

REPO_ROOT = Path(__file__).resolve().parent.parent


def _zip_bytes(payload: str = "<?php echo 1;") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("demo/demo.php", payload * 200)
    return buf.getvalue()


class _Resp:
    def __init__(self, body: bytes, status: int = 200, headers: dict | None = None):
        self._buf = io.BytesIO(body)
        self.status = status
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _range_server(data: bytes, *, truncate_first: int = 0, ignore_range: bool = False):
    """Fake urlopen honouring Range; optionally truncates early chunks."""
    calls: list[str] = []
    state = {"n": 0}

    def fake(req, timeout=None):
        rng = req.headers.get("Range", "")
        calls.append(rng)
        state["n"] += 1
        if ignore_range:
            return _Resp(data, 200, {"Content-Length": str(len(data))})
        start_s, end_s = rng.removeprefix("bytes=").split("-")
        start, end = int(start_s), int(end_s)
        if start >= len(data):
            raise urllib.error.HTTPError(
                req.full_url, 416, "Range Not Satisfiable",
                {"Content-Range": f"bytes */{len(data)}"}, None,
            )
        end = min(end, len(data) - 1)
        body = data[start:end + 1]
        if state["n"] <= truncate_first:
            body = body[: max(1, len(body) // 3)]  # proxy truncation
        return _Resp(body, 206, {
            "Content-Range": f"bytes {start}-{end}/{len(data)}",
            "Content-Length": str(len(body)),
        })

    return fake, calls


class TestDownloadResume(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.data = _zip_bytes()
        self.dest = self.root / "demo.1.0.zip"
        self.url = "https://downloads.wordpress.org/plugin/demo.1.0.zip"

    def tearDown(self):
        self.tmp.cleanup()

    def test_range_chunks_assemble_and_validate(self):
        fake, calls = _range_server(self.data)
        with mock.patch.object(urllib.request, "urlopen", fake):
            sha = download_zip(self.url, self.dest, chunk_bytes=64)
        self.assertEqual(self.dest.read_bytes(), self.data)
        self.assertFalse((self.root / "demo.1.0.zip.part").exists())
        self.assertEqual(len(sha), 64)
        self.assertGreater(len(calls), 2)
        self.assertEqual(calls[0], "bytes=0-63")

    def test_truncated_chunks_resume_from_part(self):
        fake, calls = _range_server(self.data, truncate_first=3)
        with mock.patch.object(urllib.request, "urlopen", fake):
            download_zip(self.url, self.dest, chunk_bytes=128)
        self.assertEqual(self.dest.read_bytes(), self.data)

    def test_preexisting_part_resumes(self):
        part = self.root / "demo.1.0.zip.part"
        part.write_bytes(self.data[:100])
        fake, calls = _range_server(self.data)
        with mock.patch.object(urllib.request, "urlopen", fake):
            download_zip(self.url, self.dest, chunk_bytes=128)
        self.assertEqual(calls[0], "bytes=100-227")
        self.assertEqual(self.dest.read_bytes(), self.data)

    def test_server_ignoring_range_restarts_not_appends(self):
        part = self.root / "demo.1.0.zip.part"
        part.write_bytes(self.data[:50])
        fake, _ = _range_server(self.data, ignore_range=True)
        with mock.patch.object(urllib.request, "urlopen", fake):
            download_zip(self.url, self.dest, chunk_bytes=128)
        self.assertEqual(self.dest.read_bytes(), self.data)

    def test_416_with_complete_part_validates(self):
        part = self.root / "demo.1.0.zip.part"
        part.write_bytes(self.data)
        fake, _ = _range_server(self.data)
        with mock.patch.object(urllib.request, "urlopen", fake):
            download_zip(self.url, self.dest, chunk_bytes=128)
        self.assertEqual(self.dest.read_bytes(), self.data)

    def test_invalid_completed_download_evicted(self):
        garbage = b"PK\x03\x04" + b"x" * 500
        fake, _ = _range_server(garbage)
        with mock.patch.object(urllib.request, "urlopen", fake):
            with self.assertRaises(FetchError):
                download_zip(self.url, self.dest, chunk_bytes=128)
        self.assertFalse(self.dest.exists())
        self.assertFalse((self.root / "demo.1.0.zip.part").exists())

    def test_poisoned_cached_dest_evicted_and_refetched(self):
        self.dest.write_bytes(self.data[:40])  # truncated cache entry
        fake, _ = _range_server(self.data)
        with mock.patch.object(urllib.request, "urlopen", fake):
            download_zip(self.url, self.dest, chunk_bytes=128)
        self.assertEqual(self.dest.read_bytes(), self.data)

    def test_valid_cached_dest_is_cache_hit_no_network(self):
        self.dest.write_bytes(self.data)
        with mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("network")
        ):
            sha = download_zip(self.url, self.dest)
        self.assertEqual(len(sha), 64)

    def test_validate_zip_rejects_truncated_and_empty(self):
        bad = self.root / "bad.zip"
        bad.write_bytes(self.data[: len(self.data) // 2])
        with self.assertRaises(UnsafeArchiveError):
            validate_zip_archive(bad)
        self.assertFalse(is_valid_zip_archive(bad))
        empty = self.root / "empty.zip"
        with zipfile.ZipFile(empty, "w"):
            pass
        self.assertFalse(is_valid_zip_archive(empty))
        self.assertTrue(evict_cached_zip(bad))
        self.assertFalse(evict_cached_zip(bad))


class TestBatchCacheEviction(unittest.TestCase):
    def test_poisoned_cache_evicted_offline_miss_and_local_zip_kept(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cache = MetadataCache(root / "cache", offline=True)
            (cache.dir / "demo.json").write_text(json.dumps({
                "slug": "demo", "version": "1.0.0", "active_installs": 5000,
                "last_updated": "2026-12-19 2:59am GMT",
                "download_link": "https://downloads.wordpress.org/plugin/demo.1.0.0.zip",
                "wp_org_listed": True, "fetched_at_epoch": 9999999999,
            }), encoding="utf-8")
            zips = root / "cache" / "zips"
            zips.mkdir(parents=True)
            poisoned = zips / "demo.1.0.0.zip"
            poisoned.write_bytes(_zip_bytes()[:30])
            result = run_batch(BatchConfig(
                out_dir=root / "out", cache_dir=root / "cache",
                queue=[{"slug": "demo"}], offline=True, as_of="2026-12-19",
            ))
            self.assertFalse(poisoned.exists(), "poisoned cache must be evicted")
            self.assertEqual(len(result.errors), 1)
            self.assertIn("offline zip cache miss", result.errors[0]["error"])

            local = root / "local.zip"
            local.write_bytes(b"not a zip")
            result2 = run_batch(BatchConfig(
                out_dir=root / "out2", cache_dir=root / "cache",
                queue=[{"slug": "demo", "zip_path": str(local)}],
                offline=True, as_of="2026-12-19",
            ))
            self.assertTrue(local.exists(), "user-supplied zip must not be deleted")
            self.assertIn("not a valid zip", result2.errors[0]["error"])


def _cand(class_id, snippet, context="", source="$_POST", file="includes/x.php"):
    return CandidatePath(
        id="c1", class_id=class_id, engine="builtin", canonical_file=file,
        line=1, source_node=source, intermediates=[], sink_node=snippet,
        snippet=snippet, context=context,
    )


class TestPrecisionGates(unittest.TestCase):
    def assertKilled(self, cand):
        self.assertTrue(evaluate_all_gates(cand).killed, cand.snippet)

    def assertOpen(self, cand):
        self.assertFalse(evaluate_all_gates(cand).killed, cand.snippet)

    def test_unverified_outlier_shapes_remain_open(self):
        # JSON encoding alone does not prove a safe HTML/JavaScript output context.
        self.assertOpen(_cand("xss", "echo 'var d = ' . wp_json_encode( $data ) . ';';"))
        # A filter or custom helper is not proof of context-correct escaping.
        self.assertOpen(_cand("xss", "$output .= apply_filters( 'x_label', __( 'Go', 'p' ), $s );"))
        self.assertOpen(_cand("xss", "$output .= $this->row_actions( $actions );",
                              source="stored:$item["))
        self.assertOpen(_cand("xss",
            "$output .= '<span>' . pms_sanitize_date( $m['start_date'] ) . '</span>';",
            source="stored:$item["))
        self.assertOpen(_cand("arbitrary_options_update",
                              "update_option( self::$plugin_option_key, 'no' );",
                              source="$_GET"))
        self.assertKilled(_cand("privilege_escalation",
                                "add_role( $new_role, $title, array( 'read' => true ) );"))
        self.assertKilled(_cand("privilege_escalation", "wp_set_current_user( 0 );",
                                source="$_REQUEST"))
        self.assertOpen(_cand(
            "privilege_escalation", "wp_set_auth_cookie($user_id);",
            context="// enclosing_function: acme_register_extra_fields\n"
                    "$user_data['ID'] = $user_id;"))

    def test_static_sql_kills_and_unverified_stored_unserialize_stays_open(self):
        self.assertKilled(_cand("sql_injection",
            '$n = (int) $wpdb->get_var( "SELECT count(*) FROM {$wpdb->posts}" );'))
        self.assertKilled(_cand("sql_injection",
            '$wpdb->query("TRUNCATE TABLE " . esc_sql($table));',
            context="$table = $wpdb->prefix . 'acme_entries';"))
        # A storage read without a verified attacker-controlled write edge is not
        # proof of untrusted serialized input; keep this candidate open.
        self.assertOpen(_cand("unserialize",
                              "$signup->meta = unserialize( $signup->meta );",
                              source="stored:$wpdb->get_row("))
        self.assertKilled(_cand("local_file_inclusion",
                                "include $this->plugin->dir( 'iframe-inner.php' );",
                                source="WP_REST_Request"))

    def test_option_name_context_resolution_killed(self):
        self.assertKilled(_cand(
            "arbitrary_options_update",
            "update_option( 'pmpro_' . $setting, sanitize_text_field( $_REQUEST[ $setting ] ) );",
            context="$settings_to_save = [ 'a_title', 'b_desc' ];\n"
                    "foreach ( $settings_to_save as $setting ) {",
            source="$_REQUEST"))
        self.assertKilled(_cand(
            "arbitrary_options_update", "update_option( $offer_key, 'hide' );",
            context="$offer_key = 'acme_promotional_offer_notice';"))
        self.assertKilled(_cand(
            "arbitrary_options_update",
            "update_site_option( $this->key( 'time' ), $time );", source="$_GET"))

    def test_real_shapes_stay_open(self):
        self.assertOpen(_cand("xss", "echo $_GET['q'];", source="$_GET"))
        self.assertOpen(_cand("xss", "echo get_post_meta(get_the_ID())['custom_post_header'][0] ?? '';",
                              source="stored:get_post_meta("))
        self.assertOpen(_cand("xss", "$output .= $user_input;"))
        self.assertOpen(_cand("unserialize", "$x = unserialize( $_POST['data'] );"))
        self.assertOpen(_cand("unserialize", "$x = unserialize( $data );"))
        self.assertOpen(_cand("sql_injection",
            "$wpdb->query(\"SELECT * FROM wp_users WHERE name = '\" . $_GET['n'] . \"'\");",
            source="$_GET"))
        self.assertOpen(_cand("arbitrary_options_update",
                              "update_option( $_POST['option'], $_POST['value'] );"))
        self.assertOpen(_cand("privilege_escalation",
                              "wp_set_auth_cookie( $_GET['user_id'] );", source="$_GET"))
        self.assertOpen(_cand("privilege_escalation",
                              "add_role( 'x', 'X', array( 'manage_options' => true ) );"))
        self.assertOpen(_cand("local_file_inclusion", "include $_GET['template'];",
                              source="$_GET"))


class TestRecallScanner(unittest.TestCase):
    def _scan(self, code, eligible=None):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "plugin.php").write_text(code, encoding="utf-8")
            return scan_workspace_builtin(root, eligible_classes=eligible)

    def test_upload_weak_token_secret_disclosure_surface(self):
        code = """<?php
function save_audio($post_id) {
    if (!empty($_FILES['comic_audio']['name'])) {
        $upload = wp_upload_bits($_FILES['comic_audio']['name'], null,
            file_get_contents($_FILES['comic_audio']['tmp_name']));
    }
}
$magic_login_key = md5(uniqid('', true));
$reverter = uniqid( 'wple' );
$file = uniqid() . '-cert.crt';
function app_password_field() {
    $app_password = get_option('acme-app-password', '');
    echo esc_attr($app_password);
}
"""
        cands = self._scan(code)
        classes = {(c.class_id, c.line) for c in cands}
        self.assertIn(("arbitrary_file_upload", 4), classes)
        self.assertIn(("broken_access_control", 8), classes)   # magic key
        self.assertIn(("broken_access_control", 9), classes)   # revert secret
        self.assertNotIn(("broken_access_control", 10), classes)  # filename
        self.assertIn(("info_disclosure", 13), classes)
        for c in cands:
            if c.class_id in ("arbitrary_file_upload", "broken_access_control",
                              "info_disclosure"):
                self.assertFalse(evaluate_all_gates(c).killed, c.snippet)

    def test_metasync_post_meta_echo_surfaces_with_patchstack_classes(self):
        code = ("<?php\nfunction get_header_snippet() {\n"
                " echo get_post_meta(get_the_ID())['custom_post_header'][0] ?? '';\n}\n")
        cands = self._scan(code, eligible={"stored_xss", "arbitrary_option_update"})
        xss = [c for c in cands if c.class_id == "xss"]
        self.assertEqual(len(xss), 1)
        self.assertFalse(evaluate_all_gates(xss[0]).killed)

    def test_multiline_prepare_statement_joined_and_killed(self):
        code = ("<?php\n$wpdb->query(\n $wpdb->prepare(\n"
                "  \"INSERT INTO {$wpdb->prefix}x VALUES (%d)\", $id ) );\n")
        cands = [c for c in self._scan(code) if c.class_id == "sql_injection"]
        self.assertEqual(len(cands), 1)
        self.assertIn("prepare", cands[0].snippet)
        self.assertTrue(evaluate_all_gates(cands[0]).killed)


class TestWpOrgDateRecall(unittest.TestCase):
    def test_wp_org_last_updated_formats_parse(self):
        self.assertEqual(parse_iso_date("2026-12-19 2:59am GMT"), date(2026, 12, 19))
        self.assertEqual(parse_iso_date("2026-12-19 11:59pm GMT"), date(2026, 12, 19))
        self.assertEqual(parse_iso_date("2026-12-19"), date(2026, 12, 19))

    def test_patchstack_standard_classes_restored_for_non_mvdp(self):
        # metasync-shaped: 6,000 installs, unlisted, WP.org date format.
        bundle = load_policy_bundle(REPO_ROOT / "policies", as_of=date(2026, 12, 19))
        dec = evaluate_plugin({
            "slug": "metasync", "version": "2.7.11", "active_installs": 6000,
            "last_updated": "2026-12-19 2:59am GMT", "is_wp_org_listed": True,
        }, bundle)
        self.assertIn("stored_xss", dec.eligible_classes)
        self.assertIn("sqli", dec.eligible_classes)
        self.assertTrue(any("PATCHSTACK_STD" in r for r in dec.reasons), dec.reasons)


if __name__ == "__main__":
    unittest.main()
