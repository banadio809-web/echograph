"""Perf regression tests for §7 efficiency fixes (biggest first).

Covers: single-pass tree hash+size, npm scope caching, Wordfence feed
single-fetch, bridge recycle ceiling alignment, php_texts threading
into mass_assignment/nonce_exposure, memoized evidence _read_source.
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cog1_intake.artifact_ledger import tree_sha256, tree_sha256_and_size
from cog6_export.dedupe import GitHubIssuesConnector, OSVAdvisoryConnector, WordfenceFeedConnector
from cog6_export.models import SurvivorFinding, WorkspaceManifest
from cog3_graph.bridge.worker import _MAX_REQUESTS_PER_WORKER


def _finding(slug="acme", vuln="options_update"):
    return SurvivorFinding(
        finding_id="f1", plugin_slug=slug, version="1.0.0", file_path="a.php",
        line_start=1, line_end=2, sink_type=vuln, missing_control="",
        auth_context="unauthenticated", cwe_candidate="", code_slice="",
        vulnerability_type=vuln, keywords=(vuln,),
    )


class TestCog1TreeHash(unittest.TestCase):
    def test_hash_and_size_single_pass_consistent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.php").write_bytes(b"<?php echo 1;")
            (root / "sub").mkdir()
            (root / "sub" / "b.php").write_bytes(b"<?php echo 22;")
            digest, size = tree_sha256_and_size(root)
            self.assertEqual(digest, tree_sha256(root))
            self.assertEqual(size, len(b"<?php echo 1;") + len(b"<?php echo 22;"))

    def test_empty_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            digest, size = tree_sha256_and_size(root)
            self.assertEqual(size, 0)
            self.assertEqual(digest, tree_sha256(root))


class TestNpmScopeCaching(unittest.TestCase):
    def test_default_scope_is_cached_object(self):
        from npm_leg.scope import load_npm_scope, _load_npm_scope_cached
        _load_npm_scope_cached.cache_clear()
        a = load_npm_scope()
        b = load_npm_scope()
        self.assertIs(a, b)

    def test_file_read_once_for_repeated_loads(self):
        from npm_leg.scope import load_npm_scope, _load_npm_scope_cached
        _load_npm_scope_cached.cache_clear()
        real_read = Path.read_text
        calls = {"n": 0}
        def counting(self, *args, **kwargs):
            if "patchstack-npm-packages" in str(self):
                calls["n"] += 1
            return real_read(self, *args, **kwargs)
        with patch.object(Path, "read_text", counting):
            load_npm_scope()
            load_npm_scope()
            load_npm_scope()
        self.assertEqual(calls["n"], 1)


class TestWordfenceFeedOnce(unittest.TestCase):
    def test_feed_fetched_once_per_connector(self):
        calls = {"n": 0}
        def fake_get(url, headers, timeout):
            calls["n"] += 1
            return 200, {}, json.dumps({"1": {"id": "WF-1", "slug": "acme",
                "title": "Options Update vulnerability", "description": "x",
                "software": [{"slug": "acme"}], "affected_versions": "<= 1.0"}})
        conn = WordfenceFeedConnector(offline=False, http_get=fake_get, sleep_fn=lambda s: None)
        manifest = WorkspaceManifest(workspace_id="t", archive_sha256="")
        r1 = conn.check(_finding(), manifest)
        r2 = conn.check(_finding(slug="other-plugin"), manifest)
        r3 = conn.check(_finding(), manifest)
        self.assertEqual(calls["n"], 1)
        self.assertTrue(r1.matches)
        self.assertEqual(r2.matches, ())


class TestBridgeRecycleAlignment(unittest.TestCase):
    def test_python_ceiling_matches_php_loop(self):
        php = (Path(__file__).resolve().parents[2] / "cog3_graph" / "php_bridge" / "parse_plugin.php").read_text(encoding="utf-8", errors="ignore")
        self.assertIn(f"$requestCount < {_MAX_REQUESTS_PER_WORKER}", php)


class TestPhpTextsThreading(unittest.TestCase):
    def test_mass_and_nonce_accept_php_texts_without_disk(self):
        from cog4_gates.mass_assignment import analyze_workspace as ma
        from cog4_gates.nonce_exposure import analyze_workspace as ne
        # php_texts supplied => no rglob/read needed for content; nonexistent
        # workspace still analyzes the supplied snapshot for mass assignment.
        texts = {"plugin.php": "<?php $x = $_POST['a']; update_option('k', $x);\n"}
        recs = ma(Path("/nonexistent-ws-xyz"), php_texts=texts)
        self.assertIsInstance(recs, list)
        recs2 = ne(Path("/nonexistent-ws-xyz"), php_texts=texts)
        self.assertIsInstance(recs2, list)


class TestEvidenceReadSourceMemo(unittest.TestCase):
    def test_read_source_cached_and_prefers_php_texts(self):
        from wp_audit_harness.evidence_wiring import _read_source
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "a.php").write_text("<?php echo $_GET['x'];", encoding="utf-8")
            cand = {"file_path": "a.php"}
            cache = {}
            t1, _ = _read_source(ws, cand, cache, {"a.php": "SHARED-TEXT"})
            self.assertEqual(t1, "SHARED-TEXT")
            # poison disk: cache must still win
            (ws / "a.php").write_text("CHANGED", encoding="utf-8")
            t2, _ = _read_source(ws, cand, cache, None)
            self.assertEqual(t2, "SHARED-TEXT")



class TestCog6OnlineUrlCacheAndParallel(unittest.TestCase):
    """Cog6 item 1: OSV/GitHub per-URL 2xx cache + parallel DedupeEngine.

    Acceptance: 10 findings with 3 distinct slug/keyword-sets must cost
    exactly one HTTP call per distinct URL (not 20), and parallel connector
    execution must beat sequential wall-time on a delayed fake.
    """

    def _connectors(self, fake_get):
        return [
            WordfenceFeedConnector(offline=False, fixtures=[], http_get=fake_get, sleep_fn=lambda s: None),
            OSVAdvisoryConnector(offline=False, http_get=fake_get),
            GitHubIssuesConnector(offline=False, http_get=fake_get, token="test-token"),
        ]

    def _finding(self, fid, slug, vuln):
        return SurvivorFinding(
            finding_id=fid, plugin_slug=slug, version="1.0.0", file_path="a.php",
            line_start=1, line_end=2, sink_type=vuln, missing_control="permission_callback",
            auth_context="unauthenticated", cwe_candidate="", code_slice="",
            vulnerability_type=vuln, keywords=(vuln,),
        )

    def test_distinct_url_count_and_no_error_caching(self):
        from cog6_export.dedupe import DedupeEngine
        urls = []
        def fake_get(url, headers, timeout):
            urls.append(url)
            if "wordfence" in url:
                return 200, {}, json.dumps({})
            if "osv.dev" in url:
                return 200, {}, json.dumps({"vulns": []})
            return 200, {}, json.dumps({"items": []})
        manifest = WorkspaceManifest(workspace_id="t", archive_sha256="")
        engine = DedupeEngine(connectors=self._connectors(fake_get), offline=False, pskey="x", wpscan_token="y")
        specs = [("acme", "options_update"), ("acme", "options_update"), ("globex", "sql_injection"),
                 ("acme", "options_update"), ("initech", "xss"), ("globex", "sql_injection"),
                 ("acme", "options_update"), ("initech", "xss"), ("globex", "sql_injection"),
                 ("initech", "xss")]
        results = [engine.run(self._finding(str(i), slug, vuln), manifest) for i, (slug, vuln) in enumerate(specs)]
        # Wordfence is offline-fixtures here (no HTTP). OSV+GitHub distinct URLs:
        # OSV keyed by slug (3), GitHub by slug+sink_type+missing_control+file (3 sets, same file/control).
        distinct = set(urls)
        self.assertEqual(len(urls), len(distinct), f"duplicate HTTP calls: {urls}")
        osv = {u for u in urls if "osv.dev" in u}; gh = {u for u in urls if "github" in u}; wf = {u for u in urls if "wordfence" in u}
        # fixtures=[] supplied => Wordfence makes zero HTTP calls (explicit
        # fixtures win over live fetch; Cog6 supplied-fixtures contract).
        self.assertEqual((len(osv), len(gh), len(wf)), (3, 3, 0), urls)
        self.assertEqual(len(urls), 6)  # 10 findings would have cost 20 OSV+GitHub calls uncached
        self.assertTrue(all(r.verdict.value == "DEDUPE_CLEAR" for r in results))
        # Ordering/statuses preserved
        self.assertEqual(list(results[0].connector_statuses.keys()), ["wordfence_feed", "osv_unversioned", "github_issues_prs"])
        # 429/error must NOT be cached: a failing OSV connector retries next finding
        calls = {"n": 0}
        def flaky(url, headers, timeout):
            if "wordfence" in url:
                return 200, {}, json.dumps({})
            if "osv.dev" in url:
                calls["n"] += 1
                return 500, {}, "err"
            return 200, {}, json.dumps({"items": []})
        engine2 = DedupeEngine(connectors=self._connectors(flaky), offline=False, pskey="x", wpscan_token="y")
        f = self._finding("f1", "acme", "options_update")
        engine2.run(f, manifest); engine2.run(self._finding("f2", "acme", "options_update"), manifest)
        self.assertEqual(calls["n"], 2, "500 response must not be cached")

    def test_parallel_wall_time_beats_sequential(self):
        import time as _time
        from cog6_export.dedupe import DedupeEngine
        delay = 0.35
        def slow_get(url, headers, timeout):
            _time.sleep(delay)
            if "wordfence" in url:
                return 200, {}, json.dumps({})
            if "osv.dev" in url:
                return 200, {}, json.dumps({"vulns": []})
            return 200, {}, json.dumps({"items": []})
        manifest = WorkspaceManifest(workspace_id="t", archive_sha256="")
        wf = WordfenceFeedConnector(offline=False, http_get=slow_get, sleep_fn=lambda s: None)
        conns = [wf, OSVAdvisoryConnector(offline=False, http_get=slow_get),
                 GitHubIssuesConnector(offline=False, http_get=slow_get, token="t")]
        engine = DedupeEngine(connectors=conns, offline=False, pskey="x", wpscan_token="y")
        f = self._finding("p1", "acme", "options_update")
        t0 = _time.perf_counter(); res = engine.run(f, manifest); parallel = _time.perf_counter() - t0
        self.assertEqual(res.verdict.value, "DEDUPE_CLEAR")
        sequential = 3 * delay
        self.assertLess(parallel, sequential * 0.75, f"parallel {parallel:.2f}s not < 0.75*sequential {sequential:.2f}s")


class TestCog1FusedScan(unittest.TestCase):
    """Cog1 item 2: one scan_tree pass — tree hash, manifest hashes, header heads."""

    def _fixture(self, root: Path):
        (root / "sub").mkdir(parents=True, exist_ok=True)
        (root / "acme.php").write_text(
            "<?php\n/*\nPlugin Name: Acme\nVersion: 1.0.0\nText Domain: acme\n*/\n", encoding="utf-8")
        (root / "lib.php").write_text("<?php $a = 1;\n", encoding="utf-8")
        (root / "sub" / "b.php").write_bytes(b"<?php echo 22;" + b"x" * 70000)
        (root / "data.bin").write_bytes(bytes(range(256)) * 300)

    def test_golden_tree_hash_old_vs_new(self):
        import hashlib as _hl
        from cog1_intake.artifact_ledger import scan_tree, tree_sha256, tree_sha256_and_size
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); self._fixture(root)
            # old framing, inline (pre-fusion implementation)
            d = _hl.sha256(); tot = 0
            for path in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
                if path.is_symlink() or not path.is_file():
                    continue
                rel = path.relative_to(root).as_posix().encode()
                size = path.stat().st_size; tot += size
                d.update(len(rel).to_bytes(8, "big")); d.update(rel); d.update(size.to_bytes(8, "big"))
                with path.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(65536), b""):
                        d.update(chunk)
            golden = (d.hexdigest(), tot)
            self.assertEqual(tree_sha256_and_size(root), golden)
            self.assertEqual(tree_sha256(root), golden[0])
            scan = scan_tree(root)
            self.assertEqual((scan.tree_sha256, scan.total_size), golden)
            for rec in scan.records:
                self.assertEqual(rec.sha256, _hl.sha256((root / rec.rel_path).read_bytes()).hexdigest())
                self.assertLessEqual(len(rec.head_bytes), 65536)

    def test_symlink_policies_preserved(self):
        from cog1_intake.artifact_ledger import scan_tree, tree_sha256
        from cog1_intake.errors import Cog1Error
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); self._fixture(root)
            link = root / "link.php"
            try:
                link.symlink_to(root / "lib.php")
            except OSError:
                self.skipTest("symlinks unavailable")
            # strict tree path raises
            with self.assertRaises(Exception):
                tree_sha256(root)
            scan = scan_tree(root)
            self.assertTrue(any("Skipped symlink file: link.php" == w for w in scan.symlink_warnings))
            self.assertNotIn("link.php", scan.by_rel)
            from cog1_intake.noise_filter import filter_workspace
            filt = filter_workspace(root, scan=scan)
            self.assertTrue(any("Skipped symlink file: link.php" in w for w in filt.warnings))

    def test_one_open_per_file_across_intake(self):
        from unittest.mock import patch as _p
        from cog1_intake.artifact_ledger import scan_tree
        from cog1_intake.canonicalizer import resolve_canonical_plugin
        from cog1_intake.noise_filter import filter_workspace
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); self._fixture(root)
            opens = {}
            real_open = Path.open
            def counting(self, *a, **k):
                opens[str(self)] = opens.get(str(self), 0) + 1
                return real_open(self, *a, **k)
            with _p.object(Path, "open", counting):
                scan = scan_tree(root)
                slug, chosen, _w = resolve_canonical_plugin(root, requested_slug=None, expected_version=None, scan=scan)
                filt = filter_workspace(root, scan=scan)
            self.assertEqual(slug, "acme")
            php_recs = [r for r in scan.records if r.rel_path.endswith(".php")]
            for rec in php_recs:
                self.assertEqual(opens.get(str(root / rec.rel_path), 0), 1, rec.rel_path)
            included = {r["path"]: r for r in filt.included_php_files}
            for rec in php_recs:
                if rec.rel_path in included:
                    self.assertEqual(included[rec.rel_path]["sha256"], rec.sha256)


class TestCacheInvalidation(unittest.TestCase):
    """Item 4: path-only caches rekeyed by (path, mtime_ns, size); explicit clears."""

    def _bump(self, p: Path):
        st = p.stat()
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))

    def test_npm_scope_rekeys_on_mtime_bump_and_same_content_one_reread(self):
        import copy as _copy
        from npm_leg.scope import load_npm_scope, clear_npm_scope_cache
        src = Path("policies/patchstack-npm-packages-2026-12-01.json")
        if not src.is_file():
            self.skipTest("npm scope policy fixture missing")
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "scope.json"
            raw = json.loads(src.read_text(encoding="utf-8"))
            p.write_text(json.dumps(raw), encoding="utf-8")
            clear_npm_scope_cache()
            a = load_npm_scope(str(p))
            b = load_npm_scope(str(p))
            self.assertIs(a, b)  # unchanged file: one parse, cached object
            # mid-process correction: swap one package for another 110-set member
            raw2 = _copy.deepcopy(raw)
            _fam = {m for members in (raw2.get("families") or {}).values() for m in members}
            _idxs = [i for i, pkg in enumerate(raw2["packages"]) if pkg not in _fam]
            if not _idxs:  # every package is in some family: also swap in families
                raw2["packages"][0] = "@example/new-package"
                for _f, _ms in (raw2.get("families") or {}).items():
                    raw2["families"][_f] = ["@example/new-package" if m == raw["packages"][0] else m for m in _ms]
            else:
                raw2["packages"][_idxs[0]] = "@example/new-package"
            p.write_text(json.dumps(raw2), encoding="utf-8")
            self._bump(p)
            c = load_npm_scope(str(p))
            self.assertIn("@example/new-package", c.packages)
            self.assertIsNot(a, c)
            # same-content rewrite: mtime bump misses cache, re-reads once, then cached again
            clear_npm_scope_cache()
            d1 = load_npm_scope(str(p))
            p.write_text(json.dumps(raw2), encoding="utf-8")
            self._bump(p)
            d2 = load_npm_scope(str(p))
            d3 = load_npm_scope(str(p))
            self.assertEqual(d2.packages, d1.packages)
            self.assertIs(d2, d3)

    def test_decision_schema_rekeys_on_mtime_bump(self):
        # S8: decision schema load routes through the plane stamp+hash cache.
        from policies.loader import load_schema_cached, _file_stamp, _file_sha256, clear_policy_caches
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "schema.json"
            p.write_text(json.dumps({"v": 1}), encoding="utf-8")
            clear_policy_caches()
            self.assertIsNotNone(_file_stamp(p))
            self.assertIsNotNone(_file_sha256(p))
            first = load_schema_cached(p)
            self.assertEqual(first, {"v": 1})
            p.write_text(json.dumps({"v": 2}), encoding="utf-8")
            self._bump(p)
            second = load_schema_cached(p)
            self.assertEqual(second, {"v": 2})
            # Deep copy on hit: mutating a returned doc never poisons cache.
            second["v"] = 99
            self.assertEqual(load_schema_cached(p), {"v": 2})
            clear_policy_caches()

    def test_dedupe_cache_rekeys_on_mtime_bump_and_clear(self):
        from datetime import datetime, timezone
        from cog6_export.dedupe import load_dedupe_cache, clear_dedupe_cache_parse_cache
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "wf.json"
            now = datetime.now(timezone.utc).isoformat()
            p.write_text(json.dumps({"fetched_at": now, "entries": [{"id": "1"}]}), encoding="utf-8")
            clear_dedupe_cache_parse_cache()
            e1, err = load_dedupe_cache(str(p))
            self.assertEqual(err, "")
            self.assertEqual(e1, [{"id": "1"}])
            # same-size content change (..only id digit differs) + mtime bump -> new content
            p.write_text(json.dumps({"fetched_at": now, "entries": [{"id": "2"}]}), encoding="utf-8")
            self._bump(p)
            e2, err = load_dedupe_cache(str(p))
            self.assertEqual(e2, [{"id": "2"}])
            # explicit clear also forces re-read with identical results
            clear_dedupe_cache_parse_cache()
            e3, err = load_dedupe_cache(str(p))
            self.assertEqual(e3, [{"id": "2"}])

if __name__ == "__main__":
    unittest.main()