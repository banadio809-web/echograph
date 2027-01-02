import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from wp_audit_harness.echograph.store import LifecycleStore, connect
from wp_audit_harness.echograph.corpus_worker import (
    claim_work,
    complete_work,
    fail_work,
    recover_expired_leases,
    run_worker,
    dispatch_scan_item,
)
from wp_audit_harness.echograph.lifecycle import version_in_range, compare_versions
from wp_audit_harness.echograph.svn_diff import parse_svn_diff, fetch_svn_diff, diff_trunk_tag
from wp_audit_harness.echograph.__main__ import main as cli_main

def make_store(tmp):
    conn=connect(str(Path(tmp)/"t.db"))
    s=LifecycleStore(conn)
    return s,conn
def seed(s, slug="demo", version="1.0", sha="a"*64):
    return s.record_source({"slug":slug,"version":version,"sha256":sha,"status":"ok"})

SAMPLE_DIFF = """Index: demo.php
===================================================================
--- demo.php (revision 1)
+++ demo.php (revision 2)
@@ -1,3 +1,4 @@
 <?php
 function handler() {
+    if (!current_user_can('manage_options')) { wp_die(); }
     handle();
 }
"""

class TestWorker(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.store,self.conn=make_store(self.tmp.name)
    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()
    def test_claim_exclusivity(self):
        seed(self.store)
        seed(self.store, version="1.1", sha="b"*64)
        a=claim_work(self.store,"w1")
        b=claim_work(self.store,"w2")
        self.assertIsNotNone(a)
        if b:
            self.assertNotEqual(a["work_id"], b["work_id"])
        c=claim_work(self.store,"w3")
        self.assertIsNone(c)  # all leased
    def test_lease_expiry_recovery(self):
        seed(self.store)
        now=datetime.now(timezone.utc)
        a=claim_work(self.store,"w1",lease_seconds=10,now=now)
        self.assertIsNotNone(a)
        self.assertEqual(recover_expired_leases(self.store, now=now+timedelta(seconds=5)),0)
        self.assertEqual(recover_expired_leases(self.store, now=now+timedelta(seconds=20)),1)
        b=claim_work(self.store,"w2",now=now+timedelta(seconds=20))
        self.assertIsNotNone(b)
    def test_complete_fail_dead(self):
        seed(self.store)
        seed(self.store, slug="demo2")
        seed(self.store, slug="demo3")
        a=claim_work(self.store,"w1")
        self.assertTrue(complete_work(self.store,a["work_id"],"ref1"))
        row=self.conn.execute("SELECT status,result_ref FROM eg_work_item WHERE work_id=?",(a["work_id"],)).fetchone()
        self.assertEqual((row[0],row[1]),("completed","ref1"))
        b=claim_work(self.store,"w1")
        st=fail_work(self.store,b["work_id"],"boom",retryable=False)
        self.assertEqual(st,"dead")
        c=claim_work(self.store,"w1")
        st=fail_work(self.store,c["work_id"],"flaky",retryable=True,max_attempts=99)
        self.assertEqual(st,"queued")
    def test_run_worker_summary_fake(self):
        seed(self.store)
        seed(self.store, slug="demo2")
        calls=[]
        def h(item):
            calls.append(item["work_id"])
            return {"status":"ok"}
        s=run_worker(self.store,h,max_items=10)
        self.assertEqual(s["completed"],2)
        self.assertEqual(s["claimed"],2)
    def test_run_worker_handler_exception_no_crash(self):
        seed(self.store)
        def h(item): raise RuntimeError("x")
        s=run_worker(self.store,h,max_items=1,max_attempts=1)
        self.assertEqual(s["failed"],1)
        self.assertEqual(s["dead"],1)
    def test_unknown_type(self):
        seed(self.store)
        def h(item): return {"status":"unknown_type"}
        s=run_worker(self.store,h,max_items=1)
        self.assertEqual(s["skipped"],1)
        self.assertEqual(s["dead"],1)
    def test_dispatch(self):
        self.assertEqual(dispatch_scan_item({"work_type":"scan_plugin"}, lambda d: d["work_type"]), "scan_plugin")
    def test_version_range_store(self):
        seed(self.store)
        self.store.record_version_range("demo","1.0","1.2",source_ref="svn:1")
        rows=self.store.range_for_slug("demo")
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["fixed_in"],"1.2")

class TestVersion(unittest.TestCase):
    def test_edges(self):
        self.assertTrue(version_in_range("1.2","1.0","1.3"))
        self.assertFalse(version_in_range("1.3","1.0","1.3"))
        self.assertTrue(version_in_range("1.2.0","1.2","1.3"))
        self.assertFalse(version_in_range("1.1.9","1.2",None))
        self.assertTrue(version_in_range("2.0",None,"2.1"))
        self.assertFalse(version_in_range("",None,None))
        self.assertEqual(compare_versions("1.2","1.2.0"),0)
        self.assertEqual(compare_versions("1.2a","1.2"),0)
        self.assertLess(compare_versions("1.9","1.10"),0)

class TestSvn(unittest.TestCase):
    def test_parse(self):
        files=parse_svn_diff(SAMPLE_DIFF)
        self.assertEqual(len(files),1)
        f=files[0]
        self.assertIn("demo.php", f["path"])
        self.assertTrue(
            f["after_guards"]
            and (
                "capability" in f["after_guards"]
                or any("current_user_can" in g for g in f["after_guards"])
            )
        )
        self.assertTrue(f["added_lines"])
    def test_fetch_injectable_and_failclosed(self):
        r=fetch_svn_diff("demo",1,2,fetcher=lambda url: SAMPLE_DIFF)
        self.assertEqual(r["status"],"ok")
        def bad(url): raise OSError("net down")
        r2=fetch_svn_diff("demo",1,2,fetcher=bad)
        self.assertEqual(r2["status"],"unavailable")
        r3=diff_trunk_tag("demo","1.2",fetcher=lambda url: SAMPLE_DIFF)
        self.assertEqual(r3["status"],"ok")

class TestCLI(unittest.TestCase):
    def test_worker_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=str(Path(tmp)/"cli.db")
            conn=connect(db)
            s=LifecycleStore(conn)
            seed(s)
            conn.close()
            rc=cli_main(["worker","--db",db,"--once"])
            self.assertEqual(rc,0)
            conn=connect(db)
            row=conn.execute("SELECT status FROM eg_work_item").fetchone()
            self.assertEqual(row[0],"completed")
            conn.close()

if __name__=="__main__":
    unittest.main()
