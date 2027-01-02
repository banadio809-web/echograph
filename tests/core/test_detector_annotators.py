"""Pipeline-level tests for Cog4 detector annotators (audit P0-5).

Each wired orphan detector must (a) attach evidence under
metadata["detector_annotations"][<name>] on an OPEN candidate, and
(b) never change candidate status on its own (gates are the only
closure path). A crashing annotator must not abort the pipeline.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cog3_graph.indexer import Cog3Indexer
from cog4_gates import detector_annotators
from cog4_gates.pipeline import run_cog4_pipeline

PHP = """<?php
add_action('wp_ajax_nopriv_probe', 'probe_handler');
add_shortcode('probe', 'probe_render');
function probe_handler() {
    $url = $_POST['url'];
    wp_remote_get($url);
    $body = file_get_contents($_GET['p']);
    $wpdb->query("SELECT * FROM wp_posts WHERE ID = " . $_GET['id']);
    $data = $_POST;
    foreach ($data as $k => $v) { update_option($k, $v); }
    wp_update_user($_POST);
    $nonce = wp_create_nonce('probe_action');
    check_admin_referer('probe_action');
    echo esc_html(get_option('probe_opt'));
}
function probe_render($atts) {
    $n = wp_create_nonce('probe_action');
    return esc_html($n);
}
"""

ELIGIBLE = ["sql_injection", "xss", "local_file_inclusion", "arbitrary_options_update",
            "arbitrary_file_upload", "arbitrary_file_read", "arbitrary_file_deletion",
            "auth_bypass", "privilege_escalation", "broken_access_control",
            "info_disclosure", "exec", "unserialize", "ssrf", "sqli"]


def _run_pipeline(tmp_name, php=PHP, **kwargs):
    ws = Path(tmp_name) / "ws"
    ws.mkdir(exist_ok=True)
    (ws / "probe.php").write_text(php, encoding="utf-8")
    out = Path(tmp_name) / "out"
    out.mkdir(exist_ok=True)
    elig = out / "eligibility.json"
    elig.write_text(json.dumps({"decision": "AUDIT", "eligible_classes": ELIGIBLE}))
    manifest = out / "manifest.json"
    manifest.write_text(json.dumps({
        "slug": "probe", "version": "1.0.0", "workspace_path": str(ws),
        "included_php_files": ["probe.php"], "zip_sha256": "0" * 64,
    }))
    graph = out / "code_graph.db"
    Cog3Indexer(manifest_path=str(manifest), eligibility_path=str(elig),
                db_path=str(graph), stubs_dir=str(out / "stubs"),
                prefer_php_bridge=False).run()
    db = out / "gates.db"
    summary = run_cog4_pipeline(db_path=db, workspace=ws, eligibility_path=elig,
                                graph_db_path=graph, use_builtin=True, use_cpg=False, **kwargs)
    return db, summary


def _candidates(db):
    conn = sqlite3.connect(str(db))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("SELECT class_id, line, status, metadata_json, snippet FROM candidate_paths").fetchall()
    finally:
        conn.close()
    out = []
    for r in rows:
        meta = json.loads(r["metadata_json"] or "{}")
        out.append({**dict(r), "annotations": meta.get("detector_annotations") or {}})
    return out


class DetectorAnnotatorPipelineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db, self.summary = _run_pipeline(self.tmp.name)
        self.cands = _candidates(self.db)

    def _assert_annotated_open(self, name):
        hits = [c for c in self.cands if name in c["annotations"]]
        self.assertTrue(hits, f"no candidate carries detector_annotations[{name!r}]: {self.cands}")
        for c in hits:
            self.assertEqual(c["status"], "OPEN",
                             f"annotator {name} changed status of {c['class_id']}@{c['line']}")
            self.assertTrue(c["annotations"][name])

    def test_ssrf_gate_annotation(self):
        self._assert_annotated_open("ssrf_gate")
        recs = [r for c in self.cands for r in c["annotations"].get("ssrf_gate", [])]
        # builtin scanner has no wp_remote_get candidate; the SSRF sink
        # reached is file_get_contents($_GET[...]) on the same handler.
        self.assertTrue(any(r.get("verdict") == "vulnerable" for r in recs), recs)

    def test_sql_context_annotation(self):
        self._assert_annotated_open("sql_context")

    def test_file_model_annotation(self):
        self._assert_annotated_open("file_model")
        recs = [r for c in self.cands for r in c["annotations"].get("file_model", [])]
        self.assertTrue(recs)

    def test_privilege_crossing_annotation(self):
        self._assert_annotated_open("privilege_crossing")

    def test_nonce_exposure_annotation(self):
        self._assert_annotated_open("nonce_exposure")
        recs = [r for c in self.cands for r in c["annotations"].get("nonce_exposure", [])]
        self.assertTrue(any(r.get("record_type") == "nonce_pair" for r in recs), recs)

    def test_mass_assignment_annotation(self):
        self._assert_annotated_open("mass_assignment")
        recs = [r for c in self.cands for r in c["annotations"].get("mass_assignment", [])]
        self.assertTrue(any(r.get("record_type") == "mass_assignment_candidate" for r in recs), recs)

    def test_state_flow_annotation(self):
        self._assert_annotated_open("state_flow")

    def test_log_rules_annotation(self):
        self._assert_annotated_open("log_rules")
        recs = [r for c in self.cands for r in c["annotations"].get("log_rules", [])]
        self.assertTrue(any(r.get("rule_id") == "WPAH-116-SSRF-REMOTE-FETCH" for r in recs), recs)

    def test_annotations_do_not_close_candidates(self):
        annotated = [c for c in self.cands if c["annotations"]]
        self.assertTrue(annotated)
        self.assertTrue(all(c["status"] == "OPEN" for c in annotated))


class DetectorAnnotatorGateTest(unittest.TestCase):
    def test_fast_mode_disables_annotators(self):
        with tempfile.TemporaryDirectory() as tmp:
            db, _ = _run_pipeline(tmp, scan_mode="fast")
            cands = _candidates(db)
            self.assertTrue(cands)
            for c in cands:
                self.assertNotIn("ssrf_gate", c["annotations"])

    def test_crashing_annotator_does_not_abort_pipeline(self):
        def boom(candidate, workspace, source, ctx):
            raise RuntimeError("annotator boom")

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(detector_annotators.ANNOTATORS, {"ssrf_gate": boom}):
                db, summary = _run_pipeline(tmp)
            self.assertTrue(any("ssrf_gate" in w and "boom" in w for w in summary.warnings),
                            summary.warnings)
            cands = _candidates(db)
            self.assertTrue(cands, "pipeline produced no candidates after annotator crash")
            # Other annotators still ran.
            self.assertTrue(any(c["annotations"] for c in cands))

    def test_attach_is_metadata_only(self):
        from cog4_gates.models import CandidatePath
        cand = CandidatePath(id="c1", class_id="ssrf", engine="builtin", canonical_file="x.php",
                             line=2, source_node="$_POST", intermediates=[], sink_node="wp_remote_get($url)",
                             snippet="wp_remote_get($url);", context="$_POST['url']")
        before_status = cand.status
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "x.php").write_text("<?php\nwp_remote_get($_POST['u']);\n")
            attached, warnings = detector_annotators.attach_detector_annotations(ws, [cand])
        self.assertEqual(cand.status, before_status)
        self.assertGreaterEqual(attached, 0)
        self.assertEqual(warnings, [])


if __name__ == "__main__":
    unittest.main()