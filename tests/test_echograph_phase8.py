"""EchoGraph Phase 8: slow-down scope gate + dispatch priority."""
import importlib.util
import unittest
from pathlib import Path

from wp_audit_harness.echograph.scope import (
    scope_record, scope_records)

REPO = Path(__file__).resolve().parents[1]
PATCHER = REPO / "runtime_lab/echograph/patch_dispatch_priority.py"


def candidate(sink, entry="wp_ajax_eg_action", arg=None, **kw):
    record = {
        "candidate_id": kw.pop("candidate_id", "cand-1"),
        "plugin_slug": kw.pop("plugin_slug", "some-plugin"),
        "entrypoint": {"kind": "ajax", "id": entry},
        "source": {"kind": "superglobal", "path": "value"},
        "sink": {"target": sink, "site": "x.php:10", "arg": arg},
        "active_installs": kw.pop("active_installs", 5000),
    }
    record.update(kw)
    return record


class TestScopeCategories(unittest.TestCase):
    def test_each_slowdown_category(self):
        cases = {
            "move_uploaded_file": "arbitrary_php_upload",
            "readfile": "arbitrary_php_read",
            "unlink": "arbitrary_php_deletion",
            "eval": "rce",
            "system": "rce",
            "wp_set_auth_cookie": "auth_bypass_admin",
            "set_role": "privesc_admin",
        }
        for sink, category in cases.items():
            row = scope_record(candidate(sink))
            self.assertEqual(row["category"], category, sink)
            self.assertEqual(row["verdict"], "in_scope", sink)

    def test_sqli_and_xss_parked(self):
        for sink in ("wpdb::get_results", "echo", "wp_remote_get"):
            row = scope_record(candidate(sink))
            self.assertEqual(row["verdict"],
                             "out_of_scope_category", sink)
            self.assertFalse(row["in_scope"])

    def test_options_name_control_is_arbitrary(self):
        row = scope_record(candidate("update_option", arg=0))
        self.assertEqual(row["category"],
                         "arbitrary_options_update")
        self.assertEqual(row["strength"], "arbitrary")
        self.assertEqual(row["verdict"], "in_scope")

    def test_options_value_only_weak(self):
        row = scope_record(candidate(
            "update_option", arg=1,
            storage_container="option:eg_fixture_notice_message"))
        self.assertEqual(row["strength"], "value_only")
        self.assertEqual(row["verdict"], "in_scope_weak")

    def test_options_sensitive_value(self):
        row = scope_record(candidate(
            "update_option", arg=1,
            storage_container="option:default_role"))
        self.assertEqual(row["strength"], "sensitive_value")
        self.assertEqual(row["verdict"], "in_scope")

    def test_capabilities_meta_is_privesc(self):
        row = scope_record(candidate(
            "update_user_meta",
            static_path=["$_POST[role]", "wp_capabilities"]))
        self.assertEqual(row["category"], "privesc_admin")
        self.assertEqual(row["verdict"], "in_scope")


class TestScopeGates(unittest.TestCase):
    def test_installs_threshold(self):
        row = scope_record(candidate("eval", active_installs=999))
        self.assertEqual(row["verdict"], "out_of_scope_installs")
        row = scope_record(candidate("eval", active_installs=1000))
        self.assertEqual(row["verdict"], "in_scope")

    def test_unknown_installs_needs_enrichment(self):
        record = candidate("eval")
        del record["active_installs"]
        row = scope_record(record)
        self.assertEqual(row["verdict"],
                         "needs_installs_enrichment")
        row = scope_record(record, installs={"some-plugin": 2000})
        self.assertEqual(row["verdict"], "in_scope")
        row = scope_record(
            record,
            installs={"some-plugin": {"active_installs": 50}})
        self.assertEqual(row["verdict"], "out_of_scope_installs")

    def test_nopriv_is_anonymous_and_ranks_higher(self):
        anon = scope_record(candidate(
            "unlink", entry="wp_ajax_nopriv_eg_action"))
        sub = scope_record(candidate("unlink"))
        self.assertEqual(anon["actor_requirement"], "anonymous")
        self.assertEqual(sub["actor_requirement"], "subscriber")
        self.assertGreater(anon["score"], sub["score"])

    def test_dominating_capability_guard_out(self):
        row = scope_record(candidate(
            "update_option", arg=0,
            guards_observed=[{"kind": "capability",
                              "detail": "manage_options",
                              "dominates": True}]))
        self.assertEqual(row["verdict"], "out_of_scope_actor")

    def test_nondominating_guard_stays_in(self):
        row = scope_record(candidate(
            "update_option", arg=0,
            guards_observed=[{"kind": "capability",
                              "detail": "manage_options",
                              "dominates": False}]))
        self.assertEqual(row["verdict"], "in_scope")

    def test_hypothesis_shape(self):
        row = scope_record({
            "hypothesis_id": "H-1",
            "plugin_slug": "eg-fixture-authz-vuln",
            "actor": "subscriber",
            "entrypoint_id": "wp_ajax_eg_fixture_update_notice",
            "sink_kind": "update_option",
            "context": "option_value",
            "active_installs": 10000,
        })
        self.assertEqual(row["category"],
                         "arbitrary_options_update")
        self.assertTrue(row["in_scope"])

    def test_summary_and_ranking(self):
        result = scope_records([
            candidate("echo", candidate_id="xss"),
            candidate("readfile", candidate_id="read",
                      entry="wp_ajax_nopriv_eg_read"),
            candidate("eval", candidate_id="rce",
                      entry="wp_ajax_nopriv_eg_eval"),
        ])
        self.assertEqual(
            result["in_scope_by_category"],
            {"arbitrary_php_read": 1, "rce": 1})
        self.assertEqual(result["records"][0]["candidate_id"],
                         "rce")


def load_patcher():
    spec = importlib.util.spec_from_file_location(
        "patch_dispatch_priority", PATCHER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


AGENT_SAMPLE = """<?php
add_action('update_option', function () {}, PHP_INT_MAX, 3);
foreach ($dispatch as $hook_name) {
    add_action($hook_name, function () use ($hook_name) {
        eg_agent_emit('dispatch', $hook_name, null,
            array('callbacks' => array()));
    }, PHP_INT_MAX, 0);
}
"""


class TestDispatchPriority(unittest.TestCase):
    def test_observer_moved_first_idempotent(self):
        mod = load_patcher()
        once, changed, _ = mod.patch_agent_text(AGENT_SAMPLE)
        self.assertTrue(changed)
        self.assertIn("}, -PHP_INT_MAX, 0);", once)
        # Storage hook priority untouched.
        self.assertIn("PHP_INT_MAX, 3", once)
        twice, changed2, _ = mod.patch_agent_text(once)
        self.assertFalse(changed2)
        self.assertEqual(once, twice)

    def test_real_agent_observer_first(self):
        text = (REPO / "runtime_lab/echograph/agent.php") \
            .read_text(encoding="utf-8")
        self.assertIn("}, -PHP_INT_MAX, 0);", text, (
            "run runtime_lab/echograph/"
            "patch_dispatch_priority.py"))


if __name__ == "__main__":
    unittest.main()
