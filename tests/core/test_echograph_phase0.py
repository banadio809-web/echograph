import json
import sqlite3
import unittest
from pathlib import Path

from wp_audit_harness.echograph.models import Hypothesis
from wp_audit_harness.echograph.receipts import make_receipt, hash_input
from wp_audit_harness.echograph.safety import SafetyGovernor, ResourceCaps, SafetyError
from wp_audit_harness.echograph.store import apply_migrations, eg_tables

ROOT = Path(__file__).resolve().parents[2]


def sample_hypothesis():
    return Hypothesis(
        hypothesis_id="H-0001", plugin_slug="acme", plugin_version="1.0.0",
        source_sha256="abc", vuln_class="xss",
        entrypoint_kind="ajax", entrypoint_id="wp_ajax_acme_save",
        source_path="bio", actor="subscriber", sink_kind="html",
        sink_site="includes/profile.php:42", context="html_text",
        storage_chain=("usermeta:bio",))


class TestModels(unittest.TestCase):
    def test_canonical_key_stable(self):
        self.assertEqual(sample_hypothesis().canonical_key,
                         sample_hypothesis().canonical_key)

    def test_invalid_actor_rejected(self):
        h = sample_hypothesis()
        h.actor = "superuser"
        with self.assertRaises(ValueError):
            h.validate()


class TestReceipts(unittest.TestCase):
    def test_input_hash_deterministic(self):
        self.assertEqual(hash_input({"b": 1, "a": 2}),
                         hash_input({"a": 2, "b": 1}))

    def test_degraded_requires_fallback_note(self):
        with self.assertRaises(ValueError):
            make_receipt("sql_oracle", "0.1", {}, status="degraded")
        r = make_receipt("sql_oracle", "0.1", {}, status="degraded",
                         errors=[{"code": "fallback",
                                  "message": "token oracle used"}])
        self.assertEqual(r["status"], "degraded")


class TestSafety(unittest.TestCase):
    def test_sandbox_target_allowed(self):
        SafetyGovernor().check_target("http://localhost:8888/wp-admin/")

    def test_external_target_denied(self):
        with self.assertRaises(SafetyError):
            SafetyGovernor().check_target("https://example.com/")

    def test_local_target_credentials_query_and_fragment_denied(self):
        for url in ("http://user:pass@127.0.0.1:8080",
                    "http://127.0.0.1:8080/?next=local",
                    "http://127.0.0.1:8080/#fragment"):
            with self.subTest(url=url), self.assertRaises(SafetyError):
                SafetyGovernor().check_target(url)

    def test_local_request_path_rejects_traversal_and_control_characters(self):
        governor = SafetyGovernor()
        self.assertEqual(governor.check_local_path("/?pagename=canary"),
                         "/?pagename=canary")
        for path in ("//remote.test/x", "/%2e%2e/admin",
                     "/%252e%252e/admin", "/%0dheader",
                     "/path\r\nX-Test"):
            with self.subTest(path=path), self.assertRaises(SafetyError):
                governor.check_local_path(path)

    def test_egress_denied(self):
        with self.assertRaises(SafetyError):
            SafetyGovernor().check_egress("169.254.169.254")

    def test_budget_cap(self):
        with self.assertRaises(SafetyError):
            SafetyGovernor().check_budget(999, 1, 1, ResourceCaps())


class TestStore(unittest.TestCase):
    def test_migrations_create_tables(self):
        conn = sqlite3.connect(":memory:")
        applied = apply_migrations(conn)
        self.assertEqual(applied, ["001_eg_tables.sql",
                                   "002_lifecycle_store.sql",
                                   "003_review_queue.sql",
                                   "004_variant_leads.sql",
                                   "005_work_lease.sql"])
        tables = eg_tables(conn)
        self.assertIn("eg_hypothesis", tables)
        self.assertIn("eg_witness", tables)
        self.assertIn("eg_candidate_occurrence", tables)
        self.assertEqual(len(tables), 29)


class TestSchemasAndPolicies(unittest.TestCase):
    def test_json_files_parse(self):
        paths = list((ROOT / "schema" / "echograph").glob("*.json"))
        paths += list((ROOT / "policies" / "echograph").glob("*.json"))
        self.assertGreaterEqual(len(paths), 10)
        for path in paths:
            json.loads(path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
