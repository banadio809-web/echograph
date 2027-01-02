"""S8 policy-plane hygiene regressions.

Covers: (1) a policy the old subset validator missed (pattern violation)
now fails closed; (2) mid-process schema mutation is seen without restart
on decision / cog1 manifest / stage_api / run_receipt consumers -- ordinary
edit via stamp, same-mtime+same-size edit via sha256; (3) grep guard: no
fallback branches remain in any validator.
"""
from __future__ import annotations

import copy
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VALIDATORS = (
    ROOT / "policies" / "loader.py",
    ROOT / "cog2_eligibility" / "decision.py",
    ROOT / "cog1_intake" / "manifest.py",
    ROOT / "wp_audit_harness" / "stage_api.py",
    ROOT / "wp_audit_harness" / "run_receipt.py",
)


def _bump(path: Path) -> None:
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 2000000000))


def _decision(**over):
    base = {
        "schema_version": "1.0.0", "phase": "PHASE_A", "decision": "AUDIT",
        "eligible_classes": ["xss"], "max_attacker_role": "UNAUTH",
        "role_mask": {}, "install_risk_flag": "NONE", "policy_version": "v1",
        "mvdp_status": "LISTED", "reasons": ["r"],
    }
    base.update(over)
    return base


def _manifest(**over):
    base = {
        "schema_version": "1.0.0", "slug": "demo-plugin", "version": "1.0.0",
        "zip_sha256": None, "main_plugin_file": "demo.php",
        "plugin_name": "Demo", "active_installs_live": 10,
        "last_updated": None, "wp_org_listed": True,
        "workspace_path": "/tmp/ws", "included_php_files": [],
        "excluded_paths": [], "vendor_hashes": [], "warnings": [],
    }
    base.update(over)
    return base


class TestSubsetMissedViolationsFailClosed(unittest.TestCase):
    def test_pattern_violation_fails_load_policy(self) -> None:
        from policies.loader import PolicyValidationError, load_policy

        with tempfile.TemporaryDirectory() as tmp:
            policies = Path(tmp) / "policies"
            shutil.copytree(ROOT / "policies", policies)
            path = policies / "wordfence-normal.json"
            data = json.loads(path.read_text(encoding="utf-8"))
            data["version"] = 12345
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(PolicyValidationError):
                load_policy("wordfence-normal", policies_dir=policies)

    def test_validate_against_schema_is_pure_jsonschema(self) -> None:
        from policies.loader import PolicyValidationError, validate_against_schema

        schema = {"type": "object", "properties": {"name": {"type": "string", "pattern": "^[a-z]+$"}},
                  "required": ["name"], "additionalProperties": False}
        with self.assertRaises(PolicyValidationError):
            validate_against_schema({"name": "ABC123"}, schema, label="t")
        with self.assertRaises(PolicyValidationError):
            validate_against_schema({"name": "abc", "typo": 1}, schema, label="t")
        validate_against_schema({"name": "abc"}, schema, label="t")


class TestMidProcessSchemaMutation(unittest.TestCase):
    def tearDown(self) -> None:
        from policies.loader import clear_policy_caches
        clear_policy_caches()

    def test_decision_schema_mutation_seen_without_restart(self) -> None:
        from cog2_eligibility.decision import validate_decision_dict
        from policies.loader import clear_policy_caches

        with tempfile.TemporaryDirectory() as tmp:
            schema_path = Path(tmp) / "eligibility_decision.schema.json"
            orig = json.loads((ROOT / "schema" / "eligibility_decision.schema.json").read_text(encoding="utf-8"))
            schema_path.write_text(json.dumps(orig), encoding="utf-8")
            clear_policy_caches()
            validate_decision_dict(_decision(), schema_path=schema_path)
            tight = copy.deepcopy(orig)
            tight["properties"]["decision"] = {"enum": ["PARK"]}
            schema_path.write_text(json.dumps(tight), encoding="utf-8")
            _bump(schema_path)
            with self.assertRaises(ValueError):
                validate_decision_dict(_decision(), schema_path=schema_path)

    def test_decision_same_mtime_same_size_edit_caught_by_sha(self) -> None:
        from cog2_eligibility.decision import validate_decision_dict
        from policies.loader import clear_policy_caches

        with tempfile.TemporaryDirectory() as tmp:
            schema_path = Path(tmp) / "eligibility_decision.schema.json"
            orig = json.loads((ROOT / "schema" / "eligibility_decision.schema.json").read_text(encoding="utf-8"))
            text1 = json.dumps(orig)
            schema_path.write_text(text1, encoding="utf-8")
            _bump(schema_path)
            st = schema_path.stat()
            clear_policy_caches()
            validate_decision_dict(_decision(), schema_path=schema_path)
            text2 = text1.replace('"AUDIT"', '"PARK "')
            self.assertNotEqual(text2, text1, "fixture: AUDIT enum member not found")
            self.assertEqual(len(text2), len(text1), "fixture: need same-size edit")
            schema_path.write_text(text2, encoding="utf-8")
            os.utime(schema_path, ns=(st.st_atime_ns, st.st_mtime_ns))
            with self.assertRaises(ValueError):
                validate_decision_dict(_decision(), schema_path=schema_path)

    def test_manifest_schema_mutation_seen_via_plane_cache(self) -> None:
        from cog1_intake.manifest import validate_manifest
        from policies.loader import load_schema_cached, clear_policy_caches

        sp = ROOT / "schema" / "workspace_manifest.schema.json"
        clear_policy_caches()
        validate_manifest(_manifest())
        schema = load_schema_cached(sp)
        self.assertIsNotNone(schema)
        self.assertEqual(schema["type"], "object")
        schema["type"] = "array"
        self.assertEqual(load_schema_cached(sp)["type"], "object")
        validate_manifest(_manifest())

    def test_stage_api_and_receipt_use_plane_cache(self) -> None:
        from policies.loader import clear_policy_caches, load_schema_cached
        from wp_audit_harness.run_receipt import load_receipt_schema
        from wp_audit_harness.stage_api import _AUDIT_RUN_SCHEMA_PATH, _validate_manifest_against_schema

        clear_policy_caches()
        receipt_schema = load_receipt_schema()
        self.assertEqual(receipt_schema["type"], "object")
        receipt_schema["type"] = "array"
        self.assertEqual(load_receipt_schema()["type"], "object")
        audit_schema = load_schema_cached(_AUDIT_RUN_SCHEMA_PATH)
        self.assertIsNotNone(audit_schema)
        audit_schema["type"] = "array"
        self.assertEqual(load_schema_cached(_AUDIT_RUN_SCHEMA_PATH)["type"], "object")
        with self.assertRaises(Exception):
            _validate_manifest_against_schema({"nope": 1})


class TestNoFallbackGrepGuard(unittest.TestCase):
    def test_no_when_installed_or_optional_import_in_validators(self) -> None:
        for path in VALIDATORS:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("when installed", text.lower(), path.name)
            self.assertNotIn("when jsonschema", text.lower(), path.name)
            self.assertIsNone(re.search(r"except\s+ImportError", text), f"{path.name}: ImportError fallback branch remains")

    def test_only_plane_imports_jsonschema_at_top_level(self) -> None:
        for path in VALIDATORS:
            if path.name == "loader.py":
                continue
            for line in path.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if stripped.startswith("import jsonschema") or stripped.startswith("from jsonschema"):
                    self.fail(f"{path.name} imports jsonschema directly: {line!r}")


if __name__ == "__main__":
    unittest.main()
