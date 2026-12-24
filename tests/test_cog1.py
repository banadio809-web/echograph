"""Comprehensive test suite for Cog 1: Intake, Canonicalizer & Noise Filter."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from cog1_intake import (
    FORBIDDEN_SLUGS,
    IntakeRequest,
    InvalidSlugError,
    MultiPluginError,
    UnsafeArchiveError,
    VersionMismatchError,
    compute_sha256,
    make_writable_tree,
    run_intake,
    safe_extract_zip,
    validate_manifest,
    validate_slug,
)
from cog1_intake.artifact_ledger import append_intake_event


def _make_plugin_header(
    name: str,
    version: str = "2.4.1",
    text_domain: str | None = None,
) -> str:
    lines = [
        "<?php",
        "/**",
        f" * Plugin Name: {name}",
        f" * Version: {version}",
    ]
    if text_domain:
        lines.append(f" * Text Domain: {text_domain}")
    lines.extend([" * Requires PHP: 7.4", " */", "defined('ABSPATH') || exit;"])
    return "\n".join(lines) + "\n"


def _build_zip(zip_path: Path, files: dict[str, str]) -> Path:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, content in files.items():
            zf.writestr(rel, content)
    return zip_path


class TestCog1Intake(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cog1_test_"))
        self.out = self.tmp / "out"

    def tearDown(self) -> None:
        if self.tmp.exists():
            make_writable_tree(self.tmp)
            shutil.rmtree(self.tmp, ignore_errors=True)

    def test_valid_local_zip_end_to_end_readonly_and_hashes(self) -> None:
        main_php = _make_plugin_header("Example Plugin", "2.4.1", "example-plugin")
        loader_php = "<?php\nfunction example_loader() {}\n"
        zpath = _build_zip(
            self.tmp / "example-plugin-2.4.1.zip",
            {
                "example-plugin/example-plugin.php": main_php,
                "example-plugin/includes/class-loader.php": loader_php,
                "example-plugin/readme.txt": "=== Example Plugin ===\n",
            },
        )
        expected_zip_sha = compute_sha256(zpath)

        res = run_intake(
            IntakeRequest(
                out_dir=self.out,
                slug="example-plugin",
                zip_path=zpath,
                expected_version="2.4.1",
                offline=True,
            )
        )

        self.assertEqual(res.slug, "example-plugin")
        self.assertEqual(res.version, "2.4.1")
        self.assertEqual(res.manifest["zip_sha256"], expected_zip_sha)
        self.assertEqual(res.manifest["main_plugin_file"], "example-plugin.php")
        self.assertEqual(res.manifest["plugin_name"], "Example Plugin")
        self.assertFalse(res.manifest["wp_org_listed"])
        self.assertTrue(res.manifest_path.is_file())

        # Verify schema compliance
        validate_manifest(res.manifest)

        # Verify included PHP files & exact SHA-256
        included = {r["path"]: r for r in res.manifest["included_php_files"]}
        self.assertEqual(set(included.keys()), {"example-plugin.php", "includes/class-loader.php"})
        self.assertEqual(
            included["example-plugin.php"]["sha256"],
            hashlib.sha256(main_php.encode("utf-8")).hexdigest(),
        )

        # Verify read-only permissions (0444 files, 0555 dirs)
        self.assertEqual(stat.S_IMODE(os.stat(res.workspace_path).st_mode), 0o555)
        self.assertEqual(
            stat.S_IMODE(os.stat(res.workspace_path / "example-plugin.php").st_mode), 0o444
        )
        self.assertEqual(
            stat.S_IMODE(os.stat(res.workspace_path / "includes").st_mode), 0o555
        )
        self.assertEqual(stat.S_IMODE(os.stat(res.manifest_path).st_mode), 0o444)

    def test_repeated_intake_appends_history_and_keeps_run_manifests(self) -> None:
        zpath = _build_zip(
            self.tmp / "history.zip",
            {"history/history.php": _make_plugin_header("History Plugin", "1.0.0")},
        )
        first = run_intake(
            IntakeRequest(out_dir=self.out, slug="history", zip_path=zpath, offline=True)
        )
        second = run_intake(
            IntakeRequest(out_dir=self.out, slug="history", zip_path=zpath, offline=True)
        )

        ledger = self.out / "intake_ledger.jsonl"
        events = [json.loads(line) for line in ledger.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([event["disposition"] for event in events], ["new", "unchanged"])
        self.assertEqual(len({event["run_id"] for event in events}), 2)
        self.assertNotEqual(first.manifest_path, second.manifest_path)
        self.assertTrue(first.manifest_path.is_file())
        self.assertTrue(second.manifest_path.is_file())

    def test_same_version_changed_zip_is_preserved_and_flagged(self) -> None:
        original_zip = _build_zip(
            self.tmp / "same-version-a.zip",
            {"same-version/same-version.php": _make_plugin_header("Same Version", "1.0.0")},
        )
        changed_zip = _build_zip(
            self.tmp / "same-version-b.zip",
            {
                "same-version/same-version.php": _make_plugin_header("Same Version", "1.0.0")
                + "function changed_payload() {}\n"
            },
        )
        first = run_intake(
            IntakeRequest(out_dir=self.out, slug="same-version", zip_path=original_zip, offline=True)
        )
        second = run_intake(
            IntakeRequest(out_dir=self.out, slug="same-version", zip_path=changed_zip, offline=True)
        )

        events = [
            json.loads(line)
            for line in (self.out / "intake_ledger.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(events[-1]["disposition"], "same_version_reupload")
        self.assertNotEqual(first.manifest["zip_sha256"], second.manifest["zip_sha256"])
        self.assertNotEqual(first.workspace_path, second.workspace_path)
        self.assertTrue(first.workspace_path.is_dir())
        self.assertTrue(first.manifest_path.is_file())
        self.assertTrue(second.manifest_path.is_file())

    def test_ledger_disposition_matrix(self) -> None:
        ledger = self.out / "intake_ledger.jsonl"
        shared = {
            "slug": "matrix-plugin",
            "source_url": None,
            "zip_sha256": "a" * 64,
            "content_sha256": "a" * 64,
            "source_kind": "zip",
        }
        observations = [
            {"version": "1.0.0", "last_updated": "2026-01-01", "run_id": "run-1"},
            {"version": "1.0.0", "last_updated": "2026-01-01", "run_id": "run-2"},
            {"version": "1.0.0", "last_updated": "2026-02-01", "run_id": "run-3"},
            {
                "version": "1.0.0",
                "last_updated": "2026-02-01",
                "run_id": "run-4",
                "zip_sha256": "b" * 64,
                "content_sha256": "b" * 64,
            },
            {
                "version": "1.1.0",
                "last_updated": "2026-03-01",
                "run_id": "run-5",
                "zip_sha256": "c" * 64,
                "content_sha256": "c" * 64,
            },
        ]
        events = [
            append_intake_event(ledger, **(shared | observation))
            for observation in observations
        ]

        self.assertEqual(
            [event["disposition"] for event in events],
            ["new", "unchanged", "metadata_only", "same_version_reupload", "version_bump"],
        )

    def test_zip_slip_traversal_rejected(self) -> None:
        zpath = self.tmp / "traversal.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("../evil.php", "<?php echo 1;")
        with self.assertRaises(UnsafeArchiveError):
            safe_extract_zip(zpath, self.tmp / "extract_slip")

        zpath_abs = self.tmp / "abs.zip"
        with zipfile.ZipFile(zpath_abs, "w") as zf:
            zf.writestr("/tmp/evil.php", "<?php echo 1;")
        with self.assertRaises(UnsafeArchiveError):
            safe_extract_zip(zpath_abs, self.tmp / "extract_abs")

        zpath_bs = self.tmp / "backslash.zip"
        with zipfile.ZipFile(zpath_bs, "w") as zf:
            zf.writestr("plugin\\..\\..\\evil.php", "<?php echo 1;")
        with self.assertRaises(UnsafeArchiveError):
            safe_extract_zip(zpath_bs, self.tmp / "extract_bs")

    def test_zip_symlink_rejected(self) -> None:
        zpath = self.tmp / "symlink.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            info = zipfile.ZipInfo("plugin/link.php")
            info.external_attr = (0o120777 << 16)
            zf.writestr(info, "/etc/passwd")
        with self.assertRaises(UnsafeArchiveError):
            safe_extract_zip(zpath, self.tmp / "extract_sym")

    def test_version_mismatch_rejected(self) -> None:
        for slug, bad_ver, expected_ver in [
            ("wpforms-lite", "1.8.2", "1.9.1"),
            ("simple-history", "3.4.0", "4.0.0"),
        ]:
            zpath = _build_zip(
                self.tmp / f"{slug}-{bad_ver}.zip",
                {f"{slug}/{slug}.php": _make_plugin_header(slug, bad_ver, slug)},
            )
            with self.assertRaises(VersionMismatchError):
                run_intake(
                    IntakeRequest(
                        out_dir=self.out,
                        slug=slug,
                        zip_path=zpath,
                        expected_version=expected_ver,
                        offline=True,
                    )
                )

    def test_forbidden_generic_slugs_rejected(self) -> None:
        for bad_slug in ["admin", "views", "templates", "includes", "inc", "unauthenticated"]:
            self.assertIn(bad_slug, FORBIDDEN_SLUGS)
            with self.assertRaises(InvalidSlugError):
                validate_slug(bad_slug)

        # Even if a plugin header's Text Domain is a forbidden name, reject it.
        zpath = _build_zip(
            self.tmp / "bad-td.zip",
            {"unauthenticated/main.php": _make_plugin_header("Weird", "1.0.0", "unauthenticated")},
        )
        with self.assertRaises(InvalidSlugError):
            run_intake(
                IntakeRequest(
                    out_dir=self.out,
                    zip_path=zpath,
                    expected_version="1.0.0",
                    offline=True,
                )
            )

    def test_vendor_sdk_and_test_exclusion_and_hashes(self) -> None:
        zpath = _build_zip(
            self.tmp / "noisy-plugin.zip",
            {
                "noisy-plugin/noisy-plugin.php": _make_plugin_header("Noisy Plugin", "1.2.3", "noisy-plugin"),
                "noisy-plugin/includes/core.php": "<?php\n// first-party\n",
                "noisy-plugin/freemius/start.php": "<?php\ndefine('WP_FS__SDK_VERSION', '2.9.0');\n",
                "noisy-plugin/vendor_prefixed/composer.json": json.dumps(
                    {"name": "example/prefixed-bundle", "version": "1.0.4"}
                ),
                "noisy-plugin/vendor_prefixed/autoload.php": "<?php\n",
                "noisy-plugin/action-scheduler/action-scheduler.php": "<?php\n/*\nPlugin Name: Action Scheduler\nVersion: 3.8.2\n*/\n",
                "noisy-plugin/jetpack_vendor/automattic/jetpack.php": "<?php\n",
                "noisy-plugin/node_modules/pkg/index.js": "module.exports = {};\n",
                "noisy-plugin/tests/PluginTest.php": "<?php\nclass PluginTest {}\n",
                "noisy-plugin/includes/HelperTest.php": "<?php\nclass HelperTest {}\n",
                "noisy-plugin/phpunit.xml.dist": "<phpunit/>\n",
                "noisy-plugin/.github/workflows/ci.yml": "name: ci\n",
                # Relocated SDK detected via composer.json
                "noisy-plugin/custom-sdk/composer.json": json.dumps(
                    {"name": "woocommerce/action-scheduler", "version": "3.7.4"}
                ),
                "noisy-plugin/custom-sdk/lib.php": "<?php\n",
            },
        )

        res = run_intake(
            IntakeRequest(
                out_dir=self.out,
                slug="noisy-plugin",
                zip_path=zpath,
                expected_version="1.2.3",
                offline=True,
            )
        )

        included_paths = [r["path"] for r in res.manifest["included_php_files"]]
        self.assertEqual(included_paths, ["includes/core.php", "noisy-plugin.php"])

        excluded_map = {r["path"]: r["reason"] for r in res.manifest["excluded_paths"]}
        self.assertEqual(excluded_map["freemius/"], "sdk")
        self.assertEqual(excluded_map["vendor_prefixed/"], "vendor")
        self.assertEqual(excluded_map["action-scheduler/"], "sdk")
        self.assertEqual(excluded_map["jetpack_vendor/"], "sdk")
        self.assertEqual(excluded_map["node_modules/"], "node_modules")
        self.assertEqual(excluded_map["tests/"], "test")
        self.assertEqual(excluded_map["includes/HelperTest.php"], "test")
        self.assertEqual(excluded_map["phpunit.xml.dist"], "test")
        self.assertEqual(excluded_map[".github/"], "dotdir")
        self.assertEqual(excluded_map["custom-sdk/"], "sdk")

        vendor_libs = {r["library"]: r for r in res.manifest["vendor_hashes"]}
        self.assertIn("freemius", vendor_libs)
        self.assertEqual(vendor_libs["freemius"]["version"], "2.9.0")
        self.assertIn("action-scheduler", vendor_libs)
        self.assertEqual(vendor_libs["action-scheduler"]["version"], "3.8.2")
        self.assertIn("example/prefixed-bundle", vendor_libs)
        self.assertIn("woocommerce/action-scheduler", vendor_libs)

    def test_renamed_root_and_decoy_header_and_multi_plugin_guard(self) -> None:
        # Renamed root folder (`repo-main/`) with a bundled SDK decoy header inside action-scheduler/
        zpath = _build_zip(
            self.tmp / "renamed-main.zip",
            {
                "repo-main/my-plugin.php": _make_plugin_header("My Plugin", "3.0.0", "my-plugin"),
                "repo-main/action-scheduler/action-scheduler.php": _make_plugin_header(
                    "Action Scheduler", "3.8.2", "action-scheduler"
                ),
            },
        )
        res = run_intake(
            IntakeRequest(
                out_dir=self.out,
                zip_path=zpath,
                expected_version="3.0.0",
                offline=True,
            )
        )
        self.assertEqual(res.slug, "my-plugin")
        self.assertEqual(res.manifest["main_plugin_file"], "my-plugin.php")

        # Ambiguous multi-plugin archive with equal scores must fail closed.
        zpath_multi = _build_zip(
            self.tmp / "multi.zip",
            {
                "bundle/alpha.php": _make_plugin_header("Alpha Plugin", "1.0.0", "alpha"),
                "bundle/beta.php": _make_plugin_header("Beta Plugin", "1.0.0", "beta"),
            },
        )
        with self.assertRaises(MultiPluginError):
            run_intake(
                IntakeRequest(
                    out_dir=self.out,
                    zip_path=zpath_multi,
                    expected_version="1.0.0",
                    offline=True,
                )
            )

    def test_deterministic_manifest_bytes(self) -> None:
        zpath = _build_zip(
            self.tmp / "det.zip",
            {
                "det-plugin/det-plugin.php": _make_plugin_header("Det Plugin", "1.0.0", "det-plugin"),
                "det-plugin/a.php": "<?php // a\n",
                "det-plugin/b.php": "<?php // b\n",
            },
        )
        out1 = self.tmp / "out1"
        out2 = self.tmp / "out2"
        r1 = run_intake(
            IntakeRequest(out_dir=out1, slug="det-plugin", zip_path=zpath, expected_version="1.0.0", offline=True)
        )
        r2 = run_intake(
            IntakeRequest(out_dir=out2, slug="det-plugin", zip_path=zpath, expected_version="1.0.0", offline=True)
        )
        m1 = dict(r1.manifest)
        m2 = dict(r2.manifest)
        m1.pop("workspace_path")
        m2.pop("workspace_path")
        self.assertEqual(json.dumps(m1, sort_keys=True), json.dumps(m2, sort_keys=True))

    def test_cli_offline_entrypoint(self) -> None:
        zpath = _build_zip(
            self.tmp / "cli-plugin.zip",
            {"cli-plugin/cli-plugin.php": _make_plugin_header("CLI Plugin", "4.2.0", "cli-plugin")},
        )
        pkg_root = Path(__file__).resolve().parent.parent
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "cog1_intake",
                "--zip",
                str(zpath),
                "--slug",
                "cli-plugin",
                "--expected-version",
                "4.2.0",
                "--offline",
                "--out",
                str(self.out),
            ],
            cwd=str(pkg_root),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["slug"], "cli-plugin")
        self.assertEqual(payload["version"], "4.2.0")
        self.assertTrue(Path(payload["manifest_path"]).is_file())


if __name__ == "__main__":
    unittest.main()
