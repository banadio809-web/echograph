"""Regression coverage for high-impact PHP and WordPress sink discovery."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cog4_gates.engines.builtin_scanner import scan_workspace_builtin
from cog4_gates.gates import gate_g0_wordfence_scope
from cog4_gates.models import CandidatePath


class TestBuiltinHighImpactSinkCoverage(unittest.TestCase):
    def test_default_scanner_indexes_holiday_sink_families(self) -> None:
        source = """<?php
function scan_fixture() {
    $upload = $_FILES['avatar'];
    move_uploaded_file($upload['tmp_name'], $_POST['path']);
    $secret = file_get_contents($_GET['path']);
    unlink($_POST['delete']);
    eval($_POST['code']);
    wp_set_auth_cookie($_GET['user_id']);
    wp_update_user($_POST['user']);
    update_option($_POST['option'], $_POST['value']);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "fixture.php").write_text(source, encoding="utf-8")
            candidates = scan_workspace_builtin(root)
        classes = {candidate.class_id for candidate in candidates}
        self.assertTrue(
            {
                "arbitrary_file_upload",
                "arbitrary_file_read",
                "arbitrary_file_deletion",
                "exec",
                "auth_bypass",
                "privilege_escalation",
                "arbitrary_options_update",
            }.issubset(classes),
            classes,
        )

    def test_g0_accepts_options_update_but_still_rejects_xss(self) -> None:
        def candidate(class_id: str) -> CandidatePath:
            return CandidatePath(
                id=class_id,
                class_id=class_id,
                engine="test",
                canonical_file="fixture.php",
                line=1,
                source_node="$_POST",
                intermediates=[],
                sink_node=class_id,
            )

        self.assertFalse(
            gate_g0_wordfence_scope(
                candidate("arbitrary_options_update"), enabled=True
            ).killed
        )
        self.assertEqual(
            gate_g0_wordfence_scope(candidate("xss"), enabled=True).reason_code,
            "WORDFENCE_DECJAN_OUT_OF_SCOPE_CLASS",
        )
        self.assertFalse(
            gate_g0_wordfence_scope(candidate("xss"), enabled=False).killed
        )


if __name__ == "__main__":
    unittest.main()
