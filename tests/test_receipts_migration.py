"""APEX receipts migration/import by reference (2026-12-20)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.receipts_migration import (
    GENESIS_PREV_HASH,
    apex_receipt_hash,
    genesis_reference,
    import_apex_receipts,
    verify_apex_chain,
    verify_import,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
REAL_RECEIPTS = (REPO_ROOT.parent.parent / "apex-restore-2026-12-18"
                 / "runs" / "receipts")


def make_chain(directory: Path, n: int = 3) -> list[dict]:
    directory.mkdir(parents=True, exist_ok=True)
    receipts, prev = [], GENESIS_PREV_HASH
    chain_lines = []
    for i in range(n):
        rec = {"signal_id": f"sig-{i}", "verdict": "KILL_FP_2",
               "slug": f"plugin-{i}", "version": "1.0",
               "prev_hash": prev, "created_at": f"2026-12-19T00:0{i}:00Z"}
        rec["hash"] = apex_receipt_hash(rec)
        (directory / f"sig-{i}.json").write_text(json.dumps(rec, indent=2))
        chain_lines.append(json.dumps(
            {"signal_id": rec["signal_id"], "hash": rec["hash"],
             "prev": prev, "at": rec["created_at"]}, sort_keys=True))
        receipts.append(rec)
        prev = rec["hash"]
    (directory / ".chain").write_text("\n".join(chain_lines) + "\n")
    return receipts


class TestVerifyAndImport(unittest.TestCase):
    def test_verify_import_and_genesis_reference(self):
        with tempfile.TemporaryDirectory() as td:
            src, dest = Path(td) / "receipts", Path(td) / "dest"
            receipts = make_chain(src)
            report = verify_apex_chain(src)
            self.assertTrue(report.ok, report.reasons)
            self.assertEqual(report.count, 3)
            self.assertEqual(report.tip_hash, receipts[-1]["hash"])
            self.assertEqual(report.genesis_signal_id, "sig-0")
            self.assertEqual(report.verdict_counts, {"KILL_FP_2": 3})
            self.assertEqual(report.chain_file_entries, 3)

            before = {p.name: p.read_bytes() for p in src.iterdir()}
            manifest = import_apex_receipts(src, dest)
            self.assertEqual({p.name: p.read_bytes() for p in src.iterdir()},
                             before)  # source untouched
            ref = manifest["genesis_reference"]
            self.assertEqual(ref["prev_hash"], receipts[-1]["hash"])
            self.assertEqual(ref["apex_receipt_count"], 3)
            self.assertEqual(apex_receipt_hash(
                {k: v for k, v in ref.items() if k != "hash"}), ref["hash"])
            index = [json.loads(l) for l in
                     (dest / "apex_receipts_index.jsonl").read_text().splitlines()]
            self.assertEqual([r["seq"] for r in index], [1, 2, 3])
            self.assertEqual(index[0]["prev_hash"], GENESIS_PREV_HASH)
            check = verify_import(dest / "apex_receipts_migration.json")
            self.assertTrue(check["ok"], check["drift"])

    def test_tamper_fork_and_missing_genesis_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            src, dest = Path(td) / "receipts", Path(td) / "dest"
            make_chain(src)
            victim = src / "sig-1.json"
            rec = json.loads(victim.read_text())
            rec["note"] = "tampered"
            victim.write_text(json.dumps(rec))
            report = verify_apex_chain(src)
            self.assertFalse(report.ok)
            self.assertTrue(any("hash mismatch" in r for r in report.reasons))
            with self.assertRaises(ValueError):
                import_apex_receipts(src, dest)
            self.assertFalse(dest.exists())  # nothing written on failure
            with self.assertRaises(ValueError):
                genesis_reference(report, source=str(src))

        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "receipts"
            receipts = make_chain(src, n=2)
            fork = {"signal_id": "fork", "verdict": "KILL_FP_1",
                    "prev_hash": receipts[0]["hash"]}
            fork["hash"] = apex_receipt_hash(fork)
            (src / "fork.json").write_text(json.dumps(fork))
            report = verify_apex_chain(src)
            self.assertFalse(report.ok)
            self.assertTrue(any("fork" in r or "tip" in r
                                for r in report.reasons))

        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "receipts"
            make_chain(src, n=1)
            rec = json.loads((src / "sig-0.json").read_text())
            rec["prev_hash"] = "f" * 64
            rec["hash"] = apex_receipt_hash(rec)
            (src / "sig-0.json").write_text(json.dumps(rec))
            report = verify_apex_chain(src)
            self.assertFalse(report.ok)
            self.assertTrue(any("genesis" in r for r in report.reasons))


@unittest.skipUnless(REAL_RECEIPTS.is_dir(), "APEX restore receipts not present")
class TestRealApexChain(unittest.TestCase):
    def test_real_restore_chain_verifies(self):
        report = verify_apex_chain(REAL_RECEIPTS)
        self.assertTrue(report.ok, report.reasons[:5])
        self.assertGreater(report.count, 0)
        self.assertEqual(len(report.tip_hash), 64)
        self.assertEqual(report.chain_file_entries, report.count)


if __name__ == "__main__":
    unittest.main()
