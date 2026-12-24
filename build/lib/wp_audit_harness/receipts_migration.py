"""APEX receipts migration/import by reference.

The APEX kill-receipt chain (imports/apex-restore-2026-12-18/runs/
receipts) is the historical record: receipts record KILLS ONLY, each
receipt hash-chained to its predecessor. This module imports that
chain into the wp-audit-harness BY REFERENCE — the source directory
is only ever read, never mutated, copied over, or re-chained:

- verify_apex_chain(): recompute every receipt hash with the exact
  APEX canonical form, walk prev_hash links from the genesis receipt
  (prev_hash = 64 zeros) to the single tip, and cross-check the
  .chain append-order file when present. Any mismatch, fork, extra
  tip, or missing genesis fails closed.
- import_apex_receipts(): verify, then write a migration manifest
  (source path, count, tip hash, genesis reference, verdict counts)
  plus a compact index JSONL into the destination. Nothing is
  written if verification fails.
- genesis_reference(): the anchor record a new harness chain starts
  from — its prev_hash is the APEX tip, so new receipts chain onto
  the imported history instead of forking it. The record itself is
  hashed with the APEX canonical form.
- verify_import(): re-read the source and confirm count/tip/genesis
  still match the manifest (drift detection after migration).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_PREV_HASH = "0" * 64
MANIFEST_NAME = "apex_receipts_migration.json"
INDEX_NAME = "apex_receipts_index.jsonl"
SCHEMA_VERSION = "1.0.0"


def apex_receipt_hash(receipt: dict[str, Any]) -> str:
    """Exact APEX canonical hash: sha256 of sorted-keys JSON sans hash."""
    data = json.dumps(
        {k: v for k, v in receipt.items() if k != "hash"},
        sort_keys=True, ensure_ascii=False,
    )
    return hashlib.sha256(data.encode()).hexdigest()


@dataclass
class ChainReport:
    ok: bool
    status: str  # VERIFY_OK | VERIFY_FAIL
    count: int = 0
    tip_hash: str | None = None
    tip_signal_id: str | None = None
    genesis_signal_id: str | None = None
    genesis_hash: str | None = None
    verdict_counts: dict[str, int] = field(default_factory=dict)
    chain_file_entries: int | None = None
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok, "status": self.status, "count": self.count,
            "tip_hash": self.tip_hash, "tip_signal_id": self.tip_signal_id,
            "genesis_signal_id": self.genesis_signal_id,
            "genesis_hash": self.genesis_hash,
            "genesis_prev_hash": GENESIS_PREV_HASH,
            "verdict_counts": self.verdict_counts,
            "chain_file_entries": self.chain_file_entries,
            "reasons": self.reasons,
        }


def _load_receipts(receipts_dir: Path) -> tuple[list[dict[str, Any]], list[str]]:
    receipts, reasons = [], []
    if not receipts_dir.is_dir():
        return [], [f"receipts dir not found: {receipts_dir}"]
    for path in sorted(receipts_dir.glob("*.json")):
        try:
            rec = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            reasons.append(f"unreadable receipt {path.name}: {exc}")
            continue
        if not isinstance(rec, dict) or not rec.get("hash"):
            reasons.append(f"receipt {path.name} missing hash")
            continue
        rec["_file"] = path.name
        receipts.append(rec)
    return receipts, reasons


def verify_apex_chain(receipts_dir: str | Path) -> ChainReport:
    """Verify the APEX receipt chain read-only. Fail-closed on any flaw."""
    receipts_dir = Path(receipts_dir)
    receipts, reasons = _load_receipts(receipts_dir)
    report = ChainReport(ok=False, status="VERIFY_FAIL", count=len(receipts),
                         reasons=reasons)
    if not receipts:
        report.reasons.append("no receipts found")
        return report

    for rec in receipts:
        if apex_receipt_hash({k: v for k, v in rec.items() if k != "_file"}) \
                != rec["hash"]:
            report.reasons.append(f"hash mismatch in {rec['_file']}")
    hashes = [r["hash"] for r in receipts]
    if len(set(hashes)) != len(hashes):
        report.reasons.append("duplicate receipt hashes (fork or copy)")

    genesis = [r for r in receipts if r.get("prev_hash") == GENESIS_PREV_HASH]
    if len(genesis) != 1:
        report.reasons.append(
            f"expected exactly 1 genesis receipt, found {len(genesis)}")
    by_prev: dict[str, dict[str, Any]] = {}
    for rec in receipts:
        prev = str(rec.get("prev_hash") or "")
        if prev in by_prev:
            report.reasons.append(f"fork: two receipts share prev_hash {prev[:12]}…")
        by_prev[prev] = rec
    referenced = {str(r.get("prev_hash")) for r in receipts}
    tips = [r for r in receipts if r["hash"] not in referenced]
    if len(tips) != 1:
        report.reasons.append(f"expected exactly 1 chain tip, found {len(tips)}")

    walked: list[dict[str, Any]] = []
    if len(genesis) == 1:
        cur: dict[str, Any] | None = genesis[0]
        seen: set[str] = set()
        while cur is not None and cur["hash"] not in seen:
            walked.append(cur)
            seen.add(cur["hash"])
            cur = by_prev.get(cur["hash"])
        if len(walked) != len(receipts):
            report.reasons.append(
                f"chain walk reached {len(walked)} of {len(receipts)} receipts "
                "(broken link or orphan receipts)")

    chain_path = receipts_dir / ".chain"
    if chain_path.is_file():
        entries = []
        for line in chain_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    report.reasons.append("unreadable .chain entry")
        report.chain_file_entries = len(entries)
        if entries and walked:
            if [e.get("hash") for e in entries] != [r["hash"] for r in walked]:
                # APEX tolerates a missing final entry (crash between file
                # write and chain append); anything else is drift.
                if [e.get("hash") for e in entries] != \
                        [r["hash"] for r in walked[:len(entries)]]:
                    report.reasons.append(".chain order does not match chain walk")

    if report.reasons:
        return report
    tip, gen = walked[-1], walked[0]
    report.ok = True
    report.status = "VERIFY_OK"
    report.tip_hash = tip["hash"]
    report.tip_signal_id = tip.get("signal_id")
    report.genesis_signal_id = gen.get("signal_id")
    report.genesis_hash = gen["hash"]
    report.verdict_counts = dict(sorted(
        Counter(str(r.get("verdict") or "unknown") for r in receipts).items()))
    return report


def genesis_reference(report: ChainReport, *, source: str) -> dict[str, Any]:
    """Anchor record chaining a new harness chain onto the APEX tip."""
    if not report.ok:
        raise ValueError("cannot anchor to an unverified APEX chain: "
                         + "; ".join(report.reasons))
    record: dict[str, Any] = {
        "type": "apex_chain_genesis_reference",
        "schema_version": SCHEMA_VERSION,
        "source": source,
        "apex_receipt_count": report.count,
        "apex_genesis_signal_id": report.genesis_signal_id,
        "apex_genesis_hash": report.genesis_hash,
        "apex_genesis_prev_hash": GENESIS_PREV_HASH,
        "apex_tip_signal_id": report.tip_signal_id,
        "apex_tip_hash": report.tip_hash,
        "prev_hash": report.tip_hash,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "note": "Reference only: APEX receipts stay in place, read-only. "
                "New harness receipts chain from prev_hash = APEX tip.",
    }
    record["hash"] = apex_receipt_hash(record)
    return record


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def import_apex_receipts(
    receipts_dir: str | Path, dest_dir: str | Path
) -> dict[str, Any]:
    """Verify the APEX chain and import it by reference into dest_dir.

    Writes the migration manifest + index JSONL only on VERIFY_OK;
    raises ValueError (writing nothing) otherwise. Source untouched.
    """
    receipts_dir, dest = Path(receipts_dir).resolve(), Path(dest_dir)
    report = verify_apex_chain(receipts_dir)
    if not report.ok:
        raise ValueError("APEX chain verification failed, import refused: "
                         + "; ".join(report.reasons))
    receipts, _ = _load_receipts(receipts_dir)
    by_prev = {str(r.get("prev_hash")): r for r in receipts}
    ordered, cur = [], by_prev[GENESIS_PREV_HASH]
    while cur is not None:
        ordered.append(cur)
        cur = by_prev.get(cur["hash"])
    index_lines = "".join(json.dumps({
        "seq": i + 1,
        "signal_id": r.get("signal_id"), "verdict": r.get("verdict"),
        "slug": r.get("slug"), "version": r.get("version"),
        "created_at": r.get("created_at"),
        "prev_hash": r.get("prev_hash"), "hash": r.get("hash"),
        "file": r.get("_file"),
    }, sort_keys=True) + "\n" for i, r in enumerate(ordered))
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "kind": "apex_receipts_migration",
        "imported_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "reference_only": True,
        "source_receipts_dir": str(receipts_dir),
        "chain": report.to_dict(),
        "genesis_reference": genesis_reference(report, source=str(receipts_dir)),
        "index_file": INDEX_NAME,
        "receipts_semantics": "APEX receipts record KILLS ONLY; "
                              "count is killed signals, not findings.",
    }
    _atomic_write(dest / INDEX_NAME, index_lines)
    _atomic_write(dest / MANIFEST_NAME,
                  json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest


def verify_import(manifest_path: str | Path) -> dict[str, Any]:
    """Re-verify the source chain against a written migration manifest."""
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    source = manifest.get("source_receipts_dir") or ""
    report = verify_apex_chain(source)
    expected = manifest.get("chain") or {}
    drift = []
    if not report.ok:
        drift.extend(report.reasons)
    for key in ("count", "tip_hash", "genesis_hash", "genesis_signal_id"):
        if getattr(report, key) != expected.get(key):
            drift.append(f"{key} drift: manifest={expected.get(key)!r} "
                         f"live={getattr(report, key)!r}")
    ref = manifest.get("genesis_reference") or {}
    if ref.get("prev_hash") != expected.get("tip_hash"):
        drift.append("genesis reference prev_hash != manifest tip_hash")
    if ref and apex_receipt_hash(
            {k: v for k, v in ref.items() if k != "hash"}) != ref.get("hash"):
        drift.append("genesis reference hash mismatch")
    return {"ok": not drift, "status": "VERIFY_OK" if not drift else "VERIFY_FAIL",
            "source": source, "live": report.to_dict(), "drift": drift}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wp-audit-receipts-migration")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("verify", "import"):
        p = sub.add_parser(name)
        p.add_argument("--receipts-dir", required=True, type=Path)
        if name == "import":
            p.add_argument("--dest-dir", required=True, type=Path)
    p_check = sub.add_parser("verify-import")
    p_check.add_argument("--manifest", required=True, type=Path)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "verify":
            report = verify_apex_chain(args.receipts_dir)
            print(json.dumps(report.to_dict(), indent=2))
            return 0 if report.ok else 1
        if args.cmd == "import":
            manifest = import_apex_receipts(args.receipts_dir, args.dest_dir)
            print(json.dumps({"imported": manifest["chain"]["count"],
                              "tip_hash": manifest["chain"]["tip_hash"],
                              "manifest": str(args.dest_dir / MANIFEST_NAME)},
                             indent=2))
            return 0
        result = verify_import(args.manifest)
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 1


if __name__ == "__main__":
    sys.exit(main())
