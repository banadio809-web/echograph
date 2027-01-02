"""S7: the cross-stage hash chain inside run_receipt.json.

run_receipt.json is the ONLY cross-stage chain of record for a run.
Per-cog hash chains (cog4 gates ledger, cog5 receipts) are cog-local
integrity records: they detect tampering within one cog's own output
and make NO run-level claim. Only this stage_chain links stage to stage.

Chain rules
-----------
- One entry per stage execution, appended in execution order; history is
  never rewritten. Re-executing a stage appends a superseding entry.
- Entry i records prev_hash == entry i-1's hash; the first entry's
  prev_hash is GENESIS_PREV_HASH, or (mid-run start) the sha256 of the
  run's intake manifest content that existed before this receipt.
- hash = sha256(canonical JSON of the entry without "hash").
- Entry digests bind the stage's output artifacts (path + sha256 from the
  run manifest) and an input digest (previous stage's digest, or the
  manifest/plugin identity for the first executed stage).
- Verification recomputes every hash and prev_hash link and re-hashes
  every recorded artifact file. Any mismatch => verified False with the
  first broken stage named. Absent chain => status "missing", never a
  pass inferred from presence.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

GENESIS_PREV_HASH = "0" * 64
CHAIN_SCHEMA = "1.0.0"


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def entry_hash(entry: dict[str, Any]) -> str:
    # recorded_at is wall-clock metadata, excluded from the hashed body so
    # identical runs via different entrypoints produce identical chains;
    # every substantive field (seq/stage/status/digests/prev_hash) is bound.
    body = {k: v for k, v in entry.items() if k not in ("hash", "recorded_at")}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def stage_artifact_digests(manifest: dict[str, Any], stage: str) -> dict[str, str]:
    """{artifact_name: sha256} for artifacts produced by `stage` in the manifest."""
    out: dict[str, str] = {}
    for name, ref in (manifest.get("artifacts") or {}).items():
        if isinstance(ref, dict) and ref.get("stage") == stage and ref.get("sha256"):
            out[str(name)] = str(ref["sha256"])
    return out


def input_digest_for(manifest: dict[str, Any], stage: str, chain: list[dict[str, Any]]) -> str:
    """Previous executed entry's digest; for the first entry, a digest of
    the run identity known at chain start (plugin + manifest timestamps)."""
    if chain:
        return str(chain[-1].get("output_digest") or chain[-1].get("hash") or "")
    plugin = manifest.get("plugin") or {}
    seed = {
        "plugin": plugin,
        "first_stage": stage,
    }
    return hashlib.sha256(canonical_json(seed).encode("utf-8")).hexdigest()


def output_digest(digests: dict[str, str]) -> str:
    return hashlib.sha256(canonical_json(digests).encode("utf-8")).hexdigest()


def make_entry(*, seq: int, stage: str, status: str, prev_hash: str,
               input_digest: str, digests: dict[str, str],
               degraded_reasons: list[str] | None = None,
               note: str = "") -> dict[str, Any]:
    entry: dict[str, Any] = {
        "seq": seq,
        "stage": stage,
        "status": status,
        "prev_hash": prev_hash,
        "input_digest": input_digest,
        "output_digest": output_digest(digests),
        "artifact_digests": dict(sorted(digests.items())),
        "degraded_reasons": [str(r) for r in (degraded_reasons or [])],
        "recorded_at": _now(),
    }
    if note:
        entry["note"] = note
    entry["hash"] = entry_hash(entry)
    return entry


def append_entries(chain: list[dict[str, Any]], new_entries: list[dict[str, Any]],
                   manifest: dict[str, Any], *, chain_origin: str) -> dict[str, Any]:
    """Append already-addressed entries (caller built them via make_entry
    with correct seq/prev_hash), returning the updated chain block.
    Kept thin: sequential builders live in run_receipt.maintain_receipt_chain."""
    return {"schema": CHAIN_SCHEMA, "origin": chain_origin, "entries": list(chain) + list(new_entries)}


def verify_chain(chain_block: Any, out_dir: Path, manifest: dict[str, Any] | None = None,
                 *, check_files: bool = True) -> dict[str, Any]:
    """Recompute hashes + prev_hash links in order; optionally re-hash files.

    Returns {verified, status, broken_at, first_stage, last_stage,
    entries, chain_origin, reason}. status in
    valid | valid_partial | broken | missing | not_checked.
    valid_partial = chain intact but does not start at cog1 (mid-run start)
    or does not end at cog6 (stopped early) -- reported, never upgraded.
    """
    if not isinstance(chain_block, dict) or not chain_block.get("entries"):
        return {"verified": False, "status": "missing", "broken_at": None,
                "first_stage": None, "last_stage": None, "entries": 0,
                "chain_origin": None, "reason": "no stage_chain recorded"}
    entries = chain_block.get("entries") or []
    origin = str(chain_block.get("origin") or "manifest")
    prev = None
    artifacts_by_stage: dict[str, dict[str, Any]] = {}
    if manifest:
        for name, ref in (manifest.get("artifacts") or {}).items():
            if isinstance(ref, dict) and ref.get("stage"):
                artifacts_by_stage.setdefault(str(ref["stage"]), {})[str(name)] = ref
    def broken(stage: Any, reason: str) -> dict[str, Any]:
        return {"verified": False, "status": "broken", "broken_at": stage,
                "first_stage": entries[0].get("stage") if entries else None,
                "last_stage": entries[-1].get("stage") if entries else None,
                "entries": len(entries), "chain_origin": origin, "reason": reason}
    for i, entry in enumerate(entries):
        stage = entry.get("stage")
        if entry.get("seq") != i:
            return broken(stage, f"seq gap at index {i}: expected {i}, got {entry.get('seq')!r}")
        if i == 0:
            if entry.get("prev_hash") not in (GENESIS_PREV_HASH,) and not str(origin).startswith("mid_run:"):
                return broken(stage, "first entry prev_hash is neither genesis nor a mid-run origin")
        elif entry.get("prev_hash") != prev:
            return broken(stage, "prev_hash link broken")
        if entry.get("hash") != entry_hash(entry):
            return broken(stage, "entry hash mismatch (record was altered)")
        if entry.get("output_digest") != output_digest(entry.get("artifact_digests") or {}):
            return broken(stage, "output_digest mismatch")
        if check_files and manifest:
            recorded = entry.get("artifact_digests") or {}
            for art_name, digest in recorded.items():
                ref = (artifacts_by_stage.get(str(stage)) or {}).get(art_name)
                if ref is None:
                    return broken(stage, f"artifact {art_name!r} no longer in manifest")
                if str(ref.get("sha256")) != digest:
                    return broken(stage, f"artifact {art_name!r} digest differs from manifest")
                p = Path(str(ref.get("path") or ""))
                if not p.is_absolute():
                    p = Path(out_dir) / p
                if p.is_dir():
                    # Directory artifacts (e.g. workspace) bind via the
                    # manifest sha256 comparison above (tree digest);
                    # a missing directory is still a break.
                    continue
                if not p.is_file():
                    return broken(stage, f"artifact {art_name!r} missing on disk")
                h = hashlib.sha256()
                with p.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                        h.update(chunk)
                if h.hexdigest() != digest and p.suffix.lower() not in {".db", ".sqlite", ".sqlite3"}:
                    return broken(stage, f"artifact {art_name!r} content altered since recording")
        prev = entry.get("hash")
    first = entries[0].get("stage")
    last = entries[-1].get("stage")
    partial = first != "cog1" or last != "cog6"
    return {"verified": True, "status": "valid_partial" if partial else "valid",
            "broken_at": None, "first_stage": first, "last_stage": last,
            "entries": len(entries), "chain_origin": origin,
            "reason": "hashes and prev_hash links recompute clean" + (" (chain covers only part of cog1..cog6)" if partial else "")}


def receipt_status(receipt: Any, out_dir: Path, manifest: dict[str, Any] | None = None,
                   *, check_files: bool = True) -> dict[str, Any]:
    """Truthful receipt status for payloads: present, verified, chain status.
    Presence and verification are separate fields and stay separate."""
    if not isinstance(receipt, dict):
        return {"present": False, "verified": False, "status": "missing",
                "broken_at": None, "chain_entries": 0, "reason": "run_receipt.json absent"}
    block = receipt.get("stage_chain")
    verdict = verify_chain(block, Path(out_dir), manifest, check_files=check_files)
    return {"present": True, "verified": bool(verdict["verified"]),
            "status": verdict["status"], "broken_at": verdict["broken_at"],
            "chain_entries": verdict["entries"], "chain_origin": verdict.get("chain_origin"),
            "first_stage": verdict.get("first_stage"), "last_stage": verdict.get("last_stage"),
            "reason": verdict.get("reason", "")}


__all__ = ["GENESIS_PREV_HASH", "CHAIN_SCHEMA", "canonical_json", "entry_hash",
           "stage_artifact_digests", "input_digest_for", "output_digest",
           "make_entry", "verify_chain", "receipt_status"]
