"""Catalogue queue driver: middle-path ordering, checkpoint/resume,
scope-tag split queues, and hourly annotation sidecar.

Mirrors the APEX continuous-hunt conventions so this harness can take
over catalogue-scale work without changing the operating picture:

- Middle-path install bands, in hunt order: 10k-500k first, then
  >500k, then 1k-9,999, then 25-999. Entries below 25 installs or with
  unknown installs are NOT silently dropped: they are parked with a
  reason (fail-closed).
- Checkpoint/resume: atomic JSON state after every item. A crash
  loses at most the in-flight item, which is retried on resume.
  Resuming against a different queue (fingerprint mismatch) is
  refused unless explicitly forced.
- Scope-tag split queues: Wordfence-shaped candidates go to the main
  queue verbatim; Patchstack-only candidates (Patchstack-shaped and
  NOT Wordfence-shaped) go to the secondary queue; REVIEW/neither is
  parked, never dropped. Hourly delivery leads with the WF-shaped
  list verbatim and gives Patchstack-only as count + breakdown +
  full-list reference.
- Hourly annotation sidecar: append-only JSONL evidence records, one
  per candidate per hour bucket, idempotent within the hour. The
  source queue/candidate file is never mutated.

Preparation only: no filing, disclosure, or live-site probing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

# (band_id, min_installs, max_installs or None) in middle-path hunt order.
BANDS: tuple[tuple[str, int, int | None], ...] = (
    ("10k-500k", 10_000, 500_000),
    (">500k", 500_001, None),
    ("1k-9999", 1_000, 9_999),
    ("25-999", 25, 999),
)
BAND_ORDER = {band_id: i for i, (band_id, _, _) in enumerate(BANDS)}
MIN_INSTALLS = 25

IN_SCOPE_SHAPED = "IN_SCOPE_SHAPED"


def _coerce_installs(value: Any) -> int | None:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    return n if n >= 0 else None


def band_for_installs(installs: Any) -> str | None:
    """Middle-path band id for an install count, or None if out of bands."""
    n = _coerce_installs(installs)
    if n is None:
        return None
    for band_id, lo, hi in BANDS:
        if n >= lo and (hi is None or n <= hi):
            return band_id
    return None


def order_catalogue(
    entries: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Order catalogue entries middle-path; return (ordered, parked).

    Within a band: installs descending, slug ascending (deterministic).
    Duplicate slugs keep the highest-install entry; the rest are parked
    as duplicates. Unknown/<25 installs are parked with a reason.
    Parked entries are returned, never dropped.
    """
    best: dict[str, dict[str, Any]] = {}
    parked: list[dict[str, Any]] = []
    for entry in entries:
        slug = str(entry.get("slug") or "").strip().lower()
        if not slug:
            parked.append({**entry, "park_reason": "missing slug"})
            continue
        installs = _coerce_installs(
            entry.get("active_installs", entry.get("installs"))
        )
        band = band_for_installs(installs)
        if band is None:
            reason = (
                "install count unknown (fail-closed)"
                if installs is None
                else f"{installs} installs below {MIN_INSTALLS} floor"
            )
            parked.append({**entry, "slug": slug, "park_reason": reason})
            continue
        record = {**entry, "slug": slug, "active_installs": installs, "band": band}
        prior = best.get(slug)
        if prior is None:
            best[slug] = record
        elif installs > prior["active_installs"]:
            parked.append({**prior, "park_reason": "duplicate slug (superseded)"})
            best[slug] = record
        else:
            parked.append({**record, "park_reason": "duplicate slug"})
    ordered = sorted(
        best.values(),
        key=lambda e: (BAND_ORDER[e["band"]], -e["active_installs"], e["slug"]),
    )
    for i, entry in enumerate(ordered):
        entry["catalogue_index"] = i
    return ordered, parked


def queue_fingerprint(ordered: list[dict[str, Any]]) -> str:
    """Stable fingerprint of an ordered queue (slug+version sequence)."""
    payload = "\n".join(
        f"{e.get('slug', '')}@{e.get('version', '')}" for e in ordered
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n",
                   encoding="utf-8")
    tmp.replace(path)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------
# Scope-tag split queues
# --------------------------------------------------------------------------

def _tag_of(candidate: dict[str, Any], program: str) -> str | None:
    """Scope tag for a program from any accepted candidate shape.

    Accepted: APEX scope-tag dict {wordfence:{tag},patchstack:{tag}}
    (optionally nested under scope_tags/tags), priority_programs /
    programs list, or route in {WORDFENCE,BOTH,PATCHSTACK,...}.
    """
    for container in (candidate, candidate.get("scope_tags") or {},
                      candidate.get("tags") or {}):
        if isinstance(container, dict):
            node = container.get(program)
            if isinstance(node, dict) and node.get("tag"):
                return str(node["tag"])
    programs = candidate.get("priority_programs") or candidate.get("programs")
    if isinstance(programs, list) and programs:
        return IN_SCOPE_SHAPED if program in programs else "OUT"
    route = str(candidate.get("route") or "").upper()
    if route in ("WORDFENCE", "BOTH", "PATCHSTACK"):
        if route == "BOTH":
            return IN_SCOPE_SHAPED
        return IN_SCOPE_SHAPED if route == program.upper() else "OUT"
    return None


def split_scope_queues(
    candidates: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """Split candidates into wordfence_main / patchstack_only / parked.

    WF-shaped (including both-program) -> main, verbatim. Patchstack-
    shaped and not WF-shaped -> secondary. Anything else (REVIEW,
    OUT/OUT, untagged) -> parked with a reason. Nothing is dropped
    and candidate dicts are not mutated.
    """
    main: list[dict[str, Any]] = []
    secondary: list[dict[str, Any]] = []
    parked: list[dict[str, Any]] = []
    for cand in candidates:
        wf = _tag_of(cand, "wordfence")
        ps = _tag_of(cand, "patchstack")
        if wf == IN_SCOPE_SHAPED:
            main.append(cand)
        elif ps == IN_SCOPE_SHAPED:
            secondary.append(cand)
        else:
            parked.append({
                **cand,
                "park_reason": f"not in-scope-shaped (wordfence={wf}, patchstack={ps})",
            })
    return {"wordfence_main": main, "patchstack_only": secondary, "parked": parked}


def _candidate_class(cand: dict[str, Any]) -> str:
    return str(
        cand.get("vulnerability_class") or cand.get("vuln_class")
        or cand.get("class_id") or cand.get("class") or "unclassified"
    )


def hourly_delivery(
    split: dict[str, list[dict[str, Any]]],
    *,
    patchstack_only_path: str | Path | None = None,
) -> dict[str, Any]:
    """Hourly delivery shape: WF-shaped verbatim first; Patchstack-only
    as count + class breakdown + reference to the full list."""
    secondary = split.get("patchstack_only", [])
    return {
        "wordfence_shaped": split.get("wordfence_main", []),
        "wordfence_shaped_count": len(split.get("wordfence_main", [])),
        "patchstack_only_count": len(secondary),
        "patchstack_only_breakdown": dict(
            sorted(Counter(_candidate_class(c) for c in secondary).items())
        ),
        "patchstack_only_full_list": (
            str(patchstack_only_path) if patchstack_only_path else None
        ),
        "parked_count": len(split.get("parked", [])),
    }


def write_split_queues(
    split: dict[str, list[dict[str, Any]]], out_dir: str | Path
) -> dict[str, str]:
    """Write main / patchstack-only / parked queue files atomically."""
    out = Path(out_dir)
    paths = {
        "wordfence_main": out / "priority-queue.json",
        "patchstack_only": out / "patchstack-only-queue.json",
        "parked": out / "parked-queue.json",
    }
    for key, path in paths.items():
        _atomic_write_json(path, split.get(key, []))
    return {k: str(v) for k, v in paths.items()}


# --------------------------------------------------------------------------
# Hourly annotation sidecar (append-only JSONL, source untouched)
# --------------------------------------------------------------------------

def candidate_key(cand: dict[str, Any]) -> str:
    if cand.get("key"):
        return str(cand["key"])
    if cand.get("fingerprint"):
        return str(cand["fingerprint"])
    if cand.get("signal_id"):
        return str(cand["signal_id"])
    slug = cand.get("plugin_slug") or cand.get("slug") or ""
    return "|".join(str(x) for x in (
        slug, cand.get("version") or cand.get("plugin_version") or "",
        _candidate_class(cand), cand.get("sink") or cand.get("decisive_ref") or "",
    ))


def default_annotator(cand: dict[str, Any]) -> dict[str, Any]:
    """Offline annotation derived from existing scope tags (no network)."""
    wf, ps = _tag_of(cand, "wordfence"), _tag_of(cand, "patchstack")
    if wf == IN_SCOPE_SHAPED and ps == IN_SCOPE_SHAPED:
        route = "BOTH"
    elif wf == IN_SCOPE_SHAPED:
        route = "WORDFENCE"
    elif ps == IN_SCOPE_SHAPED:
        route = "PATCHSTACK"
    else:
        route = "PARKED"
    return {"wordfence_tag": wf, "patchstack_tag": ps, "route": route,
            "annotator": "scope-tag-default"}


def annotate_hourly(
    candidates: list[dict[str, Any]],
    sidecar_path: str | Path,
    *,
    annotator: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    hour_bucket: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Append one annotation record per candidate for this hour bucket.

    Idempotent within the bucket: keys already present in the sidecar
    for the same bucket are skipped, so an hourly job can be re-run
    safely. The candidates themselves are never mutated.
    """
    moment = now or datetime.now(timezone.utc)
    bucket = hour_bucket or moment.strftime("%Y-%m-%dT%H")
    sidecar = Path(sidecar_path)
    sidecar.parent.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    if sidecar.is_file():
        for line in sidecar.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("hour_bucket") == bucket:
                seen.add(str(rec.get("candidate_key", "")))
    annotate = annotator or default_annotator
    written = skipped = 0
    with sidecar.open("a", encoding="utf-8") as fh:
        for cand in candidates:
            key = candidate_key(cand)
            if key in seen:
                skipped += 1
                continue
            fh.write(json.dumps({
                "candidate_key": key,
                "hour_bucket": bucket,
                "annotated_at": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "slug": cand.get("plugin_slug") or cand.get("slug"),
                "annotation": annotate(cand),
                "source_untouched": True,
            }, sort_keys=True) + "\n")
            seen.add(key)
            written += 1
    return {"sidecar": str(sidecar), "hour_bucket": bucket,
            "written": written, "skipped_already_annotated": skipped}


# --------------------------------------------------------------------------
# Checkpointed catalogue driver
# --------------------------------------------------------------------------

@dataclass
class CatalogueResult:
    completed: list[dict[str, Any]] = field(default_factory=list)
    skipped_done: list[str] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    parked: list[dict[str, Any]] = field(default_factory=list)
    remaining: int = 0
    state_path: str = ""


class CatalogueDriver:
    """Drive an ordered catalogue through a handler with checkpointing.

    handler(entry) -> record dict (stored in state; may carry a
    "candidates" list, which is split into the scope queues on disk).
    State is written atomically before (in_flight marker) and after
    each item, so a crash re-queues at most the in-flight slug.
    """

    STATE_VERSION = 1

    def __init__(self, out_dir: str | Path, *, resume: bool = True,
                 retry_errors: bool = False):
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.state_path = self.out_dir / "catalogue_state.json"
        self.resume = resume
        self.retry_errors = retry_errors

    def _load_state(self, fingerprint: str, *, force: bool) -> dict[str, Any]:
        if self.resume and self.state_path.is_file():
            try:
                state = json.loads(self.state_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                state = None
            if isinstance(state, dict) and state.get("done") is not None:
                if state.get("queue_fingerprint") != fingerprint and not force:
                    raise ValueError(
                        "checkpoint queue fingerprint mismatch — refusing to "
                        "resume against a different queue (force=True to override)"
                    )
                state["queue_fingerprint"] = fingerprint
                return state
        return {
            "state_version": self.STATE_VERSION,
            "queue_fingerprint": fingerprint,
            "started_at": _utc_now_iso(),
            "updated_at": _utc_now_iso(),
            "in_flight": None,
            "done": {},
            "errors": {},
            "band_counts": {},
        }

    def run(
        self,
        entries: list[dict[str, Any]],
        handler: Callable[[dict[str, Any]], dict[str, Any]],
        *,
        max_items: int | None = None,
        force: bool = False,
        annotate: bool = True,
    ) -> CatalogueResult:
        ordered, parked = order_catalogue(entries)
        fingerprint = queue_fingerprint(ordered)
        state = self._load_state(fingerprint, force=force)
        state["band_counts"] = dict(Counter(e["band"] for e in ordered))
        state["catalogue_total"] = len(ordered)
        state["parked_count"] = len(parked)
        _atomic_write_json(self.out_dir / "catalogue_parked.json", parked)
        result = CatalogueResult(parked=parked, state_path=str(self.state_path))
        processed = 0

        for entry in ordered:
            slug, version = entry["slug"], str(entry.get("version") or "")
            done = state["done"].get(slug)
            if done and str(done.get("version") or "") == version:
                if not (self.retry_errors and done.get("status") == "error"):
                    result.skipped_done.append(slug)
                    continue
            if max_items is not None and processed >= max_items:
                break
            processed += 1
            state["in_flight"] = {"slug": slug, "version": version,
                                  "since_epoch": time.time()}
            state["updated_at"] = _utc_now_iso()
            _atomic_write_json(self.state_path, state)
            try:
                record = dict(handler(entry) or {})
                record.setdefault("status", "done")
            except Exception as exc:  # per-plugin isolation; queue continues
                record = {"status": "error",
                          "error": f"{type(exc).__name__}: {exc}"}
                state["errors"][slug] = record["error"]
                result.errors.append({"slug": slug, "error": record["error"]})
            record.update({"slug": slug, "version": version,
                           "band": entry["band"],
                           "active_installs": entry["active_installs"],
                           "finished_at": _utc_now_iso()})
            candidates = record.pop("candidates", None)
            if candidates:
                split = split_scope_queues(list(candidates))
                record["queue_counts"] = {k: len(v) for k, v in split.items()}
                paths = write_split_queues(split, self.out_dir / "queues")
                record["queue_files"] = paths
                record["hourly_delivery"] = hourly_delivery(
                    split, patchstack_only_path=paths["patchstack_only"])
                if annotate:
                    record["annotation"] = annotate_hourly(
                        list(candidates),
                        self.out_dir / "annotations.jsonl")
            state["done"][slug] = record
            state["in_flight"] = None
            state["updated_at"] = _utc_now_iso()
            _atomic_write_json(self.state_path, state)
            if record["status"] != "error":
                result.completed.append(record)

        result.remaining = sum(
            1 for e in ordered
            if not (state["done"].get(e["slug"]) or {}).get("status")
            or str((state["done"].get(e["slug"]) or {}).get("version") or "")
            != str(e.get("version") or "")
        )
        state["remaining"] = result.remaining
        state["updated_at"] = _utc_now_iso()
        _atomic_write_json(self.state_path, state)
        return result


def make_batch_handler(out_dir: str | Path, cache_dir: str | Path, **batch_kw: Any):
    """Handler adapter: run the existing single-queue batch driver per entry."""
    from .batch import BatchConfig, run_batch  # lazy: avoids import cycle cost

    def handler(entry: dict[str, Any]) -> dict[str, Any]:
        result = run_batch(BatchConfig(
            out_dir=Path(out_dir) / entry["slug"],
            cache_dir=Path(cache_dir),
            queue=[entry],
            **batch_kw,
        ))
        if result.errors and not result.completed:
            raise RuntimeError(str(result.errors[0].get("error")))
        return {"batch_completed": result.completed,
                "batch_skipped": result.skipped,
                "triage_queue": result.triage_queue_path}

    return handler


def load_entries(path: str | Path) -> list[dict[str, Any]]:
    """Load catalogue/candidate entries from JSON list or JSONL."""
    text = Path(path).read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("["):
        data = json.loads(text)
        return [e if isinstance(e, dict) else {"slug": str(e)} for e in data]
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wp-audit-catalogue")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_order = sub.add_parser("order", help="middle-path order a catalogue file")
    p_order.add_argument("--catalogue", required=True, type=Path)
    p_order.add_argument("--out-dir", required=True, type=Path)
    p_split = sub.add_parser("split", help="scope-tag split a candidates file")
    p_split.add_argument("--candidates", required=True, type=Path)
    p_split.add_argument("--out-dir", required=True, type=Path)
    p_ann = sub.add_parser("annotate", help="append hourly annotation sidecar")
    p_ann.add_argument("--candidates", required=True, type=Path)
    p_ann.add_argument("--sidecar", required=True, type=Path)
    args = ap.parse_args(argv)

    if args.cmd == "order":
        ordered, parked = order_catalogue(load_entries(args.catalogue))
        _atomic_write_json(args.out_dir / "catalogue_ordered.json", ordered)
        _atomic_write_json(args.out_dir / "catalogue_parked.json", parked)
        print(json.dumps({"ordered": len(ordered), "parked": len(parked),
                          "band_counts": dict(Counter(e["band"] for e in ordered)),
                          "queue_fingerprint": queue_fingerprint(ordered)},
                         indent=2))
    elif args.cmd == "split":
        split = split_scope_queues(load_entries(args.candidates))
        paths = write_split_queues(split, args.out_dir)
        print(json.dumps(hourly_delivery(
            split, patchstack_only_path=paths["patchstack_only"]), indent=2,
            default=str))
    else:
        print(json.dumps(annotate_hourly(load_entries(args.candidates),
                                         args.sidecar), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
