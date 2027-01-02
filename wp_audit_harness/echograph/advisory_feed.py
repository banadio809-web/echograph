"""Live advisory feed ingestion (fail-closed, transport-injectable).

Vendor JSON is normalised to one canonical shape:
{source, external_id, slug, introduced, fixed, vuln_class, title, published}

Ingestion only ever writes *unreviewed* duplicate signals; it never auto-
verdicts a candidate as a duplicate and never merges root causes. Polling
fails closed per source: one broken source is reported, the rest still run.
No real network is used in tests -- pass ``transport(url) -> obj``.
"""
from __future__ import annotations

import json
import urllib.request
from typing import Any, Callable

from .models import normalize_plugin_slug
from .semantic_dedupe import similarity as _semantic_similarity

Transport = Callable[[str], Any]

CANONICAL_FIELDS = ("source", "external_id", "slug", "introduced", "fixed",
                    "vuln_class", "title", "published")


def _text(value) -> str:
    return str(value).strip() if value is not None else ""


def _first(record, *keys, default=""):
    for key in keys:
        if isinstance(record, dict) and record.get(key) not in (None, ""):
            return record[key]
    return default


def _slug_or_empty(value) -> str:
    try:
        return normalize_plugin_slug(_text(value))
    except ValueError:
        return _text(value).lower()


def _canonical(source, external_id, slug, introduced, fixed, vuln_class, title, published):
    return {
        "source": _text(source) or "unknown",
        "external_id": _text(external_id),
        "slug": _slug_or_empty(slug),
        "introduced": _text(introduced) or None,
        "fixed": _text(fixed) or None,
        "vuln_class": _text(vuln_class).lower() or None,
        "title": _text(title),
        "published": _text(published) or None,
    }


def normalize_wordfence_record(record):
    """Wordfence Intelligence JSON -> canonical advisory."""
    if not isinstance(record, dict):
        raise ValueError("wordfence record must be an object")
    external_id = _first(record, "id", "external_id", "cve", "vulnerability_id")
    if not external_id:
        raise ValueError("wordfence record lacks an id")
    affected = _first(record, "software", default={}) if isinstance(_first(record, "software"), dict) else {}
    slug = _first(record, "slug", "plugin_slug") or _first(affected, "slug", "name")
    introduced = _first(record, "introduced", "introduced_version", "affected_from")
    if not introduced and isinstance(affected, dict):
        introduced = _first(affected, "introduced", "introduced_version")
    fixed = _first(record, "fixed", "fixed_version", "patched_version")
    if not fixed and isinstance(affected, dict):
        fixed = _first(affected, "fixed", "fixed_version", "patched_version")
    vuln_class = _first(record, "vuln_class", "vulnerability_type", "type", "classification")
    title = _first(record, "title", "name", "description", default="")
    published = _first(record, "published", "published_date", "disclosure_date", "date_published")
    return _canonical("wordfence", external_id, slug, introduced, fixed, vuln_class, title, published)


def normalize_patchstack_record(record):
    """Patchstack advisories API JSON -> canonical advisory."""
    if not isinstance(record, dict):
        raise ValueError("patchstack record must be an object")
    external_id = _first(record, "id", "external_id", "patchstack_id", "cve")
    if not external_id:
        raise ValueError("patchstack record lacks an id")
    slug = _first(record, "slug", "plugin_slug", "plugin", "package")
    introduced = _first(record, "introduced", "introduced_version", "affected_from", "vulnerable_from")
    fixed = _first(record, "fixed", "fixed_version", "patched_version", "fixed_in")
    vuln_class = _first(record, "vuln_class", "vulnerability_type", "type", "classification", "vuln_type")
    title = _first(record, "title", "name", "description", default="")
    published = _first(record, "published", "published_date", "disclosure_date", "date_published")
    return _canonical("patchstack", external_id, slug, introduced, fixed, vuln_class, title, published)


def normalize_wpsec_record(record):
    """WPScan / wp-sec style JSON -> canonical advisory."""
    if not isinstance(record, dict):
        raise ValueError("wpsec record must be an object")
    external_id = _first(record, "id", "external_id", "wpsec_id", "cve", "reference")
    if not external_id:
        raise ValueError("wpsec record lacks an id")
    slug = _first(record, "slug", "plugin_slug", "plugin", "package", "target")
    introduced = _first(record, "introduced", "introduced_version", "affected_from", "vulnerable_from")
    fixed = _first(record, "fixed", "fixed_version", "patched_version", "fixed_in", "patched_in")
    if not fixed and isinstance(record.get("fixed_in"), dict):
        fixed = _first(record["fixed_in"], "version")
    vuln_class = _first(record, "vuln_class", "vulnerability_type", "type", "classification", "vuln_type")
    title = _first(record, "title", "name", "description", default="")
    published = _first(record, "published", "published_date", "disclosure_date", "date_published")
    return _canonical("wpsec", external_id, slug, introduced, fixed, vuln_class, title, published)


def normalize_osv_record(record):
    """OSV schema JSON -> canonical advisory."""
    if not isinstance(record, dict):
        raise ValueError("osv record must be an object")
    external_id = _first(record, "id", "external_id")
    if not external_id:
        raise ValueError("osv record lacks an id")
    slug = ""
    introduced = None
    fixed = None
    affected = record.get("affected") if isinstance(record.get("affected"), list) else []
    for entry in affected:
        if not isinstance(entry, dict):
            continue
        package = entry.get("package") if isinstance(entry.get("package"), dict) else {}
        if not slug:
            slug = _first(package, "name")
        ranges = entry.get("ranges") if isinstance(entry.get("ranges"), list) else []
        for rng in ranges:
            if not isinstance(rng, dict):
                continue
            for event in (rng.get("events") or []):
                if not isinstance(event, dict):
                    continue
                if introduced is None and event.get("introduced") not in (None, "", "0"):
                    introduced = event.get("introduced")
                if fixed is None and event.get("fixed") not in (None, "", "0"):
                    fixed = event.get("fixed")
        versions = entry.get("versions") if isinstance(entry.get("versions"), list) else []
        if introduced is None and versions:
            introduced = versions[0]
    vuln_class = ""
    for key in ("database_specific", "ecosystem_specific"):
        extra = record.get(key)
        if isinstance(extra, dict):
            vuln_class = _first(extra, "vuln_class", "vulnerability_type", "classification", "type")
            if vuln_class:
                break
    if not vuln_class and isinstance(record.get("aliases"), list) and record["aliases"]:
        vuln_class = ""
    title = _first(record, "summary", "title", "name", default="")
    published = _first(record, "published", "modified")
    return _canonical("osv", external_id, slug, introduced, fixed, vuln_class, title, published)


NORMALIZERS = {
    "wordfence": normalize_wordfence_record,
    "patchstack": normalize_patchstack_record,
    "wpsec": normalize_wpsec_record,
    "wpscan": normalize_wpsec_record,
    "osv": normalize_osv_record,
}


def _default_transport(url):
    with urllib.request.urlopen(url, timeout=30) as response:  # noqa: S310 - operator-supplied feed URL
        return json.loads(response.read().decode("utf-8"))


def fetch_json_feed(url, transport=None):
    """Fetch one JSON feed via transport(url); fails closed (raises) without one network success."""
    if not _text(url):
        raise ValueError("feed url is required")
    fetch = transport or _default_transport
    payload = fetch(url)
    if isinstance(payload, (str, bytes)):
        payload = json.loads(payload.decode("utf-8") if isinstance(payload, bytes) else payload)
    return payload


def _record_list(payload):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("records", "advisories", "items", "vulnerabilities", "data", "results"):
            if isinstance(payload.get(key), list):
                return payload[key]
    raise ValueError("feed payload is not a list of records")


def _normaliser_for(source, record):
    if isinstance(source, str) and source.strip().lower() in NORMALIZERS:
        return NORMALIZERS[source.strip().lower()], source.strip().lower()
    src = _text(record.get("source")).lower() if isinstance(record, dict) else ""
    if src in NORMALIZERS:
        return NORMALIZERS[src], src
    raise ValueError("unknown advisory source: %r (use wordfence/patchstack/wpsec/osv)" % (source,))


def _occurrences(store):
    rows = store.conn.execute(
        "SELECT occurrence_id, candidate_json FROM eg_candidate_occurrence ORDER BY occurrence_id").fetchall()
    out = []
    for row in rows:
        try:
            candidate = json.loads(row[1])
        except (TypeError, ValueError):
            continue
        if isinstance(candidate, dict):
            out.append((row[0], candidate))
    return out


def _matches(record, candidate):
    """Semantic similarity between a canonical advisory and a candidate."""
    pseudo = {
        "vuln_class": record.get("vuln_class") or candidate.get("vuln_class"),
        "sink_kind": candidate.get("sink_kind") or (candidate.get("sink") or {}).get("kind") if isinstance(candidate.get("sink"), dict) else candidate.get("sink_kind"),
        "guard_pattern": candidate.get("guard_pattern") or candidate.get("guard_expectation") or candidate.get("missing_guard"),
        "guards_observed": candidate.get("guards_observed"),
        "entrypoint_kind": candidate.get("entrypoint_kind"),
        "context": record.get("title") or candidate.get("context"),
        "title": record.get("title"),
    }
    return _semantic_similarity(pseudo, candidate)


def ingest_advisory_feed(store, records, min_similarity=0.0):
    """Match canonical advisories to occurrences; write unreviewed signals only.

    A record matches an occurrence when the plugin slug matches (when the
    record names one) and similarity >= min_similarity. Version ranges are
    carried in evidence but not used to suppress a signal -- a human reviews.
    Returns {"ingested": records_seen, "signals_created": n}.
    """
    if not (0.0 <= float(min_similarity) <= 1.0):
        raise ValueError("min_similarity must be within [0, 1]")
    occurrences = _occurrences(store)
    signals = 0
    ingested = 0
    for record in records or []:
        if not isinstance(record, dict):
            raise ValueError("advisory record must be an object")
        canonical = record if ("source" in record and "external_id" in record) else None
        if canonical is None:
            normaliser, _src = _normaliser_for(record.get("source"), record)
            canonical = normaliser(record)
        if not canonical.get("external_id"):
            raise ValueError("advisory record lacks external_id")
        ingested += 1
        rec_slug = _slug_or_empty(canonical.get("slug") or "")
        for occurrence_id, candidate in occurrences:
            cand_slug = _slug_or_empty(candidate.get("plugin_slug") or candidate.get("slug") or "")
            if rec_slug and cand_slug and rec_slug != cand_slug:
                continue
            sim = _matches(canonical, candidate)
            if sim < float(min_similarity):
                continue
            # Exact-slug matches with a matching class are strong even when
            # the rest of the candidate carries no tokens.
            if rec_slug and canonical.get("vuln_class") and candidate.get("vuln_class") \
                    and str(canonical["vuln_class"]).lower() != str(candidate.get("vuln_class")).lower() \
                    and sim < 1.0:
                continue
            evidence = {
                "advisory": canonical,
                "similarity": sim,
                "match_basis": "slug_and_semantic_similarity" if rec_slug else "semantic_similarity",
                "review_required": True,
                "automatic_duplicate_verdict": False,
                "merged": False,
            }
            store.record_duplicate_signal(occurrence_id, "advisory",
                                          str(canonical["external_id"]), evidence,
                                          status="unreviewed")
            signals += 1
    return {"ingested": ingested, "signals_created": signals}


def poll_feed(store, sources, transport=None):
    """Poll each source independently; one failure never kills the others.

    ``sources`` items are dicts {name?, url, source?/normalizer?/kind?} or
    plain URL strings (normaliser inferred per record). Returns a summary:
    {"sources": [...per-source status...], "ingested": n, "signals_created": n,
     "ok": bool} where ok is True only if every source succeeded.
    """
    per_source = []
    total_ingested = 0
    total_signals = 0
    all_ok = True
    for source in sources or []:
        name = ""
        url = ""
        fmt = None
        if isinstance(source, str):
            url, name = source, source
        elif isinstance(source, dict):
            url = _text(source.get("url") or source.get("feed") or source.get("endpoint"))
            name = _text(source.get("name") or source.get("source") or url)
            fmt = source.get("source") or source.get("kind") or source.get("normalizer") or source.get("format")
        else:
            per_source.append({"source": repr(source), "status": "error",
                               "error": "source must be a URL string or an object with url"})
            all_ok = False
            continue
        entry = {"source": name, "url": url, "status": "ok", "records": 0,
                 "ingested": 0, "signals_created": 0, "error": None}
        try:
            if not url:
                raise ValueError("source url is required")
            payload = fetch_json_feed(url, transport=transport)
            raw_records = _record_list(payload)
            normalised = []
            for raw in raw_records:
                if fmt:
                    fn, _ = _normaliser_for(fmt, raw)
                elif isinstance(raw, dict) and raw.get("source"):
                    fn, _ = _normaliser_for(raw.get("source"), raw)
                elif isinstance(raw, dict) and ("affected" in raw or raw.get("id") and "summary" in raw):
                    fn = normalize_osv_record
                else:
                    raise ValueError("cannot infer a normaliser for feed record; set source/format")
                normalised.append(fn(raw))
            entry["records"] = len(raw_records)
            result = ingest_advisory_feed(store, normalised)
            entry["ingested"] = result["ingested"]
            entry["signals_created"] = result["signals_created"]
            total_ingested += result["ingested"]
            total_signals += result["signals_created"]
        except Exception as exc:  # fail closed per-source, keep polling the rest
            entry["status"] = "error"
            entry["error"] = "%s: %s" % (type(exc).__name__, exc)
            all_ok = False
        per_source.append(entry)
    return {"sources": per_source, "ingested": total_ingested,
            "signals_created": total_signals, "ok": all_ok}