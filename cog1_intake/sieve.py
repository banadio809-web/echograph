"""Zip-stream sieve: cheap first-pass classification before deep parsing.

Plan 02 (Wave 1) foundation. Streams PHP entries directly from a plugin ZIP,
hashes them, token-matches entrypoints/sinks/guards/state writes, and emits a
deterministic decision record with evidence. No extraction is required and no
entry is killed on filename alone.

Feature flag: ``zip_stream_sieve_ast_cache`` (env
``WP_AUDIT_ZIP_STREAM_SIEVE_AST_CACHE=1``); default off.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "zip_stream_sieve_ast_cache"
FLAG_ENV = "WP_AUDIT_ZIP_STREAM_SIEVE_AST_CACHE"
SYMLINK_MODE = 0o120000

_VENDOR_HINT = re.compile(r"(^|/)(vendor|vendor_prefixed|node_modules)(/|$)", re.I)
_TEST_HINT = re.compile(r"(^|/)(tests?|spec)(/|$)", re.I)

_ENTRYPOINT_PATTERNS: list[tuple[str, bool, re.Pattern[str]]] = [
    ("wp_ajax_nopriv", True, re.compile(r"wp_ajax_nopriv_[A-Za-z0-9_]+")),
    ("wp_ajax", True, re.compile(r"wp_ajax_[A-Za-z0-9_]+")),
    ("admin_post_nopriv", True, re.compile(r"admin_post_nopriv_[A-Za-z0-9_]+")),
    ("admin_post", True, re.compile(r"admin_post_[A-Za-z0-9_]+")),
    ("rest_route", True, re.compile(r"\bregister_rest_route\s*\(")),
    ("shortcode", True, re.compile(r"\badd_shortcode\s*\(")),
    ("admin_menu_page", False, re.compile(r"\badd_(?:menu|submenu)_page\s*\(")),
    ("admin_menu_hook", False, re.compile(r"\badmin_menu\b")),
]

_SINK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("option_write", re.compile(r"\b(?:update_option|update_site_option|add_option|add_site_option)\s*\(")),
    ("file_read", re.compile(r"\b(?:file_get_contents|readfile|fopen)\s*\(")),
    ("file_write", re.compile(r"\b(?:file_put_contents|fwrite)\s*\(")),
    ("file_delete", re.compile(r"\b(?:unlink|wp_delete_file)\s*\(")),
    ("upload", re.compile(r"\b(?:move_uploaded_file|wp_handle_upload)\s*\(")),
    ("exec", re.compile(r"\b(?:eval|system|shell_exec|passthru|exec)\s*\(")),
    ("include", re.compile(r"\b(?:include|require)(?:_once)?\b")),
    ("sql", re.compile(r"\$wpdb\s*->\s*(?:query|get_results|get_var|get_row)\s*\(")),
    ("state_write", re.compile(r"\b(?:update_post_meta|update_user_meta|set_transient|wp_insert_post)\s*\(")),
]

_GUARD_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("capability", re.compile(r"\bcurrent_user_can\s*\(")),
    ("nonce", re.compile(r"\b(?:wp_verify_nonce|check_admin_referer|check_ajax_referer)\s*\(")),
    ("permission_callback", re.compile(r"['\"]permission_callback['\"]")),
]

_DYNAMIC_PATTERNS = re.compile(
    r"\$\$|call_user_func|\bdo_action\s*\(\s*\$|\badd_action\s*\(\s*\$"
)


def feature_enabled() -> bool:
    """Plan 02 is off unless explicitly enabled."""
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _file_sha256(path: Path) -> str:
    """Streamed hash (never loads a whole zip into memory)."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_entry(name: str, info: zipfile.ZipInfo) -> str | None:
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        return "absolute path in archive"
    if ".." in PurePosixPath(normalized).parts:
        return "path traversal entry in archive"
    mode = (info.external_attr >> 16) & 0o170000
    if mode == SYMLINK_MODE:
        return "symlink entry in archive"
    return None


def _scan_text(
    text: str,
    file_name: str,
    patterns: list[tuple[str, re.Pattern[str]]],
    token_key: str,
) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for label, pattern in patterns:
        for match in pattern.finditer(text):
            hits.append(
                {
                    token_key: match.group(0),
                    "kind": label,
                    "line": text.count("\n", 0, match.start()) + 1,
                    "file": file_name,
                }
            )
    return hits


def _match_entrypoints(text: str, file_name: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for label, low_priv, pattern in _ENTRYPOINT_PATTERNS:
        for match in pattern.finditer(text):
            hits.append(
                {
                    "token": match.group(0),
                    "kind": label,
                    "low_privilege": low_priv,
                    "line": text.count("\n", 0, match.start()) + 1,
                    "file": file_name,
                }
            )
    return hits


def _slug_version(file_name: str) -> tuple[str, str]:
    stem = Path(file_name).stem
    m = re.match(r"^(.*)\.(\d[\w.+-]*)$", stem)
    return (m.group(1), m.group(2)) if m else (stem, "")


def _finalize_receipt(record: dict[str, Any]) -> dict[str, Any]:
    body = {k: v for k, v in record.items() if k != "receipt"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    record["receipt"] = _sha256(canonical)
    return record


def validate_sieve_record(record: dict[str, Any]) -> None:
    """Raise ValueError when a persisted sieve record is malformed."""
    required = {
        "schema_version", "slug", "version", "zip_sha256", "php_files",
        "php_bytes", "entrypoint_hits", "sink_hits", "guard_hits",
        "decision", "decision_reason", "kill_reason", "token_evidence", "receipt",
    }
    missing = sorted(required - set(record))
    if missing:
        raise ValueError(f"sieve record missing fields: {', '.join(missing)}")
    if record["schema_version"] != SCHEMA_VERSION:
        raise ValueError("unsupported sieve record schema_version")
    if record["decision"] not in {"deep_scan", "park", "kill"}:
        raise ValueError("invalid sieve decision")
    for field in ("entrypoint_hits", "sink_hits", "guard_hits", "token_evidence"):
        if not isinstance(record[field], list):
            raise ValueError(f"{field} must be a list")
    if not isinstance(record["php_files"], int) or record["php_files"] < 0:
        raise ValueError("php_files must be a non-negative integer")


def sieve_plugin_zip(zip_path: Path | str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Sieve one plugin ZIP without extracting it.

    Returns ``(sieve_result, file_occurrences)``.
    """
    path = Path(zip_path)
    slug, version = _slug_version(path.name)
    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "slug": slug,
        "version": version,
        "zip_sha256": _file_sha256(path),
        "php_files": 0,
        "php_bytes": 0,
        "entrypoint_hits": [],
        "sink_hits": [],
        "guard_hits": [],
        "decision": "park",
        "decision_reason": "",
        "kill_reason": None,
        "token_evidence": [],
    }
    occurrences: list[dict[str, Any]] = []

    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        record.update(
            decision="kill",
            decision_reason="corrupt ZIP or unreadable archive",
            kill_reason="ERR_CORRUPT_ZIP",
        )
        record["token_evidence"] = [{"kind": "error", "slot": "archive", "error": str(exc)}]
        return _finalize_receipt(record), occurrences

    with archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            unsafe = _validate_entry(info.filename, info)
            if unsafe is not None:
                record.update(
                    decision="kill",
                    decision_reason=unsafe,
                    kill_reason="ERR_UNSAFE_ARCHIVE",
                )
                record["token_evidence"] = [
                    {"kind": "error", "slot": "archive_entry", "entry": info.filename, "error": unsafe}
                ]
                return _finalize_receipt(record), occurrences
            name = info.filename.replace("\\", "/")
            if not name.lower().endswith(".php"):
                continue
            try:
                raw = archive.read(info)
            except (KeyError, OSError, zipfile.BadZipFile) as exc:
                record["token_evidence"].append(
                    {"kind": "error", "slot": "entry_read", "entry": name, "error": str(exc)}
                )
                continue
            record["php_files"] += 1
            record["php_bytes"] += len(raw)
            is_vendor = bool(_VENDOR_HINT.search(name))
            is_test = bool(_TEST_HINT.search(name))
            occurrences.append(
                {
                    "schema_version": SCHEMA_VERSION,
                    "file_sha256": _sha256(raw),
                    "slug": slug,
                    "version": version,
                    "path": name,
                    "is_vendor": is_vendor,
                    "is_test": is_test,
                }
            )
            if is_vendor or is_test:
                continue
            text = raw.decode("utf-8", errors="ignore")
            record["entrypoint_hits"].extend(_match_entrypoints(text, name))
            record["sink_hits"].extend(_scan_text(text, name, _SINK_PATTERNS, "sink_token"))
            record["guard_hits"].extend(_scan_text(text, name, _GUARD_PATTERNS, "guard_token"))
            if _DYNAMIC_PATTERNS.search(text):
                record["token_evidence"].append({"kind": "dynamic_registration", "file": name})

    has_entry = bool(record["entrypoint_hits"])
    has_sink = bool(record["sink_hits"])
    low_priv = any(hit.get("low_privilege") for hit in record["entrypoint_hits"])
    if has_entry and has_sink and low_priv:
        record["decision"] = "deep_scan"
        record["decision_reason"] = "low-privilege entrypoint token co-occurs with a sink token"
    elif has_entry and has_sink:
        record["decision"] = "park"
        record["decision_reason"] = "sink present but entrypoint tokens look admin-only"
    elif any(ev.get("kind") == "dynamic_registration" for ev in record["token_evidence"]):
        record["decision"] = "park"
        record["decision_reason"] = "dynamic registration tokens require review"
    else:
        record["decision"] = "park"
        record["decision_reason"] = "no paid actor-to-sink plausibility proven"

    return _finalize_receipt(record), occurrences


def sieve_corpus(corpus_dir: Path | str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Sieve every ZIP in a corpus directory in deterministic filename order."""
    root = Path(corpus_dir)
    results: list[dict[str, Any]] = []
    occurrences: list[dict[str, Any]] = []
    for zip_path in sorted(root.glob("*.zip")):
        result, files = sieve_plugin_zip(zip_path)
        results.append(result)
        occurrences.extend(files)
    return results, occurrences


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--workers", type=int, default=1)
    args = parser.parse_args(argv)

    results, occurrences = sieve_corpus(args.corpus)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as handle:
        for record in results:
            validate_sieve_record(record)
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    occ_path = args.out.with_name(args.out.stem + "_file_occurrences.jsonl")
    with occ_path.open("w", encoding="utf-8") as handle:
        for item in occurrences:
            handle.write(json.dumps(item, sort_keys=True) + "\n")
    counts: dict[str, int] = {}
    for record in results:
        counts[record["decision"]] = counts.get(record["decision"], 0) + 1
    print(json.dumps({"plugins": len(results), "decisions": counts, "out": str(args.out)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
