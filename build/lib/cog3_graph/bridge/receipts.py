"""Deterministic per-file bridge receipts with hash-chained stable fields."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Iterable

RECEIPT_SCHEMA_VERSION = "1.0.0"
GENESIS_HASH = "0" * 64
_HASHED_FIELDS = (
    "schema_version",
    "request_id",
    "plugin_slug",
    "plugin_version",
    "path",
    "source_sha256",
    "status",
    "error_code",
    "attempts",
    "exit_status",
    "parser_version",
    "protocol_version",
    "previous_hash",
)


def _stable_payload(receipt: dict[str, Any]) -> bytes:
    return json.dumps(
        {field: receipt.get(field) for field in _HASHED_FIELDS},
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def build_receipt_chain(events: Iterable[dict[str, Any]]) -> tuple[list[dict[str, Any]], str]:
    ordered = sorted(events, key=lambda event: (str(event.get("path", "")), str(event.get("request_id", ""))))
    receipts: list[dict[str, Any]] = []
    previous_hash = GENESIS_HASH
    for event in ordered:
        receipt = {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "request_id": event.get("request_id"),
            "plugin_slug": str(event.get("plugin_slug", ""))[:128],
            "plugin_version": str(event.get("plugin_version", ""))[:128],
            "path": str(event.get("path", ""))[:1024].replace("\\", "/"),
            "source_sha256": str(event.get("source_sha256", "")),
            "status": str(event.get("status", "error")),
            "error_code": event.get("error_code"),
            "attempts": max(1, int(event.get("attempts", 1))),
            "exit_status": event.get("exit_status"),
            "parser_version": str(event.get("parser_version", "unknown"))[:100],
            "protocol_version": str(event.get("protocol_version", "unknown"))[:32],
            "previous_hash": previous_hash,
            "timing_ms": max(0, int(event.get("timing_ms", 0))),
            "soft_timeout": bool(event.get("soft_timeout", False)),
            "memory_usage_bytes": max(0, int(event.get("memory_usage_bytes", 0))),
            "memory_peak_bytes": max(0, int(event.get("memory_peak_bytes", 0))),
            "stderr_summary": str(event.get("stderr_summary", ""))[-1024:],
        }
        receipt["receipt_hash"] = hashlib.sha256(previous_hash.encode("ascii") + _stable_payload(receipt)).hexdigest()
        receipts.append(receipt)
        previous_hash = receipt["receipt_hash"]
    return receipts, previous_hash


def verify_receipt_chain(receipts: Iterable[dict[str, Any]]) -> bool:
    previous_hash = GENESIS_HASH
    for receipt in receipts:
        if receipt.get("schema_version") != RECEIPT_SCHEMA_VERSION or receipt.get("previous_hash") != previous_hash:
            return False
        expected = hashlib.sha256(previous_hash.encode("ascii") + _stable_payload(receipt)).hexdigest()
        if receipt.get("receipt_hash") != expected:
            return False
        previous_hash = expected
    return True


def write_receipt_jsonl(path: Path, events: Iterable[dict[str, Any]]) -> tuple[list[dict[str, Any]], str]:
    receipts, chain_hash = build_receipt_chain(events)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    content = "".join(
        json.dumps(receipt, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n"
        for receipt in receipts
    ).encode("utf-8")
    fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        temp_path.replace(target)
    finally:
        temp_path.unlink(missing_ok=True)
    return receipts, chain_hash


def write_duckdb_receipts(jsonl_path: Path, database_path: Path, *, plugin_slug: str, plugin_version: str) -> bool:
    """Optionally mirror a verified JSONL chain into a local DuckDB artifact without network extensions."""
    try:
        import duckdb
    except ImportError:
        return False
    lines = [line for line in Path(jsonl_path).read_text(encoding="utf-8").splitlines() if line.strip()]
    receipts = [json.loads(line) for line in lines]
    if not verify_receipt_chain(receipts):
        raise ValueError("Refusing to mirror an invalid PHP bridge receipt chain into DuckDB.")
    target = Path(database_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    os.close(fd)
    temp_path = Path(temp_name)
    temp_path.unlink(missing_ok=True)
    connection = None
    try:
        connection = duckdb.connect(str(temp_path))
        connection.execute(
            "CREATE TABLE bridge_receipts ("
            "plugin_slug VARCHAR, plugin_version VARCHAR, request_id VARCHAR, path VARCHAR, "
            "source_sha256 VARCHAR, status VARCHAR, error_code VARCHAR, attempts INTEGER, exit_status INTEGER, "
            "parser_version VARCHAR, protocol_version VARCHAR, previous_hash VARCHAR, receipt_hash VARCHAR, "
            "timing_ms BIGINT, soft_timeout BOOLEAN, memory_usage_bytes BIGINT, memory_peak_bytes BIGINT, stderr_summary VARCHAR)"
        )
        connection.execute(
            "CREATE TABLE bridge_receipt_runs (plugin_slug VARCHAR, plugin_version VARCHAR, "
            "receipt_count INTEGER, chain_sha256 VARCHAR)"
        )
        for receipt in receipts:
            connection.execute(
                "INSERT INTO bridge_receipts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    plugin_slug,
                    plugin_version,
                    receipt.get("request_id"),
                    receipt["path"],
                    receipt["source_sha256"],
                    receipt["status"],
                    receipt.get("error_code"),
                    receipt["attempts"],
                    receipt.get("exit_status"),
                    receipt["parser_version"],
                    receipt["protocol_version"],
                    receipt["previous_hash"],
                    receipt["receipt_hash"],
                    receipt["timing_ms"],
                    receipt["soft_timeout"],
                    receipt["memory_usage_bytes"],
                    receipt["memory_peak_bytes"],
                    receipt["stderr_summary"],
                ],
            )
        chain_hash = receipts[-1]["receipt_hash"] if receipts else GENESIS_HASH
        connection.execute(
            "INSERT INTO bridge_receipt_runs VALUES (?, ?, ?, ?)",
            [plugin_slug, plugin_version, len(receipts), chain_hash],
        )
        connection.close()
        connection = None
        temp_path.replace(target)
        return True
    finally:
        if connection is not None:
            connection.close()
        temp_path.unlink(missing_ok=True)


__all__ = [
    "GENESIS_HASH",
    "RECEIPT_SCHEMA_VERSION",
    "build_receipt_chain",
    "verify_receipt_chain",
    "write_receipt_jsonl",
    "write_duckdb_receipts",
]