"""Receipt-shaped adapter contracts (EG-005).

Every adapter returns a receipt. No silent fallback: a degraded
receipt must name the fallback in errors or artifacts.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

STATUSES = ("ok", "degraded", "failed", "skipped")
REQUIRED = ("receipt_id", "adapter", "adapter_version", "input_hash",
            "started_at", "duration_ms", "status", "artifacts",
            "errors", "evidence_refs", "policy_versions")


def hash_input(obj: Any) -> str:
    payload = json.dumps(obj, sort_keys=True, default=str,
                         separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def make_receipt(adapter: str, adapter_version: str, input_obj: Any,
                 status: str = "ok", duration_ms: int = 0,
                 artifacts: list | None = None,
                 errors: list | None = None,
                 evidence_refs: list | None = None,
                 policy_versions: dict | None = None) -> dict[str, Any]:
    if status not in STATUSES:
        raise ValueError("status must be one of " + ", ".join(STATUSES))
    if status == "degraded" and not errors:
        raise ValueError("degraded receipt must name the fallback in errors")
    receipt = {
        "receipt_id": "rcpt_" + uuid.uuid4().hex[:20],
        "adapter": adapter,
        "adapter_version": adapter_version,
        "input_hash": hash_input(input_obj),
        "started_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "duration_ms": int(duration_ms),
        "status": status,
        "artifacts": artifacts or [],
        "errors": errors or [],
        "evidence_refs": evidence_refs or [],
        "policy_versions": policy_versions or {},
    }
    validate_receipt(receipt)
    return receipt


def validate_receipt(receipt: dict[str, Any]) -> None:
    missing = [k for k in REQUIRED if k not in receipt]
    if missing:
        raise ValueError("receipt missing keys: " + ", ".join(missing))
    if receipt["status"] not in STATUSES:
        raise ValueError("receipt status is not a known value")
    if not str(receipt["input_hash"]).startswith("sha256:"):
        raise ValueError("receipt input_hash must start with sha256:")
