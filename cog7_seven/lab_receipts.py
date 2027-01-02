"""Signed lab-result receipts: canonical payload, signing, verification.

Closure promotion to verified_violation requires a lab receipt that is
authenticated -- signed with a trusted lab key over a canonical payload that
binds the lab_id, the obligation subject fingerprint, the verdict, evidence
hashes, the execution timestamp, and the lab-tool version.

Trust model
-----------
Two algorithms, selected per key_id:

- hmac-sha256 (stdlib): shared lab secret. Keyring entries are secrets;
  they never appear in receipts. Only the key_id is stored.
- ed25519 (via the optional cryptography dependency): asymmetric. The
  lab holds the private key; the verifier holds only the public key.

A keyring maps key_id -> key material string:
- HMAC: the shared secret itself.
- Ed25519: a base64url-encoded 32-byte public key.

Keys are supplied by the operator (pipeline config / environment), never read
from the lab results being verified. With no trusted keys configured,
verification fails closed: nothing authenticates, nothing promotes.

Replay protection: each receipt carries a unique nonce. A verifier may
pass a seen_nonces set (persisted by the caller across runs); a receipt
whose nonce was already consumed is rejected as replayed. Within a single
closure run, duplicate nonces in the result list are also rejected.

Expiry: receipts carry executed_at (RFC3339 UTC) and are valid for
max_age_seconds (default 30 days) and may not be from the future beyond a
small clock-skew allowance.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from datetime import datetime, timezone
from typing import Any, Mapping, MutableSet

from .contract import canonical_json

RECEIPT_SCHEMA_VERSION = "1.0.0"
LAB_TOOL_VERSION = "echolab-1"
DEFAULT_MAX_AGE_SECONDS = 30 * 24 * 3600
CLOCK_SKEW_SECONDS = 300

ALG_HMAC = "hmac-sha256"
ALG_ED25519 = "ed25519"

REQUIRED_PAYLOAD_FIELDS = (
    "lab_id",
    "obligation_fingerprint",
    "verdict",
    "evidence_hashes",
    "executed_at",
    "lab_tool_version",
    "key_id",
    "algorithm",
    "nonce",
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def evidence_hashes_for(result: Mapping[str, Any]) -> list[str]:
    """Deterministic hashes of the evidence sections of a lab result."""
    hashes: list[str] = []
    for section in ("entrypoint", "source", "sink", "effect"):
        raw = result.get(section)
        if raw is None:
            continue
        hashes.append(f"{section}:{_sha256_text(canonical_json(raw))}")
    return sorted(hashes)


def build_receipt_payload(
    result: Mapping[str, Any],
    *,
    obligation_fingerprint: str,
    key_id: str,
    algorithm: str = ALG_HMAC,
    executed_at: str | None = None,
    lab_tool_version: str = LAB_TOOL_VERSION,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Canonical receipt payload binding a lab result to one obligation."""
    return {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "lab_id": str(result.get("lab_id") or ""),
        "obligation_fingerprint": str(obligation_fingerprint),
        "verdict": str(result.get("verdict") or "unknown").lower(),
        "evidence_hashes": evidence_hashes_for(result),
        "executed_at": executed_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "lab_tool_version": str(lab_tool_version),
        "key_id": str(key_id),
        "algorithm": str(algorithm),
        "nonce": nonce or secrets.token_hex(16),
    }


def sign_payload(payload: Mapping[str, Any], key_material: str) -> str:
    """Sign a canonical receipt payload. Returns a signature string."""
    message = canonical_json(dict(payload)).encode("utf-8")
    algorithm = str(payload.get("algorithm") or ALG_HMAC)
    if algorithm == ALG_HMAC:
        return hmac.new(key_material.encode("utf-8"), message, hashlib.sha256).hexdigest()
    if algorithm == ALG_ED25519:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        seed = _b64url_decode(key_material)
        if len(seed) != 32:
            raise ValueError("ed25519 signing key must be 32 bytes (base64url seed)")
        return _b64url_encode(Ed25519PrivateKey.from_private_bytes(seed).sign(message))
    raise ValueError(f"unsupported receipt algorithm: {algorithm}")


def sign_result_receipt(
    result: Mapping[str, Any],
    *,
    obligation_fingerprint: str,
    key_id: str,
    key_material: str,
    algorithm: str = ALG_HMAC,
    executed_at: str | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Mint a signed receipt block for a copy of a lab result.

    The returned result carries receipt (legacy plaintext token, kept for
    presence checks) and a receipt_signature block: {payload, signature,
    key_id, algorithm}. Only the key_id -- never the key material -- lands
    in the result.
    """
    payload = build_receipt_payload(
        result,
        obligation_fingerprint=obligation_fingerprint,
        key_id=key_id,
        algorithm=algorithm,
        executed_at=executed_at,
        nonce=nonce,
    )
    signature = sign_payload(payload, key_material)
    signed = dict(result)
    signed["receipt"] = _sha256_text(canonical_json(payload) + signature)
    signed["receipt_signature"] = {
        "payload": payload,
        "signature": signature,
        "key_id": str(key_id),
        "algorithm": str(algorithm),
    }
    return signed


def _b64url_decode(value: str) -> bytes:
    padded = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _parse_ts(value: str) -> datetime | None:
    try:
        text = value.strip().replace("Z", "+00:00")
        parsed = datetime.fromisoformat(text)
    except (ValueError, AttributeError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class ReceiptVerifier:
    """Verifies lab receipts against a trusted keyring.

    keyring maps key_id -> key material (HMAC secret, or base64url
    Ed25519 public key). seen_nonces is an optional caller-owned set of
    already-consumed nonces, updated in place on successful verification so
    replays across runs can be detected when the caller persists it.
    """

    def __init__(
        self,
        keyring: Mapping[str, str] | None = None,
        *,
        max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
        seen_nonces: MutableSet[str] | None = None,
        now: datetime | None = None,
    ) -> None:
        self.keyring = dict(keyring or {})
        self.max_age_seconds = int(max_age_seconds)
        self.seen_nonces: MutableSet[str] = seen_nonces if seen_nonces is not None else set()
        self._run_nonces: set[str] = set()
        self._now = now or datetime.now(timezone.utc)

    def verify(
        self,
        result: Mapping[str, Any],
        *,
        obligation_fingerprint: str,
        expected_lab_id: str = "",
    ) -> tuple[bool, str]:
        """Return (authenticated, reason). Never raises."""
        block = result.get("receipt_signature")
        if not isinstance(block, Mapping):
            return False, "unsigned receipt"
        payload = block.get("payload")
        signature = str(block.get("signature") or "")
        if not isinstance(payload, Mapping) or not signature:
            return False, "malformed receipt signature block"
        key_id = str(block.get("key_id") or payload.get("key_id") or "")
        missing = [f for f in REQUIRED_PAYLOAD_FIELDS if payload.get(f) in (None, "")]
        if missing:
            return False, "malformed receipt payload: missing " + ", ".join(missing)
        if str(payload.get("key_id") or "") != key_id:
            return False, "malformed receipt payload: key_id mismatch"
        algorithm = str(payload.get("algorithm") or "")
        if str(block.get("algorithm") or algorithm) != algorithm:
            return False, "malformed receipt payload: algorithm mismatch"
        if algorithm not in (ALG_HMAC, ALG_ED25519):
            return False, "unsupported receipt algorithm: " + algorithm
        if key_id not in self.keyring:
            return False, "untrusted receipt key_id: " + (key_id or "<empty>")
        if expected_lab_id and str(payload.get("lab_id") or "") != expected_lab_id:
            return False, "receipt lab_id does not match result lab_id"
        if str(payload.get("obligation_fingerprint") or "") != obligation_fingerprint:
            return False, "receipt obligation fingerprint mismatch"
        if str(payload.get("verdict") or "").lower() != str(result.get("verdict") or "unknown").lower():
            return False, "receipt verdict does not match result verdict"
        if sorted(str(h) for h in payload.get("evidence_hashes") or []) != evidence_hashes_for(result):
            return False, "receipt evidence hashes mismatch"
        executed = _parse_ts(str(payload.get("executed_at") or ""))
        if executed is None:
            return False, "malformed receipt executed_at"
        age = (self._now - executed).total_seconds()
        if age < -CLOCK_SKEW_SECONDS:
            return False, "receipt executed_at is in the future"
        if age > self.max_age_seconds:
            return False, "expired receipt"
        nonce = str(payload.get("nonce") or "")
        if nonce in self.seen_nonces or nonce in self._run_nonces:
            return False, "replayed receipt nonce"
        key_material = self.keyring[key_id]
        message = canonical_json(dict(payload)).encode("utf-8")
        ok = False
        try:
            if algorithm == ALG_HMAC:
                expected = hmac.new(key_material.encode("utf-8"), message, hashlib.sha256).hexdigest()
                ok = hmac.compare_digest(expected, signature)
            else:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

                public = Ed25519PublicKey.from_public_bytes(_b64url_decode(key_material))
                try:
                    public.verify(_b64url_decode(signature), message)
                    ok = True
                except Exception:
                    ok = False
        except Exception as exc:
            return False, "receipt verification error: " + type(exc).__name__
        if not ok:
            return False, "invalid receipt signature"
        self._run_nonces.add(nonce)
        return True, "ok"

    def consume(self, result: Mapping[str, Any]) -> None:
        block = result.get("receipt_signature") or {}
        payload = block.get("payload") or {}
        nonce = str(payload.get("nonce") or "")
        if nonce:
            self.seen_nonces.add(nonce)


def keyring_from_env(prefix: str = "ECHOLAB_KEY_") -> dict[str, str]:
    """Build a keyring from ECHOLAB_KEY_<KEY_ID_UPPER>=material env vars.

    E.g. ECHOLAB_KEY_LAB1=secret -> {lab1: secret}. Key ids are
    lowercased; the env suffix is uppercased with '-' rendered as '_'.
    """
    ring: dict[str, str] = {}
    for name, value in os.environ.items():
        if name.startswith(prefix) and value:
            key_id = name[len(prefix):].lower().replace("_", "-")
            ring[key_id] = value
    return ring


def ed25519_keypair() -> tuple[str, str]:
    """Generate an Ed25519 (seed, public key) pair as base64url strings."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    seed = private.private_bytes_raw()
    public = private.public_key().public_bytes_raw()
    return _b64url_encode(seed), _b64url_encode(public)
