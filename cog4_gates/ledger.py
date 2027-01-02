"""SHA-256 hash-chained kill-receipt ledger.

Invariant:
    Receipts record KILLS ONLY. Surviving status='OPEN' candidate paths
    never receive a row in the `receipts` table.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

GENESIS_HASH = "GENESIS"
RECEIPT_SCHEMA_VERSION = "1.0.0"
_GATE_ID_RE = re.compile(r"^G[0-9]{1,2}[a-z]?$", re.IGNORECASE)
_REASON_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_-]{1,63}$")
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_MAX_EVIDENCE_BYTES = 65536
GATE_REASON_CODES = {
    "g0": frozenset({"WORDFENCE_DECJAN_OUT_OF_SCOPE_CLASS"}),
    "g1": frozenset({"EXCLUDED_VENDOR_PATH", "EXCLUDED_TEST_PATH"}),
    "g2": frozenset({
        "METHOD_DEFINITION_NOT_CALLSITE", "HIGH_CAP_GATED_OPTION_UPDATE", "INTERNAL_COUNTER_LOCK_MIGRATION",
        "LITERAL_OPTION_NAME", "CONSTANT_OPTION_NAME", "METHOD_LITERAL_OPTION_NAME",
        "OPTION_NAME_LITERAL_FOREACH", "OPTION_NAME_LITERAL_ASSIGNMENT", "FIXED_PREFIX_INT_OPTION",
        "GUARD_PROVER_DOMINATING_GUARD",  # gates.py G2 (guard_prover kill path)
    }),
    "g2a": frozenset({"STATIC_NON_PRIVILEGED_USER_META_KEY"}),
    "g3": frozenset({
        "NO_REQUEST_INPUT_TAINT", "DOMINATING_HIGH_CAP_GUARD", "OWNERSHIP_OR_CRYPTO_GUARD",
        "ALLOWLIST_BRANCH_GUARD", "GUARD_PROVER_DOMINATING_GUARD",  # gates.py G3
    }),
    "g4": frozenset({
        "VARIABLE_NAME_MATCH", "COMPOSER_CLASSLOADER", "LITERAL_INCLUDE_DIR", "REALPATH_CONTAINMENT",
        "LITERAL_INCLUDE_METHOD_PATH", "LITERAL_INCLUDE_ASSIGNMENT",
    }),
    "g5": frozenset({
        "NO_PRIVESC_SINK", "SET_CURRENT_USER_ZERO", "ADD_ROLE_READ_ONLY_CAPS",
        "REGISTRATION_OWN_ACCOUNT_LOGIN",
    }),
    "g6": frozenset({
        "NON_SQL_COMPARISON", "PREPARED_STATEMENT_SAFE", "STATIC_SQL_ARRAY_LOOKUP",
        "STATIC_SQL_WPDB_TABLE_ONLY", "SQL_VARS_RESOLVE_STATIC", "ESC_SQL_STATIC_TABLE",
    }),
    "g7": frozenset({
        "XSS_LITERAL_ACCUMULATION", "XSS_LITERAL_ARRAY_ENTRY", "XSS_LITERAL_TERNARY", "XSS_INT_CAST",
        "XSS_JSON_CONTENT_TYPE", "XSS_LITERAL_ECHO", "XSS_JSON_ENCODED_ECHO",
        "XSS_SPRINTF_NUMERIC_FORMAT", "XSS_SEGMENTS_RESOLVE_STATIC", "XSS_ESCAPED_SINK",
    }),
    "g8": frozenset({
        "UNSERIALIZE_ALLOWED_CLASSES_FALSE", "UNSERIALIZE_ADMIN_DB_READ",
        "UNSERIALIZE_VERIFIED_STORAGE_PROVENANCE", "LITERAL_EXEC_COMMAND",
    }),
    "g9": frozenset({"TYPED_SANITIZER_PROOF"}),
    "g3t": frozenset({"TAINT_MAP_PROVEN_UNTAINTED", "ESCAPING_STATE_PROVEN_SAFE"}),
    "g10": frozenset({"SSRF_SAFE_SINK"}),
}


@dataclass(frozen=True)
class ChainVerificationResult:
    """Result of verifying the SHA-256 receipt hash chain."""

    ok: bool
    status: str  # 'VERIFY_OK' | 'VERIFY_FAIL'
    length: int
    failed_seq: int | None = None
    reason: str = ""


def _sha256_hex(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def compute_evidence_hash(evidence: dict[str, Any]) -> str:
    return _sha256_hex(canonical_json(evidence))


def build_closure_evidence(
    *,
    candidate_id: str,
    class_id: str,
    canonical_file: str,
    line: int,
    source_node: str,
    sink_node: str,
    snippet: str,
    gate_id: str,
    reason_code: str,
    proof: dict[str, Any],
) -> dict[str, Any]:
    """Wrap legacy gate evidence in a versioned closure record with stable source references."""
    if not isinstance(proof, dict):
        raise ValueError("Gate closure proof must be a JSON object.")
    if not isinstance(candidate_id, str) or not candidate_id:
        raise ValueError("Candidate ID is required for a gate receipt.")
    if not isinstance(class_id, str) or not class_id:
        raise ValueError("Candidate class ID is required for a gate receipt.")
    if (
        not _GATE_ID_RE.fullmatch(gate_id)
        or not _REASON_CODE_RE.fullmatch(reason_code)
        or reason_code not in GATE_REASON_CODES.get(gate_id.lower(), frozenset())
    ):
        raise ValueError("Gate ID or reason code is not part of the stable receipt vocabulary.")
    file_path = canonical_file.replace("\\", "/")
    relative = PurePosixPath(file_path)
    if not file_path or relative.is_absolute() or ".." in relative.parts or re.match(r"^[A-Za-z]:", file_path):
        raise ValueError("Gate receipt candidate path must be workspace-relative and confined.")
    if isinstance(line, bool) or not isinstance(line, int) or line < 0:
        raise ValueError("Gate receipt line must be a non-negative integer.")

    closure = {
        "record_type": "gate_closure",
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "decision": "KILL",
        "candidate": {
            "id": candidate_id,
            "class_id": class_id,
            "file": file_path,
            "line": line,
            "source_node_sha256": _sha256_hex(source_node),
            "sink_node_sha256": _sha256_hex(sink_node),
            "snippet_sha256": _sha256_hex(snippet),
        },
        "gate": {"id": gate_id, "reason_code": reason_code},
        "cited_locations": [
            {
                "file": file_path,
                "line": line if line > 0 else None,
                "reference": "candidate_path",
                "verification": "candidate_source_reference",
            }
        ],
        "proof": proof,
    }
    encoded = canonical_json(closure).encode("utf-8")
    if len(encoded) > _MAX_EVIDENCE_BYTES:
        raise ValueError("Gate closure evidence exceeds the 64 KiB receipt limit.")
    return closure


def validate_closure_evidence(
    evidence: Any,
    *,
    candidate_id: str,
    gate_id: str,
    reason_code: str,
) -> tuple[bool, str]:
    if not isinstance(evidence, dict):
        return False, "Closure evidence is not an object."
    if evidence.get("record_type") != "gate_closure":
        return True, "legacy receipt"
    if evidence.get("schema_version") != RECEIPT_SCHEMA_VERSION:
        return False, "Unknown closure evidence schema version."
    if evidence.get("decision") != "KILL":
        return False, "Closure evidence decision is not KILL."
    if set(evidence) != {
        "record_type", "schema_version", "decision", "candidate", "gate", "cited_locations", "proof"
    }:
        return False, "Closure evidence fields do not match schema version 1.0.0."
    candidate = evidence.get("candidate")
    if not isinstance(candidate, dict) or set(candidate) != {
        "id", "class_id", "file", "line", "source_node_sha256", "sink_node_sha256", "snippet_sha256"
    }:
        return False, "Closure candidate reference is malformed."
    if candidate.get("id") != candidate_id:
        return False, "Closure evidence candidate ID does not match the receipt row."
    if not isinstance(candidate.get("class_id"), str) or not candidate["class_id"]:
        return False, "Closure candidate class is missing."
    path = candidate.get("file")
    if (
        not isinstance(path, str)
        or not path
        or "\\" in path
        or PurePosixPath(path).is_absolute()
        or ".." in PurePosixPath(path).parts
        or re.match(r"^[A-Za-z]:", path)
    ):
        return False, "Closure candidate path is not a confined relative path."
    line = candidate.get("line")
    if isinstance(line, bool) or not isinstance(line, int) or line < 0:
        return False, "Closure candidate line is invalid."
    for field in ("source_node_sha256", "sink_node_sha256", "snippet_sha256"):
        if not isinstance(candidate.get(field), str) or not _SHA256_RE.fullmatch(candidate[field]):
            return False, f"Closure candidate field {field} is not a SHA-256 digest."
    gate = evidence.get("gate")
    if not isinstance(gate, dict) or set(gate) != {"id", "reason_code"}:
        return False, "Closure gate proof is malformed."
    if (
        gate.get("id") != gate_id
        or gate.get("reason_code") != reason_code
        or reason_code not in GATE_REASON_CODES.get(str(gate_id).lower(), frozenset())
    ):
        return False, "Closure gate/reason does not match the receipt row."
    locations = evidence.get("cited_locations")
    if not isinstance(locations, list) or not 1 <= len(locations) <= 64:
        return False, "Closure evidence must include 1–64 cited locations."
    for location in locations:
        if (
            not isinstance(location, dict)
            or set(location) != {"file", "line", "reference", "verification"}
            or location.get("file") != path
            or location.get("reference") != "candidate_path"
            or location.get("verification") != "candidate_source_reference"
            or location.get("line") != (line if line > 0 else None)
        ):
            return False, "Closure citation does not match the candidate source reference."
    if not isinstance(evidence.get("proof"), dict):
        return False, "Closure proof payload must be an object."
    try:
        if len(canonical_json(evidence).encode("utf-8")) > _MAX_EVIDENCE_BYTES:
            return False, "Closure evidence exceeds the 64 KiB receipt limit."
    except (TypeError, ValueError):
        return False, "Closure evidence is not canonical JSON."
    return True, ""


def normalize_guard_idiom(text: str) -> str:
    """Collapse whitespace and variable/string literal noise to form an FP idiom key."""
    collapsed = re.sub(r"\s+", " ", text.strip().lower())
    collapsed = re.sub(r"'[^']*'|\"[^\"]*\"", "'<str>'", collapsed)
    collapsed = re.sub(r"\b\d+\b", "<num>", collapsed)
    return collapsed


def compute_fp_sig_hash(
    class_id: str,
    gate_id: str,
    reason_code: str,
    snippet: str,
) -> str:
    """Compute a stable SHA-256 signature for auto-suppressing identical guarded idioms."""
    idiom = normalize_guard_idiom(snippet)
    payload = f"{class_id}|{gate_id}|{reason_code}|{idiom}"
    return _sha256_hex(payload)


def compute_receipt_hash(
    seq: int,
    candidate_id: str,
    gate_id: str,
    reason_code: str,
    fp_sig_hash: str,
    evidence_hash: str,
    prev_hash: str,
) -> str:
    payload = (
        f"{seq}|{candidate_id}|{gate_id}|{reason_code}|"
        f"{fp_sig_hash}|{evidence_hash}|{prev_hash}"
    )
    return _sha256_hex(payload)


def lookup_auto_suppression(
    conn: sqlite3.Connection,
    fp_sig_hash: str,
) -> tuple[str, str] | None:
    """Return (gate_id, reason_code) if an identical guarded FP idiom is already receipted."""
    if not fp_sig_hash:
        return None
    row = conn.execute(
        "SELECT gate_id, reason_code FROM receipts WHERE fp_sig_hash = ? LIMIT 1",
        (fp_sig_hash,),
    ).fetchone()
    if row is None:
        return None
    return (str(row[0]), str(row[1]))


def _get_last_receipt(conn: sqlite3.Connection) -> tuple[int, str]:
    row = conn.execute(
        "SELECT seq, receipt_hash FROM receipts ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    if row is None:
        return (0, GENESIS_HASH)
    return (int(row[0]), str(row[1]))


def record_kill_receipt(
    conn: sqlite3.Connection,
    *,
    candidate_id: str,
    gate_id: str,
    reason_code: str,
    fp_sig_hash: str,
    evidence: dict[str, Any],
) -> tuple[int, str]:
    """Mark candidate_paths.status = 'KILLED_GATE' and append a hash-chained kill receipt."""
    if not gate_id or not reason_code:
        raise ValueError("gate_id and reason_code are required for kill receipts")
    candidate = conn.execute(
        """
        SELECT class_id, canonical_file, line, source_node, sink_node, snippet, status
        FROM candidate_paths WHERE id = ?
        """,
        (candidate_id,),
    ).fetchone()
    if candidate is None:
        raise ValueError(f"Cannot receipt unknown candidate {candidate_id!r}.")
    if str(candidate[6]) != "OPEN":
        raise ValueError(f"Cannot append a kill receipt for candidate status {candidate[6]!r}.")
    closure = build_closure_evidence(
        candidate_id=candidate_id,
        class_id=str(candidate[0]),
        canonical_file=str(candidate[1]),
        line=int(candidate[2]),
        source_node=str(candidate[3]),
        sink_node=str(candidate[4]),
        snippet=str(candidate[5]),
        gate_id=gate_id,
        reason_code=reason_code,
        proof=evidence,
    )
    valid, validation_reason = validate_closure_evidence(
        closure,
        candidate_id=candidate_id,
        gate_id=gate_id,
        reason_code=reason_code,
    )
    if not valid:
        raise ValueError(f"Gate closure evidence rejected: {validation_reason}")

    last_seq, prev_hash = _get_last_receipt(conn)
    next_seq = last_seq + 1

    ev_json = canonical_json(closure)
    ev_hash = compute_evidence_hash(closure)
    r_hash = compute_receipt_hash(
        seq=next_seq,
        candidate_id=candidate_id,
        gate_id=gate_id,
        reason_code=reason_code,
        fp_sig_hash=fp_sig_hash,
        evidence_hash=ev_hash,
        prev_hash=prev_hash,
    )

    conn.execute(
        "UPDATE candidate_paths SET status = 'KILLED_GATE' WHERE id = ?",
        (candidate_id,),
    )
    conn.execute(
        """
        INSERT INTO receipts (
            seq, candidate_id, gate_id, reason_code,
            fp_sig_hash, evidence_json, evidence_hash,
            prev_hash, receipt_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            next_seq,
            candidate_id,
            gate_id,
            reason_code,
            fp_sig_hash,
            ev_json,
            ev_hash,
            prev_hash,
            r_hash,
        ),
    )
    return (next_seq, r_hash)


def verify_chain(conn: sqlite3.Connection) -> ChainVerificationResult:
    """Verify full integrity of the SHA-256 `receipts` chain.

    Checks:
    1. Strictly sequential `seq` starting at 1.
    2. `prev_hash` links to `GENESIS` (seq 1) or the previous row's `receipt_hash`.
    3. `evidence_hash` matches SHA-256 of `evidence_json`.
    4. `receipt_hash` matches the recomputed SHA-256 digest.
    5. Referenced candidate exists and has `status = 'KILLED_GATE'` (kills-only invariant).
    """
    rows = conn.execute(
        """
        SELECT r.seq, r.candidate_id, r.gate_id, r.reason_code,
               r.fp_sig_hash, r.evidence_json, r.evidence_hash,
               r.prev_hash, r.receipt_hash, c.status, c.class_id, c.canonical_file,
               c.line, c.source_node, c.sink_node, c.snippet
        FROM receipts r
        LEFT JOIN candidate_paths c ON c.id = r.candidate_id
        ORDER BY r.seq ASC
        """
    ).fetchall()

    expected_prev = GENESIS_HASH
    expected_seq = 1

    for row in rows:
        (
            seq,
            candidate_id,
            gate_id,
            reason_code,
            fp_sig_hash,
            evidence_json,
            evidence_hash,
            prev_hash,
            receipt_hash,
            cand_status,
            cand_class_id,
            cand_file,
            cand_line,
            cand_source,
            cand_sink,
            cand_snippet,
        ) = row

        if seq != expected_seq:
            return ChainVerificationResult(
                ok=False,
                status="VERIFY_FAIL",
                length=len(rows),
                failed_seq=seq,
                reason=f"Sequence gap: expected {expected_seq}, got {seq}",
            )

        if (
            str(gate_id).lower() not in GATE_REASON_CODES
            or str(reason_code) not in GATE_REASON_CODES.get(str(gate_id).lower(), frozenset())
        ):
            return ChainVerificationResult(
                ok=False,
                status="VERIFY_FAIL",
                length=len(rows),
                failed_seq=seq,
                reason="Receipt contains an unknown gate ID or reason code.",
            )

        if prev_hash != expected_prev:
            return ChainVerificationResult(
                ok=False,
                status="VERIFY_FAIL",
                length=len(rows),
                failed_seq=seq,
                reason="prev_hash mismatch (broken chain link)",
            )

        try:
            parsed_ev = json.loads(evidence_json)
        except json.JSONDecodeError:
            return ChainVerificationResult(
                ok=False,
                status="VERIFY_FAIL",
                length=len(rows),
                failed_seq=seq,
                reason="evidence_json is not valid JSON",
            )

        try:
            recomputed_ev_hash = compute_evidence_hash(parsed_ev)
        except (TypeError, ValueError):
            return ChainVerificationResult(
                ok=False,
                status="VERIFY_FAIL",
                length=len(rows),
                failed_seq=seq,
                reason="evidence_json cannot be canonicalized",
            )
        if evidence_hash != recomputed_ev_hash:
            return ChainVerificationResult(
                ok=False,
                status="VERIFY_FAIL",
                length=len(rows),
                failed_seq=seq,
                reason="evidence_hash mismatch (evidence tampered)",
            )

        closure_ok, closure_reason = validate_closure_evidence(
            parsed_ev,
            candidate_id=str(candidate_id),
            gate_id=str(gate_id),
            reason_code=str(reason_code),
        )
        if not closure_ok:
            return ChainVerificationResult(
                ok=False,
                status="VERIFY_FAIL",
                length=len(rows),
                failed_seq=seq,
                reason=f"Closure evidence validation failed: {closure_reason}",
            )
        if parsed_ev.get("record_type") == "gate_closure":
            candidate = parsed_ev["candidate"]
            expected_location = (
                str(cand_class_id),
                str(cand_file).replace("\\", "/"),
                int(cand_line),
                _sha256_hex(str(cand_source)),
                _sha256_hex(str(cand_sink)),
                _sha256_hex(str(cand_snippet)),
            )
            closure_location = (
                candidate["class_id"],
                candidate["file"],
                candidate["line"],
                candidate["source_node_sha256"],
                candidate["sink_node_sha256"],
                candidate["snippet_sha256"],
            )
            if candidate_id != candidate["id"] or closure_location != expected_location:
                return ChainVerificationResult(
                    ok=False,
                    status="VERIFY_FAIL",
                    length=len(rows),
                    failed_seq=seq,
                    reason="Closure candidate reference does not match the candidate row.",
                )

        recomputed_receipt_hash = compute_receipt_hash(
            seq=seq,
            candidate_id=candidate_id,
            gate_id=gate_id,
            reason_code=reason_code,
            fp_sig_hash=fp_sig_hash,
            evidence_hash=evidence_hash,
            prev_hash=prev_hash,
        )
        if receipt_hash != recomputed_receipt_hash:
            return ChainVerificationResult(
                ok=False,
                status="VERIFY_FAIL",
                length=len(rows),
                failed_seq=seq,
                reason="receipt_hash mismatch (receipt row tampered)",
            )

        if cand_status != "KILLED_GATE":
            return ChainVerificationResult(
                ok=False,
                status="VERIFY_FAIL",
                length=len(rows),
                failed_seq=seq,
                reason=f"Kills-only invariant violated: candidate status is {cand_status!r}",
            )

        expected_prev = receipt_hash
        expected_seq += 1

    return ChainVerificationResult(
        ok=True,
        status="VERIFY_OK",
        length=len(rows),
    )
