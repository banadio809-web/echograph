# Lab Confirmation Data Contract

**Part of:** Phase 2 — Cog7 Isolation (W1)
**Status:** Defined for implementation
**Applies to:** Cog6 input, Cog7 closure output, external lab confirmation

---

## Purpose

Core pipeline (Cogs 1–6) ends at Cog6. Lab confirmation is an external, explicit
input — never an implicit call from core into Cog7/EchoSpider/runtime_lab.

This contract defines the format of a **signed, bound, fingerprint-matched
isolated-lab confirmation** that can be supplied to Cog6 as evidence that a
static candidate was confirmed by an isolated lab.

---

## Contract: Isolated-Lab Confirmation

A confirmation is a JSON object with the following fields:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `obligation_id` | string | Yes | Names the obligation being confirmed. Must match a Cog6 obligation identifier. |
| `lab_id` | string | Yes | Isolated lab run identifier. Uniquely identifies the lab execution. |
| `entrypoint` | object | Yes | Binds to the static candidate. `{ "id": "<entrypoint id>", "callback": "<callback>" }`. |
| `verdict` | string | Yes | One of: `"confirmed"`, `"refuted"`, `"unknown"`. Only `"confirmed"` promotes. |
| `receipt` | object or string | Yes | Signed, bound receipt from the isolated lab. May be a full receipt object or a reference string. |
| `fingerprint` | string | Yes | Fingerprint that must match the static candidate's fingerprint. |
| `signed_by` | string | Yes | Lab signing key identifier. |
| `signature` | string | Yes | Detached signature over the receipt (or canonical JSON of the confirmation minus this field). |

---

## Validity Rules

A confirmation is **valid** only when ALL of the following hold:

1. `verdict == "confirmed"` — `"refuted"` demotes; `"unknown"` is unresolved
2. The receipt cryptographically verifies against `signed_by`
3. `fingerprint` matches the static candidate's fingerprint (exact string equality)
4. `entrypoint.id` or `entrypoint.callback` binds to the same actor/resource/effect/trace as the static candidate
5. `lab_id` corresponds to an isolated (non-production) lab environment

If any rule fails, the confirmation is invalid and the candidate remains at
its static exposure label — never promoted without a valid confirmation.

---

## Data Flow

```
Cog 5 survivors
      |
      v
[External Cog7 / EchoSpider / runtime lab run]
      |
      v
cog7/closure.json          (Cog7 closure output)
cog7/echospider/labels.jsonl  (EchoSpider labels)
      |
      v
[External step: apply_cog7_dynamic_feedback()]
      |  reads closure.json + labels.jsonl
      |  modifies survivor records (promote/demote)
      v
Modified survivors JSONL  ──►  Cog 6 input (survivors_path)
      |
      v
Cog 6 dedupe + scope gate  ──►  packet_ready / refuted / unknown
```

---

## Integration Points

### Core pipeline (Cogs 1–6)
- Does NOT import `cog7_seven`, `echospider_lab`, or `runtime_lab`
- Does NOT call `_apply_cog7_dynamic_feedback`, `_run_echospider`, or `_run_scanner_bridge`
- Ends at Cog6 with raw Cog5 survivors

### External Cog7 integration (`cog7_seven.pipeline_integration`)
- `apply_cog7_dynamic_feedback(records, out_dir)` — reads `cog7/closure.json` and `cog7/echospider/labels.jsonl`, promotes/demotes survivors
- `run_echospider_integration(config, ...)` — runs EchoSpider streamline
- `run_scanner_bridge_integration(config, ...)` — runs scanner bridge

These are imported lazily by `wp_audit_harness.pipeline_orchestrator` only when
`echospider_enable` or `scanner_enable` flags are set.

### Cog6
- Accepts survivors via `survivors_path` JSONL
- Each survivor row may carry `lab_receipt`, `dynamic_verdict`, `confidence` fields
  populated by the external Cog7 feedback step
- Cog6 scope gate (`evaluate_scope`) is the canonical eligibility verdict

---

## Receipt Format

The `receipt` field must be a verifiable lab receipt. Receipt format is defined
by `cog7_seven.lab_receipts` (ReceiptVerifier, sign_result_receipt). A minimal
verifiable receipt includes:

```json
{
    "schema_version": "1.0.0",
    "lab_id": "<lab run id>",
    "obligation_id": "<obligation id>",
    "verdict": "confirmed",
    "receipt_hash": "<sha256 hex>",
    "previous_hash": "<sha256 hex or null>",
    "signed_by": "<key id>",
    "signature": "<detached signature>",
    "timestamp": "<ISO 8601 UTC>"
}
```

---

## Related Documents

- `docs/remediation/FLAG_INVENTORY.md` — feature flag inventory (Cog7 flags are opt-in extensions)
- `cog7_seven/pipeline_integration.py` — implementation of the external integration hooks
- `cog7_seven/closure.py` — Cog7 closure semantics (close_from_lab_results)
- `cog7_seven/lab_receipts.py` — receipt signing and verification
