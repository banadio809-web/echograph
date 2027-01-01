# EchoGraph Feature Flag Inventory

**Source of truth:** `wp_audit_harness/pipeline_config.py`, `wp_audit_harness/scan_modes.py` (`KNOWN_ENV_FLAGS`), per-cog CLI/MCP args.
**Generated:** Phase 1 (W7.1). Update this file whenever a flag is added, removed, or changes default.

## Convention

- **Canonical** = flag controls a production code path; has an explicit degradation label when default-off; behavior is documented and tested.
- **Experimental/dead** = flag has no production path, or is gated behind opt-in with no consumers; candidate for removal.
- **Default-off is safe** = acceptable, but every default-off flag must still be discoverable and documented here.

---

## Cog1 — Intake / Canonicalizer / Noise Filter

| Flag | Default | Status | Degradation label | Notes |
|------|---------|--------|-------------------|-------|
| `--expected-version` | unset | Canonical | N/A (validation mode) | Slug+online: pins download, fails closed if unavailable. Local zip/dir: validation-only against header `Version:`. |
| `--offline` | False | Canonical | N/A | Disables WP.org network; requires `--zip`/`--dir`. |
| `--latest-version-override` | unset | Canonical | N/A | Supplies comparison version for `latest_version_check`. |

---

## Cog3 — Graph / Indexer / Parser

| Flag | Default | Status | Degradation label | Notes |
|------|---------|--------|-------------------|-------|
| `require_php_bridge` | False | Canonical | "php_bridge_required" | When True, Cog3 raises instead of falling back to Python AST parser. Fail-closed. |
| `allow_python_fallback` | True | Canonical | "python_fallback_ast" | When True, degraded Python fallback parser is used if bridge unavailable. Include edges preserved as `[]` + `degraded: true`. |
| `allow_tree_sitter_fallback` | False | Experimental | "tree_sitter_fallback" | Tree-sitter PHP fallback; opt-in only, no production consumers yet. |
| `prefer_php_bridge` | False | Canonical | "prefer_php_bridge" | Prefers PHP bridge; degrades gracefully to fallback. |
| `COG3_PHP_WORKERS` | "auto" | Canonical | N/A | PHP worker count config. |
| `COG3_PHP_MEMORY_BUDGET_MB` | platform-default | Canonical | N/A | PHP memory budget. |

---

## Cog4 — Gates / Detectors

| Flag | Default | Status | Degradation label | Notes |
|------|---------|--------|-------------------|-------|
| `WP_AUDIT_SSRF_GATE` | ? | Canonical | "heuristic_uncertain" | SSRF gate; regex/text-based with proof flag. |
| `WP_AUDIT_PRIVILEGE_CROSSING` | ? | Canonical | "heuristic_uncertain" | Privilege escalation gate. |
| `WP_AUDIT_GUARD_DOMINANCE_PROVER` | ? | Canonical | "heuristic_uncertain" | Guard dominance prover. |
| `WP_AUDIT_SANITIZER_CONTEXT_VALUE_DOMAIN` | ? | Canonical | "heuristic_uncertain" | Sanitizer context / value domain. |
| `WP_AUDIT_SQL_QUERY_CONTEXT_SOLVER` | ? | Canonical | "heuristic_uncertain" | SQL parameterization context solver. |
| `WP_AUDIT_TYPE_JUGGLING_ORACLE` | ? | Canonical | "heuristic_uncertain" | Type juggling oracle. |
| `WP_AUDIT_TAINT_MAP_TRIE` | ? | Canonical | "heuristic_uncertain" | Taint map trie. |
| `WP_AUDIT_GUARD_NARROWING` | ? | Canonical | "heuristic_uncertain" | Guard narrowing. |
| `WP_AUDIT_ESCAPING_STATE` | ? | Canonical | "heuristic_uncertain" | Escaping state. |
| `WP_AUDIT_DYNAMIC_RESOLVER` | ? | Canonical | "heuristic_uncertain" | Dynamic resolver. |
| `WP_AUDIT_TEMPLATE_ENGINE` | ? | Canonical | "heuristic_uncertain" | Template engine analysis. |
| `WP_AUDIT_MASS_ASSIGNMENT_KEY_CONTROL` | ? | Canonical | "heuristic_uncertain" | Mass assignment key control. |
| `WP_AUDIT_NONCE_EXPOSURE_GRAPH` | ? | Canonical | "heuristic_uncertain" | Nonce exposure graph. |
| `WP_AUDIT_SECOND_ORDER_STATE_FLOW` | ? | Canonical | "heuristic_uncertain" | Second-order state flow. |
| `WP_AUDIT_HOOK_MEDIATED_SUMMARIES` | ? | Canonical | "heuristic_uncertain" | Hook-mediated summaries. |
| `WP_AUDIT_ACTOR_LATTICE_REGISTRATION_SOLVER` | ? | Canonical | "heuristic_uncertain" | Actor lattice registration solver. |
| `WP_AUDIT_AST_CACHE_DIR` | unset | Canonical | N/A | AST cache directory. |
| `WP_AUDIT_ZIP_STREAM_SIEVE_AST_CACHE` | ? | Canonical | N/A | ZIP stream sieve AST cache. |

> Note: Most Cog4 detector flags are default-off and explicitly heuristic/uncertain. Per W8 (Phase 5), these should be migrated to graph-backed cited proofs where feasible; heuristics that remain must be labeled `uncertain: true`.

---

## Cog5 — Agent / Triage

| Flag | Default | Status | Degradation label | Notes |
|------|---------|--------|-------------------|-------|
| (none beyond shared) | — | — | — | Mock triage kept separate from findings (K5). |

---

## Cog6 — Export / Scope / Dedupe

| Flag | Default | Status | Degradation label | Notes |
|------|---------|--------|-------------------|-------|
| (none beyond shared) | — | — | — | Cog6 is final scope/dedupe authority (K3). No auto-submit (K4). |

---

## Cog7 / EchoSpider / Runtime Lab (optional extensions)

| Flag | Default | Status | Degradation label | Notes |
|------|---------|--------|-------------------|-------|
| `echospider_enable` / `WP_AUDIT_ECHOSPIDER` | False | Optional extension | "echospider_disabled_by_default" | Core pipeline ends at Cog6; EchoSpider runs only when opted in. |
| `cog7_dynamic_feedback` / `WP_AUDIT_CHAIN_SYNTHESIZER` | False | Optional extension | "cog7_feedback_opt_in" | Cog7 dynamic feedback into Cog5 survivors; opt-in only. Core pipeline ends at Cog6. |
| `WP_AUDIT_RUNTIME_LAB_ENABLED` | ? | Optional extension | "lab_disabled_by_default" | Runtime lab; interactive canaries disabled by default. |
| `WP_AUDIT_LOCAL_LAB_ENABLED` | ? | Optional extension | "lab_disabled_by_default" | Local lab; no WP DB rollback provider bundled (W9). |
| `WP_AUDIT_DOCKER_BIN`, `WP_AUDIT_ECHOSPIDER_BIN`, `WP_AUDIT_ECHOSPIDER_CONTAINER`, `WP_AUDIT_ECHOSPIDER_DB_CONTAINER` | unset | Optional extension | N/A | Docker/container config for lab. |

---

## WP_AUDIT_* env flags (from `scan_modes.KNOWN_ENV_FLAGS`)

The full registered list lives in `wp_audit_harness/scan_modes.py:416` (`KNOWN_ENV_FLAGS`). Groups:

- **Lab/runtime:** `WP_AUDIT_ALLOWED_ROOTS`, `WP_AUDIT_DB_IMAGE`, `WP_AUDIT_DB_PASSWORD`, `WP_AUDIT_DB_ROOT_PASSWORD`, `WP_AUDIT_LAB_NETWORK`, `WP_AUDIT_LAB_SCRIPT`, `WP_AUDIT_PHP_INI`, `WP_AUDIT_PLUGIN_DIR`, `WP_AUDIT_PLUGIN_FILE`, `WP_AUDIT_PLUGIN_SLUG`, `WP_AUDIT_REGISTRY_URL`, `WP_AUDIT_RUNTIME_LAB_ENABLED`, `WP_AUDIT_ECHOSPIDER_LAB`, `WP_AUDIT_LOCAL_LAB_ENABLED`, `WP_AUDIT_URL`, `WP_AUDIT_WORDPRESS_IMAGE`, `WP_AUDIT_MAX_PAGES`
- **AST/cache:** `WP_AUDIT_ZIP_STREAM_SIEVE_AST_CACHE`, `WP_AUDIT_AST_CACHE_DIR`
- **Cog4 detectors:** `WP_AUDIT_ACTOR_LATTICE_REGISTRATION_SOLVER`, `WP_AUDIT_HOOK_MEDIATED_SUMMARIES`, `WP_AUDIT_SECOND_ORDER_STATE_FLOW`, `WP_AUDIT_SSRF_GATE`, `WP_AUDIT_PRIVILEGE_CROSSING`, `WP_AUDIT_GUARD_DOMINANCE_PROVER`, `WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE`, `WP_AUDIT_NONCE_EXPOSURE_GRAPH`, `WP_AUDIT_MASS_ASSIGNMENT_KEY_CONTROL`, `WP_AUDIT_SANITIZER_CONTEXT_VALUE_DOMAIN`, `WP_AUDIT_UPLOAD_EXECUTABILITY_PATH_MODEL`, `WP_AUDIT_SQL_QUERY_CONTEXT_SOLVER`, `WP_AUDIT_TYPE_JUGGLING_ORACLE`, `WP_AUDIT_TEMPLATE_ENGINE`, `WP_AUDIT_TAINT_MAP_TRIE`, `WP_AUDIT_DYNAMIC_RESOLVER`, `WP_AUDIT_GUARD_NARROWING`, `WP_AUDIT_ESCAPING_STATE`
- **Provenance/ledger:** `WP_AUDIT_ARTIFACT_LEDGER`, `WP_AUDIT_ECOSYSTEM_FEED`, `WP_AUDIT_DUCKDB`, `WP_AUDIT_DUCKDB_PARQUET`, `WP_AUDIT_MOTHERDUCK`
- **Closure/chain:** `WP_AUDIT_CHAIN_SYNTHESIZER`, `WP_AUDIT_CLOSURE_COMPLETENESS_SOLVER`, `WP_AUDIT_SIBLING_ASYMMETRY`, `WP_AUDIT_PATCH_VARIANT_MINER`
- **EchoSpider/container:** `WP_AUDIT_SCANNER_BRIDGE`, `WP_AUDIT_ECHOSPIDER`, `WP_AUDIT_DOCKER_BIN`, `WP_AUDIT_ECHOSPIDER_BIN`, `WP_AUDIT_ECHOSPIDER_CONTAINER`, `WP_AUDIT_ECHOSPIDER_DB_CONTAINER`, `WP_AUDIT_TRACE_FILE`, `WP_AUDIT_TRACE_PLUGIN`

---

## Flags proposed for removal (dead/experimental, no production path)

To be confirmed in Phase 1 follow-up:
- `allow_tree_sitter_fallback` — default False, no production consumers. Candidate for removal or canonicalization with degradation label.

---

## Verification

`tests/test_env_flag_registry.py` asserts every `WP_AUDIT_*` literal in Python sources is registered in `wp_audit_harness.scan_modes.KNOWN_ENV_FLAGS`. New flags must be added there on introduction.
