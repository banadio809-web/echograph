# EchoGraph Ticket-lesson gap review

Source: 196 tickets across plans 1–20 (WAH-xxxx set).
Last refreshed: 2027-01-01 (Phase 3 remediation pass).

## Cross-cutting lessons we must enforce everywhere

1. **Fail closed** — unknown state never clears taint; parse/hierarchy/callback failures produce explicit reason codes, never `clean`.
2. **Deterministic IDs + canonical JSON** — same inputs must produce the same node/edge/receipt hashes; sort order and path normalization are mandatory.
3. **Per-leaf state, not whole-variable state** — nested array keys, wildcards, summaries, and escapes must stay separate.
4. **Taint mask and escaping state are independent** — `wp_magic_quotes`, `wp_unslash`, and `addslashes` change state, not sanitization.
5. **Context matters** — SQL quoted vs unquoted, HTML body/attr/URI, JS string, path, and LIKE patterns produce different findings for the same bitmask.
6. **Guards are CFG dominance facts** — check must dominate the sink; noreturn branches prune edges; sibling guards never count.
7. **Versions and aliases** — narrowing applies only to one SSA-like variable version; reassignment or a Write through an alias restores taint.
8. **Receipts are first-class** — every pipeline step emits a deterministic receipt including failures, unknown reasons, parser versions, and tool versions.
9. **No plugin code execution** in static stages.
10. **Golden fixtures + metric gates** — every feature needs positive/negative fixtures and thresholds; regressions must block rollout.
11. **Nested key semantics** — PHP key casting rules (`"1"→1`, `"01"` stays string), merge overwrite/renumbering, destructuring, append.
12. **Interprocedural summaries** — helper, wrapper, filter, and method summaries must be bounded, memoized, and cycle-safe.
13. **Output hygiene** — never store host paths or credentials in artifacts; strip paths from stderr excerpts.

## Remediation status (Phase 1–3)

- **Phase 1 (done):** Cog1 slug/latest-version check is no longer tautological; `--expected-version` pins slug downloads and fails closed when unavailable (local source validation-only). Cog2 emits `role_mask` and `_max_role_label` is uncapped (author/editor/admin/unfiltered_html visible). Cog6 adapter maps ownership routes (`ROUTE_HACKERONE`/`ROUTE_OWN_PROGRAM`) to their programs with `in_scope_flag=True`; Cog5 no longer parks ownership routes on NONE sentinel. Cog3 full reindex purges missing-file rows regardless of `incremental`; fallback parser emits `includes: []` + `degraded: true`; receipt schema includes degraded/fallback fields.
- **Phase 2 (done):** Cog7/EchoSpider/runtime_lab isolated behind `cog7_seven/pipeline_integration.py`; core pipeline (Cogs 1–6) does not import Cog7 at module level and ends at Cog6. Lab confirmation is an explicit external input per `docs/remediation/LAB_CONFIRMATION_CONTRACT.md`.
- **Phase 3 (done):** Gate names, exit codes, receipt schema fields, policy constants, and scan modes are generated from code by `scripts/generate_docs.py` into `docs/generated/`. `tests/test_docs_drift.py` fails on doc/code drift. This document refreshed.

## Generated source-of-truth docs

Do not hand-edit the following; regenerate with `python scripts/generate_docs.py`:

- `docs/generated/cog4_gates.md` — Cog4 gate pipeline (G0–G10 + G2a/G3T), from `cog4_gates/gates.py`
- `docs/generated/exit_codes.md` — CLI exit codes, from `wp_audit_harness/__main__.py`
- `docs/generated/receipt_schemas.md` — receipt/schema required fields, from `schema/*.schema.json` + `cog4_gates/gate_receipt.schema.json`
- `docs/generated/policy_constants.md` — Wordfence Dec-Jan policy constants, from `cog4_gates/gates.py`
- `docs/generated/scan_modes.md` — scan mode presets, from `wp_audit_harness/scan_modes.py`

## Plan-by-plan status vs current EchoGraph

| Plan | Requirement (ticket theme) | Current EchoGraph status |
|---|---|---|
| 01 | Points-to/type inference resolver for dynamic callables | **Missing** — no allocation/property points-to resolver |
| 02 | Dynamic include/require path + constant resolution | **Missing/partial** — include_edges exist; no full path evaluator + autoload map |
| 03 | OOP inheritance, traits, interfaces, late static binding | **Partial** — symbol indexing exists; no trait flattening/static resolver |
| 04 | Reference alias sets + pass-by-reference sanitizers | **Missing** |
| 05 | Deeply nested/dynamic array-key taint (prefix trie) | **Missing** — new `taint_lattice.py` is flat bitmask only |
| 06 | Filter chain priority + multi-arg dataflow | **Missing/partial** — no filter priority pipeline |
| 07 | Boolean path-condition narrowing + type juggling | **Partial** — `type_juggling.py` exists; no predicate narrower/SSA |
| 08 | `wp_magic_quotes` / `wp_unslash` escaping states | **Missing** — no escaping state in our taint model |
| 09 | Mixed-context string templates + escaping order | **Partial** — context lexer added; no analyze_template/template pipeline |
| 10 | Closure captures + anonymous-class scoping | **Missing** |
| 11 | Capability + meta-cap mapping | **Partial** — guard_prover exists; meta-cap/ownership model missing |
| 12 | Custom helper guard return-value semantics | **Partial/Missing** — guard dominance exists; helper summaries missing |
| 13 | REST permission/validate/sanitize callback semantics | **Partial** — REST routes visible via introspection; no deep schema parser |
| 14 | Content-addressed library dedup/clustering | **Partial** — artifact ledger + corpus fingerprint; no canonical AST/nested archives |
| 15 | Hash-chained gate receipts/schema/quarantine | **Partial** — receipts exist; no exact v1 chain/Merkle/quarantine gate |
| 16 | Backward program slicing for triage | **Partial** — `cpg_analyzer` slice-like logic; no packet/schema |
| 17 | Cross-request state-container normalization | **Partial** — state_flow + option/meta bridge; no pattern normalization/confidence |
| 18 | Disposable sandbox runtime tracing | **Partial** — EchoSpider/echograph exists; no egress-blocked mu-plugin tracer |
| 19 | Automated mutation testing harness | **Missing** |
| 20 | Python/PHP bridge isolation/protocol/timeouts | **Partial** — bridge + worker + receipts exist; no full cgroups/fallback/tree-sitter |

## Specific gaps in the new taint/dominator modules

- `taint_lattice.py` has **no prefix trie, wildcard, summary, depth 8, 256-node budget, or per-leaf escaping state**.
- No **TaintMap apply operations** (`get/set/clear_bits/weak_set/replace_prefix/join_subtree`).
- No PHP key normalization (`"1"` vs `"01"`) or merge/spread/destructuring semantics.
- No SSA-like variable versions or alias invalidation; guard narrowing by version not implemented.
- `dominator_guard.py` has basic CHK dominators but no noreturn path conditions, no guard lattice join across branches, no helper summary composition.
- No deterministic receipt/ID contract for taint/narrowing/slice outputs.
- No golden fixture suite for the 196 ticket metrics.

## Immediate next steps (priority order)

1. **Plan 05 TaintMap trie** — per-leaf bitmask, wildcard/summary, depth/budget collapse, PHP key semantics.
2. **Plan 08 escaping state** — `RAW/WP_SLASHED/DEV_SLASHED/ESC_SQL_ESCAPED/UNKNOWN` per leaf, `wp_unslash`/`wp_magic_quotes` transitions.
3. **Plan 09 analyze_template** — per-hole context segments + escaper stack + double-escape/misuse findings.
4. **Plan 07 SSA predicate narrowing** — version-bound masks, type-juggling aware `in_array`/`ctype`/regex rules.
5. **Plan 15 receipt chain** — canonical JSON, chained/Merkle rollups, quarantine on tamper/gap.
6. **Plan 20 bridge hardening** — timeout/crash receipts, tree-sitter fallback, worker limits.
