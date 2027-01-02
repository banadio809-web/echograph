# 05 — Cross-Request & Cross-Plugin State-Flow Analysis
**Priority:** P1 · **Effort:** 3–5 weeks · **Depends on:** 02, 04 · **Feeds:** 03, 06

## Problem
Source→sink analysis within one request misses stored flows: a low-privileged user writes an option/meta/transient/file/cron payload; later an admin action, cron job, shortcode, REST response, or another plugin reads it in a dangerous context. The flow crosses requests, identities, and time.

## Goals
- State-flow graph: containers, writers, readers, transformations, lifecycle.
- Queries: privilege-boundary crossings, stored output, option poisoning, second-order SQL/file flows, gadget chains.
- Versioned WordPress core semantic model (hooks, capabilities, roles, sensitive options/meta, REST routes, shortcodes, cron, default filters per core version) extracted from core, not hand-maintained lists.
- Static writers/readers reconciled with runtime observations (Plan 03).

## Model
```text
StateContainer(kind, key, owner_plugin?)  -- option|post_meta|user_meta|transient|file|table|cache|cookie|cron_payload
Writer(entrypoint, privilege, validation, sanitization, ownership_check, artifact)
Reader(entrypoint, privilege, output_context, sink_class, artifact)
Transform(kind)  -- serialize|encode|filter|merge|default|migrate
Lifecycle(create|update|delete|expire|migrate|uninstall)
Edges: Writer -[WRITES]-> Container -[READ_BY]-> Reader ; Container -[TRANSFORMED_BY]-> Transform
```
Key semantics to model explicitly:
- Serialization (`maybe_serialize`, object injection surface), autoloaded options, multisite site vs network options.
- Meta capability mapping (`map_meta_cap`), ownership checks on post/user meta.
- Transient expiration and fallback defaults; cron payload provenance (who scheduled, with what args).
- Default values when container absent — reader may trust a default the writer can override.

## Phases
### Phase 1 — WP core semantic model (1–2 weeks)
- [ ] Extract per supported core version: capabilities/roles, sensitive options, registered meta, core REST routes + permission callbacks, shortcodes, cron events, default filters.
- [ ] Versioned artifacts in CAS (Plan 01); analysis joins against the model matching target WP version.
- [ ] Diff between core versions surfaced (new sensitive option, changed default).
- **Accept:** hand-maintained lists deleted or generated from model; model extraction is reproducible from core source hash.

### Phase 2 — Writer/reader extraction (1–2 weeks)
- [ ] Static extraction from CPG facts (Plan 02): `update_option/add_option`, `update_*_meta`, `set_transient`, file writes, `$wpdb` writes, `wp_schedule_*` payloads; matching readers.
- [ ] Key resolution: literal, concatenated, class-constant, and dynamic keys (dynamic = explicit unknown with pattern if derivable).
- [ ] Annotate writer privilege + validation/sanitization; reader privilege + sink context.
- [ ] Corpus join (Plan 04): writers in plugin A, readers in plugin B / core.
- **Accept:** on benchmark stored-flow cases, writer→container→reader chains reconstructed end-to-end.

### Phase 3 — Boundary queries (1 week)
- [ ] Datalog/SQL queries: low-priv writer → high-priv reader; unescaped stored output; option poisoning (writer controls key or value of sensitive option); second-order SQL/file; unserialize of stored value with gadget candidates (Plan 04).
- [ ] Each hit becomes a candidate with chain evidence (writer packet + reader packet + container lifecycle).
- **Accept:** queries run corpus-wide; hits carry full chain, not just endpoints.

### Phase 4 — Runtime reconciliation (with Plan 03)
- [ ] Observed writes/reads confirm or refute static chains; cron execution in sandbox with sentinel payloads.
- [ ] Lifecycle checks: uninstall cleanup, expiration, migration paths.
- **Accept:** candidate packets show static chain + runtime confirmation status.

## Testing
Fixtures: stored XSS pattern, option poisoning, second-order SQL, transient→admin output, cross-plugin meta flow, serialized object storage. Mutation: add ownership check / escaping at reader → verdict flips (Plan 06).

## Metrics
Chains found per class, % keys resolved statically, cross-plugin chains, precision on labeled sample, runtime confirmation rate.

## Risks
- **Dynamic keys:** pattern extraction + runtime observation; report resolution coverage honestly.
- **False chains** (same key, unrelated semantics): owner/plugin scoping, value-shape tracking, label feedback (Plan 06).
- **Core model drift:** extraction automated per core release; CI check on new WP version.

## Open decisions
Value-shape/type tracking depth; how to score chain confidence; multisite modeling scope for v1.
