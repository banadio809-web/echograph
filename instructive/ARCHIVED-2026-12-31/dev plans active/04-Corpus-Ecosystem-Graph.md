# 04 — Corpus-Scale Ecosystem Graph
**Priority:** P1 · **Effort:** 4–6 weeks · **Depends on:** 01 · **Blocks:** 05, 06

## Problem
One-plugin-at-a-time auditing misses cross-plugin interactions: shared hooks/options, copied vulnerable code, vendored libraries, gadget chains, and shortcode/filter combinations that are only dangerous together.

## Goals
Index and connect across the corpus:
- Plugins, themes, authors, maintainers.
- Hooks, filters, shortcodes, blocks, REST namespaces, cron events (producers + consumers).
- Options, user/post meta, transients, tables, file paths.
- Classes, functions, traits, interfaces, magic methods.
- Vendored libraries + exact versions (by file/function hash fingerprint, not just Composer metadata).
- Advisories + affected ranges (OSV, Wordfence, Patchstack, WPScan).
- Copied/cloned code; object-injection gadget candidates across combinations.
- Embeddings for retrieval/prioritization only — never as verdict.

## Architecture
```text
CAS artifacts (01) ──> Indexers ──┬─> Zoekt (positional trigram: substring/regex code search)
                                  ├─> SCIP-style symbol index (defs/refs, package ownership)
                                  ├─> Graph store (entities + edges below)
                                  └─> Fingerprint store (file/function hashes, vendored match)
Advisory feeds (OSV/WF/PS/WPScan) ──> normalized advisory table ──> join on slug+version range
```
Zoekt for fast text/regex across corpus; SCIP-style precise symbols so same-named methods are distinguished by identity and followed across plugins. Build SCIP-like index from Plan 02 facts rather than adopting a PHP SCIP indexer blindly — evaluate first.

## Graph schema (core)
```text
Plugin(slug) -[HAS_VERSION]-> Artifact(hash) -[CONTAINS]-> File(hash)
Author -[MAINTAINS]-> Plugin
Artifact -[REGISTERS]-> Entrypoint(kind,name)   Artifact -[CONSUMES]-> Hook(name)
Artifact -[READS|WRITES]-> StateKey(kind,name)  -- option|meta|transient|table|file|cron
Artifact -[DEFINES]-> Symbol(fqn)               Symbol -[REFERENCES]-> Symbol
Artifact -[VENDORS]-> Library(name,version,confidence)
Advisory(source,id,slug,affected_range,fixed_version,cwe) -[AFFECTS]-> Plugin
File -[CLONE_OF {similarity}]-> File
```
Store: start with DuckDB/Parquet tables + graph queries in SQL/Datalog (Plan 07); adopt a graph DB only if query patterns prove it necessary.

## Phases
### Phase 1 — Entity index (2 weeks)
- [ ] Extract per artifact: entrypoints, state keys, symbols, authors (from headers/API), vendored file hashes.
- [ ] Incremental: index by file hash; unchanged files never re-indexed.
- [ ] Query CLI/API: `who registers hook X`, `who writes option Y`, `plugins by author`, `symbol definition/refs`.
- **Accept:** corpus queries return in seconds over full indexed set; counts reconcile with artifact ledger.

### Phase 2 — Code search + symbols (1–2 weeks)
- [ ] Zoekt indexing pipeline over extracted trees (by artifact hash); regex/substring search API for agents and humans.
- [ ] Symbol index with precise identity (namespace+class+method), cross-plugin reference lookup.
- **Accept:** finding every definition/reference of a copied helper across corpus is one query, verified against grep on sample.

### Phase 3 — Vendored + advisory join (1–2 weeks)
- [ ] Vendored fingerprint DB: known library file/function hashes → name+version; match bundled code even without lockfiles; confidence scoring for modified copies.
- [ ] Advisory ingestion: OSV machine-readable ranges + WP-specific sources; normalize to (slug, affected range, fixed version, CWE, source, retrieved_ts). Respect each source's terms/rate limits.
- [ ] Exposure query: artifacts in corpus within affected range, incl. via vendored library.
- **Accept:** known vulnerable vendored version in a fixture plugin is flagged with library, version, advisory ids.

### Phase 4 — Clones, gadgets, embeddings (1–2 weeks)
- [ ] Clone detection: normalized AST/function hash exact clones first; structural embeddings for near-clones, retrieval only.
- [ ] Gadget candidate index: magic methods (`__wakeup/__unserialize/__toString/__get` etc.) with reachable sinks, queryable across plugin combinations.
- [ ] Combination queries: shortcode/filter producers × consumers where privilege or escaping assumptions differ.
- **Accept:** patched pattern in one plugin retrieves unpatched clones elsewhere (precision checked on labeled sample, Plan 06).

## Testing
Golden corpus (50 plugins) with hand-verified entity counts; advisory range unit tests (semver edge cases, pre-releases); clone precision sample; incremental index correctness after re-upload (Plan 01 event).

## Metrics
Indexed artifacts/files, query latency, vendored identification rate, advisory join coverage, clone retrieval precision@10, runtime-only vs static entity reconciliation (with Plan 03).

## Risks
- **Advisory source terms/quality:** cache with attribution, track retrieved_ts, never present one source as ground truth.
- **Embedding overreach:** retrieval/prioritization only, enforced in UI/API wording.
- **Index scale:** hash-incremental design; Zoekt sharding if needed.

## Open decisions
Graph store (SQL-first vs graph DB), SCIP adoption vs own symbol index, embedding model/hosting.
