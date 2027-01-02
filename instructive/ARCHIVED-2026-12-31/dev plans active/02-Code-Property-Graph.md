# 02 — Code Property Graph (CPG) & Semantic Analysis
**Priority:** P0 · **Effort:** 2-week spike, then 4–8 weeks · **Depends on:** 01 file identity · **Blocks:** 03, 05

## Problem
Current graph finds candidate paths but lacks full AST+CFG+data-dependence, alias/points-to, guard dominance proof, and interprocedural summaries. Result: uncertain survivors, large agent packets, hand-maintained sanitizer/guard lists.

## Goals
- One queryable CPG: AST, CFG, dominance, data dependence, call graph, interprocedural dataflow.
- SSA-like value tracking incl. array elements; points-to/alias for objects, references, dynamic dispatch.
- Function summaries for sanitizers, validators, capability checks, sinks.
- Context-sensitive resolution of hooks, filters, shortcodes, REST/AJAX callbacks.
- Control-dependence: prove a guard dominates a sink (or prove it does not).
- Backward program slicing for reviewer/agent packets.
- Declarative rules (Datalog/Soufflé) with proof-tree provenance; Z3 only for ambiguous survivors.

## Non-goals
- CodeQL for PHP (GitHub lists PHP as unsupported). CodeQL may be evaluated separately for JS/TS block-editor code (DOM XSS, unsafe HTML, exposed nonces) — separate small spike, not this plan's critical path.
- Full soundness. Target: measurable precision/recall gain per sink class (Plan 06 measures).

## Phase 0 — Evaluation spike (timeboxed 2 weeks, decision gate)
Evaluate Joern PHP frontend vs extending current graph, on a fixed benchmark:
- [ ] Benchmark set: 30 plugins, 3 sink classes (e.g. SQL, XSS/output, file/option write), known guarded + unguarded examples from Plan 06 seed labels.
- [ ] Score: parse success rate, callback resolution rate, source→sink recall, guard-dominance correctness, runtime/memory per plugin, slice size vs current packet.
- [ ] Check Joern dataflow overlay interprocedural reachability on multi-function flows.
- **Gate:** adopt Joern / hybrid (Joern facts + own WP semantics) / extend current graph. Decision recorded with numbers, not preference. If parse success <90% on benchmark, hybrid or extend wins by default.

## Architecture (whichever engine wins)
```text
Files (by hash, Plan 01) ──> Parser/CPG builder ──> Fact store
WP semantic model (Plan 05) ──────────────────────┤
                                                    v
                              Datalog rules (Soufflé) ──> candidates + proof trees
                                                    │
                              Ambiguous guards ──> Z3 path-feasibility (survivors only)
                                                    │
                              Slicer ──> minimal evidence packet per candidate
```
### Fact schema (engine-agnostic, so rules survive engine swap)
```text
node(id, kind, file_hash, span)            edge(src, dst, kind)  -- ast|cfg|ddg|call|dominates
assign(var, expr, node)                    call(node, callee_symbol|dynamic, args)
source(node, kind, privilege)              sink(node, class)
guard(node, kind, dominates_sink?)         summary(symbol, role) -- sanitizer|validator|cap_check|sink
entrypoint(kind, name, callback, privilege)  -- hook|rest|ajax|shortcode|block|cron
```

## Phases
### Phase 1 — CPG core (2–3 weeks)
- [ ] Build CPG per artifact; cache fragments by file hash (incremental: unchanged files reused).
- [ ] Call graph with WP-aware resolution: `add_action/add_filter` literal + concatenated names, `register_rest_route`, `wp_ajax_*`, shortcodes, block render callbacks; unresolved dynamic callbacks recorded as explicit unknowns, never silently dropped.
- [ ] Dominance + control dependence; guard recognition (capability, nonce, ownership, type/range validation).
- **Accept:** on benchmark, callback resolution and guard-dominance beat current graph; unknowns are enumerated per plugin.

### Phase 2 — Dataflow & summaries (2–3 weeks)
- [ ] Interprocedural taint with summaries; array-element and object-property sensitivity (field-sensitive where cheap, else documented over-approximation).
- [ ] Sanitizer summaries are context-specific (SQL vs HTML vs URL vs file path) — a sanitizer for one context is not a sanitizer for another.
- [ ] Alias handling for references and `$this` property flows.
- **Accept:** cross-function source→sink cases in benchmark resolved; context-mismatched sanitizer cases correctly remain candidates.

### Phase 3 — Datalog rules + provenance (1–2 weeks)
- [ ] Port top rules to Soufflé; each derivation emits proof tree mapped to evidence receipt format.
- [ ] Rule versioning: rule id + version in every candidate identity.
- **Accept:** any candidate can print its proof tree; changing a rule re-derives only affected candidates.

### Phase 4 — Slicing + Z3 survivors (1–2 weeks)
- [ ] Backward slice per candidate; packet = slice + entrypoint + guard status + proof tree.
- [ ] Z3: encode branch constraints on guard path; feasible/infeasible/unknown with timeout budget per candidate.
- **Accept:** median packet size down ≥50% vs current; Z3 runs on <5% of candidates, never blocks pipeline (timeout = unknown).

## Testing
Benchmark regression suite in CI; mutation fixtures from Plan 06 (remove cap check, move guard after sink, weaken sanitizer) must flip verdicts; parse-failure corpus (malformed PHP) must degrade gracefully with coverage metrics, not crash.

## Metrics
Per sink class: precision/recall (Plan 06), survivor rate, parse coverage, unresolved-callback rate, slice size, seconds/plugin, cache hit rate.

## Risks
- **Joern PHP maturity:** spike gate exists precisely for this; fact schema insulates rules.
- **PHP dynamism** (`$$var`, `call_user_func` with computed names, magic methods): explicit unknown tracking + Plan 03 runtime resolution.
- **Performance:** fragment caching by file hash; per-plugin budgets with partial-result reporting.

## Open decisions
Engine choice (spike), Soufflé vs embedded Datalog, Z3 encoding scope (ints/strings/comparisons first).
