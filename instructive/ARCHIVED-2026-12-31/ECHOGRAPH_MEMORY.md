# EchoGraph / WordPress Audit Harness — Complete Memory Document

**Last updated:** 2026-12-26
**Repository:** `C:\Users\ACER\Desktop\EchoGraph` (GitHub `banadio809-web/echograph`)
**Installed distribution name:** `wp-audit-harness` (Python 3.11+, offline-first)
**Purpose of this file:** hand this to any AI or new developer and they have the full context: where the idea came from, what was tried, what exists today, how the code is structured, what was learned, and where it is going.

---

## 1. Elevator pitch

EchoGraph is a defensive, offline-first static auditing toolkit for WordPress plugins.
A run ingests a plugin ZIP or directory, routes eligibility against bug-bounty program
policies (Wordfence, Patchstack, mVDP), builds a PHP code graph, runs deterministic
receipt-backed security gates, triages candidate source→sink paths (mock or
evidence-backed real mode), and exports SARIF/JSONL plus human-reviewed disclosure
packet drafts. It never probes live sites, never builds exploit payloads, never
auto-submits reports, and treats static evidence as a lead for humans, not proof.

The main command is `python -m wp_audit_harness` (console script `wp-audit`).

---

## 2. Where the idea came from

The project started from a concrete problem: WordPress plugins are a huge,
fast-moving attack surface, and the Wordfence/Patchstack bug-bounty programs pay for
specific, in-scope, high-impact vulnerability classes within install thresholds.
Manual auditing does not scale to thousands of plugin versions. Scanning only for
"grep-able sinks" produces heaps of false positives because WordPress guards
(`current_user_can`, nonces, capability checks, allowlists, sanitization) are the
whole game.

The idea became: **an evidence-first pipeline whose output is priced, guarded, and
provenanced** — every candidate must justify itself, every kill must carry a receipt,
and policy eligibility (class, attacker role, installs, disclosure window) is a
first-class part of the result, separate from technical evidence.

The name **EchoGraph** comes from the early dynamic phase: injecting unique *echo tokens*
into requests and observing whether the token echoed back through a sink. That became
the "echo" proof idea. The repository directory and many modules still use the
`echograph` name even though the current main pipeline is primarily static.

---

## 3. Evolution / history (what was tried)

### Phase 0 — Reconciled starter pack (v2)
`instructive/informative/README-ECHOGRAPH-PHASE0.md`. Merged into the existing
`wp-audit-harness` cogs:
- `wp_audit_harness/echograph/` models, receipts, safety, store
- `schema/echograph/` JSON schemas (candidate, hypothesis, manifest, receipt, sink_event, witness, genome, benchmark_pair)
- starter `policies/echograph/` (sinks, sanitizers, sources, payload_families, guard_models, scope_sinks)
- Phase 0 checklist and reconciliation docs (`instructive/informative/docs/echograph/`)

### Phases 2–7 — Dynamic sandbox proof (runtime_lab)
Documented in `instructive/informative/docs/echograph-phase{2..7}*.md`.
- A disposable Docker WordPress sandbox (`runtime_lab/`) plus a PHP mu-plugin
  agent emitted events (dispatch, sink observations, storage reads/writes).
- **Echo tokens**: unique tokens bound to hypothesis, parameter, variant; SQL/HTML
  oracles classified containment vs quote/tag breakout.
- **Differential runner**: benign vs probe requests with safety governor rejection
  of non-sandbox URLs; obligation evidence O1–O6 (dispatch, benign at sink, provenance,
  probe breakout, benign-contained vs probe-breakout, minimized replay).
- **Minimized replay** shrank breakout suffixes; **stored** replay handled cross-request
  stored flows; **authz state differential** tested subscriber/anon writes vs admin.
- **Slow-down scope targeting (Phase 8)**: Wordfence Dec 15–Jan 15 high-threat window,
  1,000+ installs, seven classes (RCE, arbitrary PHP upload/read/deletion, auth bypass
  to admin, priv esc to admin), low-priv/unauth actors. Introduced scope gate and
  name-control categories later reused statically.
- **Phase 9**: corpus fetch filtered by WordPress.org active installs; scope corpus manifest.

### Phases 10–14 — Static candidate adapter and precision passes
Also in `instructive/informative/docs/echograph-phase{10..14}.md`.
- Phase 10: static scan of plugin zips for options-family sinks; resolved AJAX/REST/admin_post
  entrypoints, callbacks (strings, arrays, closures, class methods), one-level helpers,
  taint from superglobals/REST params/php://input, guard heuristics, install floor.
- Phase 11: `name_control` classification (`full`, prefixed/suffixed/embedded,
  allowlisted, constrained, unknown), REST permission callbacks, guard helper resolution,
  sensitive-option exactness, vendor path skipping. Corpus of 59 plugins: 1,221 entrypoints,
  1,082 handlers, 253 candidates, 1 in_scope.
- Phase 12: triage extractor for nonce mint sites, permission callback disambiguation,
  guard dominance for negated terminating branches, `$can = current_user_can()`,
  `or die`, allowlist via helper, dedupe by sink.
- Phase 13: allowlist resolution (`in_array`/`array_key_exists`/`isset`, variables,
  helper-returned arrays), loop terminators (`continue`/`break`), dynamic capability/nonce
  handling.
- Phase 14: selection taint (tainted index into untainted array is selection, not control),
  capability detail resolution via method returns, `apply_filters` defaults, class constants;
  the in-scope survivor set on that corpus slice went to zero.

### Phase 15.x — Scope routing, gates, log rules, improvements matrix
`instructive/informative/PHASE157_NOTES.md`, `IMPLEMENTATION_MATRIX.md`.
- Phase 15.x hardened guard semantics: capability filters, dynamic filter tags, nonce
  exposure (`admin_only` vs reachable), token/HMAC guards with fail-closed proofs,
  shared REST permission callbacks with class family resolution, method-dispatch helper
  findings (L157).
- Phase 15.7/15.6.1: receipt/scope/verdict pricing; tests and policy pack.
- 2026-12-22 improvement matrix (items 1–110) lists implemented/already-present/deferred
  items, e.g. Psalm 7 stubs, Opengrep rel_files scoping, G6 prepare() double-quote detection,
  WPAH log rules, SARIF ranking, workflow circuit breakers, registry version diff.

### Current general-purpose pipeline (Cogs 1–6)
The dynamic EchoGraph proof machinery remains under `runtime_lab/` and
`wp_audit_harness/echograph/` as an opt-in research facility. The operating product is
the six-cog static pipeline in `wp_audit_harness/pipeline.py`, driven by the CLI.
Recent reliability work (PR #1 on branch `codex/holiday-scope-stability`, commit
`2c8ee1e`, merged into `main`, CI green):
- Mock triage keeps candidates provisional/unverified (no invented confidence/disproof).
- Builtin scanner caches per-file line maps (memory/time fix) + regression test.
- Cog3 PHP bridge reports the specific missing prerequisite (PHP CLI / script / Composer
  autoload) and marks Python fallback incomplete.
- Pinned `nikic/php-parser` v5.3.0 installed for both PHP components in CI.
- `open_basedir` path separator fix; PHP extension probing/loading under restricted ini.
- Fixture hashing uses canonical LF bytes (cross-platform consistency).
- CI installs PHP 8.2, Composer v2, both parser packages, runs maintained suite on
  Python 3.11/3.12; wheel packaging verified with policy data.

---

## 4. What it is now — repository map

```
wp_audit_harness/          top-level orchestrator + CLI, batch, registry, MCP, storage,
                           scan modes (new, local uncommitted), evaluation, dashboard export
cog1_intake/               safe ZIP/dir ingestion, canonicalization, noise filter, ledger
cog2_eligibility/          policy loading/evaluation (Wordfence, Patchstack, mVDP), decision
cog3_graph/                SQLite code graph, PHP indexing, WP stubs, CPG analyzer, PHP bridge
  php_bridge/              PHP parser subprocess (nikic/php-parser, Composer)
  bridge/                  protocol schemas, worker pool, receipts
cog4_gates/                deterministic gates, engines (builtin, CPG, Psalm, Opengrep,
                           PHPStan, PHP worker, version probe), rules, semantic evidence,
                           receipt ledger
cog5_agent/                triage: mock/real, reachability, dedupe, eligibility merge,
                           contracts, prompts/schemas, LLM stub in mock
cog6_export/               dedupe, SARIF export, remediation JSONL, workflow state machine,
                           lab pack builder, packet drafts, scope routing, log helpers
npm_leg/                   separate fail-closed npm/Patchstack eligibility gate
runtime_lab/               opt-in disposable Docker WordPress execution lab
php_worker/                optional PHP AST worker (nikic/php-parser) used by Cog4
policies/                  JSON policy overlays (wordfence, patchstack, mvdp, own-bounty),
                           echograph policy assets
schema/                    JSON schemas for manifests/decisions/findings/packets
scope/                     policy/scope helper package (taxonomy, hints, router, ledger)
instructive/               memory + informative docs (this file lives here)
  informative/             archived phase docs, UX audit, benchmark docs, artifacts, scan logs
  dev plans active/        future plans 01, 02, 04, 05, 07 (see §10)
tests/                     pytest suite (maintained CI subset has 656 tests currently)
```

Recent local work (uncommitted at time of writing): `wp_audit_harness/scan_modes.py` +
CLI flags `--scan-mode`/`--list-scan-modes`; `run_test_rounds.py/.ps1`,
`analyze_test_results.py`, `live_dashboard.py`; docs `SCAN_MODES.md`.

---

## 5. How it works, step by step

### 5.1 Entry point and orchestration
- CLI: `wp_audit_harness/__main__.py` → `build_parser()` (arguments) → `main()` →
  `PipelineConfig` → `run_pipeline()`.
- Pipeline stages (`wp_audit_harness/pipeline.py::STAGES = ("cog1"..."cog6")`),
  `--stop-after` controls early stop. `run_pipeline` writes `pipeline_summary.json`
  and `run_manifest.json` at the out-dir root plus per-stage folders.
- `PipelineConfig` fields (see `pipeline.py`): plugin source, slug/version lock, offline
  (default True), triage_mode (`mock` default), mvdp index, own_bounty, program policy,
  stop_after, max_tokens, context_lines, as_of, optional analyzers (`run_psalm`,
  `run_opengrep`, `run_phpstan`, `run_php_worker`), incremental, metadata override,
  triage_adapter, dedupe caches (`wordfence_cache`, `osv_cache`, `github_cache`),
  scaffold_lab_packs, registry_url, skip_if_seen/skip_parked, wordfence_decjan_mode,
  opengrep_full_sweep, wpharness_home, scan_mode, eligible_classes, hook_types,
  focus_components.
- Stage results recorded in `run_manifest.json` (artifacts, cache provenance, coverage,
  execution, plugin, receipt chain, run_id, schema_version, stages, status, versions,
  warnings). `pipeline_summary.json` holds counts, stages, artifacts, receipt_chain,
  eligibility verdict, triage mode, offline flag, stop_after.
- CLI flags: `--plugin-zip` / `--plugin-dir`, `--out-dir`, `--slug`, `--expected-version`,
  `--offline` (default) / `--online`, `--triage-mode {mock,real}`, `--stop-after`,
  `--max-tokens`, `--as-of`, `--run-psalm`, `--run-opengrep`, `--opengrep-full-sweep`,
  `--run-phpstan`, `--run-php-worker`, `--incremental`, `--wordfence-decjan-mode`,
  `--program-policy`, `--mvdp-index`, `--own-bounty`, `--scaffold-lab-packs`,
  `--wpharness-home`, and new `--scan-mode` / `--list-scan-modes`.

### 5.2 Cog 1 — Intake (`cog1_intake/`)
`safe_extract_zip` in `fetcher.py` rejects traversal and symlinks; `noise_filter.py`
excludes vendor/test/node_modules with hashes; `canonicalizer.py` resolves plugin headers
and version alignment; `manifest.py`/`artifact_ledger.py` record artifact hashes and
intake history; `pipeline.py` ties it together. Outputs a workspace directory and
`workspace_manifest`; excluded/included counts appear per run.

### 5.3 Cog 2 — Eligibility (`cog2_eligibility/`)
Policy loader (`policy_loader.py`) parses `policies/*.json`; evaluator
(`evaluator.py`) applies program rules (Wordfence/Patchstack/mVDP/own-bounty, install
thresholds, role/actor categories, class scope, date windows). `decision.py` carries
policy hashes/verdicts. Month window policy and `wordfence_decjan_mode` live in
`pipeline.py::_apply_wordfence_decjan_override`. Offline no-metadata runs default to PARK.
Decision is not vulnerability truth; it controls scope.

### 5.4 Cog 3 — Code graph and indexing (`cog3_graph/`)
`indexer.py` builds SQLite code graph + symbols/hook/edge tables (`db.py`, schema.sql);
extracts entrypoints (AJAX, admin_post, REST routes + permission callbacks, shortcodes,
cron), PHP symbols, hooks, sources/sinks. `stub_generator.py` + WP stubs contract.
Engines: `php_parser_fallback.py`, optional `tree_sitter_fallback.py`, and optional PHP
bridge under `cog3_graph/bridge/worker.py` + `php_bridge/worker.php` using
`nikic/php-parser` through a JSON protocol with receipt chain (`receipt.schema.json`).
The bridge quarantines/times out files, reports metrics (peak memory, statuses,
tree-sitter fallback), and labels its coverage in `run_manifest`. If missing deps it
gives a specific prerequisite error and marks Python fallback **incomplete**.
`cpg_analyzer.py` performs property-graph style taint/slicing analysis.

### 5.5 Cog 4 — Deterministic gates (`cog4_gates/`)
Runs engines: `builtin_scanner.py` (regex/AST-lite sink scanner with cached line maps),
`cpg_scanner.py` (statement-split CPG taint), optional Psalm/Opengrep/PHPStan/PHP
worker adapters, `version_probe.py`. `gates.py` applies receipt-backed kill gates:
- **G0** Wordfence Dec–Jan scope gate (only the accepted classes survive)
- **G1** canonical path / excluded vendor gate
- **G2/G2a** arbitrary option/user-meta key-control pricing
- **G3** real taint reachability gate
- **G4** local file inclusion / autoloader gate
- **G5** privilege escalation / AJAX user-zero gate
- **G6** SQL injection gate
- plus G7/G8 and WPAH log rules (`log_rules.py`, `semantic_evidence.py`) for XSS,
  phar, CSV injection, weak RNG, unsafe extract, dynamic code, SSRF, open redirect, etc.
Each decision gets a receipt in `gates.db` (`ledger.py`, `gate_receipt.schema.json`,
`receipt_schema_version`) so a hash-chained proof exists for kills and survivors.
Summary `cog4_summary.json` includes engine statuses, counts, kills_by_gate,
`cache_fingerprint` hashes of scanner/rules/policies/tool versions.

### 5.6 Cog 5 — Triage (`cog5_agent/`)
Default mock mode (`llm.py` + `loop.py`) emits provisional candidates; it does not
invent confidence, attacker role disproof, or confirmed exploitability. Reachability
and impact stay unverified; all surviving candidates described as static candidates.
Real mode requires eligibility + dedupe evidence from caches and fails closed on
missing/stale/invalid data (`real_adapter.py`, `dedupe.py`, `eligibility_merge.py`).
`reachability.py` resolves entrypoint AUTH/actor context; `contracts.py` enforces
token/response bounds and guard-before-sink checks; `db.py` stores agent state.
Outputs `survivors_raw.jsonl`, `review_queue.jsonl`, agent DB.

### 5.7 Cog 6 — Export and workflow (`cog6_export/`)
`dedupe.py` compares against Wordfence feed/OSV/GitHub caches (absent/stale = UNKNOWN;
never inferred clean). `scope_routing.py` restricts programs. `sarif_export.py` writes
`findings.sarif` with locations, snippets, rationale, missing controls, remediation.
`log_helpers.py` ranks/consolidates results and computes priority. `packets.py` builds
draft disclosure packets gated on lab/human state; `workflow.py` holds
SURVIVOR → DEDUPE_CLEAR → LOCAL_LAB_VERIFIED → PACKET_READY → HUMAN_APPROVED states
and circuit breakers. `lab_pack.py` scaffolds lab-pack dirs without executing.
Outputs `remediation.jsonl`, `dedupe_summary.json`, `survivors.jsonl`,
`eligibility_for_cog6.json`, `workflow.db`, `manifest_for_cog6.json`.
Cog6 status becomes `INCOMPLETE` if any dedupe verdict is `DEDUPE_UNKNOWN`.

### 5.8 Shared infrastructure
- `storage_adr.py` / `storage_ports.py`: content-addressed blob store and control DB
  helpers (ADR-0001 in `instructive/informative/docs/adr/`), WAL/atomic transactions.
- `stage_api.py`: stage execution/inspection contract, run manifests, coverage,
  artifact paging, replay-safe stage statuses.
- `registry.py`: SQLite/Postgres registry for return skips and version diffs.
- `batch.py`: queue driver with resume/checkpoints, `--triage-cmd`, workers.
- `mcp_server.py`: local MCP interface for stages/artifacts; offline-only contract.
- `scan_modes.py` (new): presets `full`, `quick`, `decjan`, `rest-api`, `ajax`,
  `shortcode`, `file-ops`, `database`, `auth`, `xss`, `deserialization`, overriding
  stop stage, engines, classes, hooks, token budget, context lines.
- `evaluation.py`: leakage-aware benchmark metrics and plugin-grouped split helpers.
- `dashboard_export.py`, `catalogue.py`: derived status/dashboard snapshots.
- `runtime_lab/`: separate Docker WordPress observation lab with strict safety
  (local Docker context only, digest-pinned images, no network, read-only mounts,
  memory/CPU/process limits, disabled PHP network/proc functions, 1 MiB trace cap,
  explicit confirm).
- `npm_leg/`: separate fail-closed npm eligibility (PASS/FAIL/UNKNOWN; unknown is not pass).
- `php_worker/`: optional PHP AST worker (Composer `nikic/php-parser` v5.3.0), findings
  are candidates only.

---

## 6. How far it has come (status as of 2026-12-26)

- Six-cog offline pipeline is functional end-to-end and packaged as `wp-audit-harness`.
- Test suite: maintained CI subset passed **656 passed, 3 skipped, 55 subtests passed**
  locally after repository cleanup (Python 3.14); CI runs Python 3.11 and 3.12 with PHP 8.2,
  Composer v2, both locked parser installs, wheel build + isolated policy-data check.
- `main` is synced with GitHub at commit `696bd32` (includes merge of PR #1 commit
  `2c8ee1e`, repository reorganization). PR #1 remains open/draft but its changes are in `main`.
- Real WordPress plugin corpus is at `C:\Users\ACER\Desktop\EchoGraph Testing\plugins`
  (3,156 ZIPs). Phase 1 test package created there: random 10 / 50 / 100 sets,
  inventories, phase-2 exclusions, seed-20 controls, runner script, label template,
  `PHASE1_PROTOCOL.md`, `phase1_config.json` (repo path + commit + env filled).
- **Phase 1 smoke run** (10 plugins, baseline offline/mock): all 10 exit 0, 65 survivors,
  ~581s total. Details in `EchoGraph Testing/runs/phase1/SMOKE_ANALYSIS.md`.
- Historical benchmark: Phase 164 seed of 20 labeled frontier cases is preserved in
  `instructive/informative/frontier-label-sample-phase164.csv` / `.jsonl`; labels are
  reviewer reason categories, not binary truth, and `dynamic_result=not_run`.
- Earlier corpus runs: 50k-scale scans and 59-plugin candidates scans were recorded in
  archived logs (`instructive/informative/scan-results/`, label files). They are baseline
  data, not current accuracy scores.

## 7. Known gaps and lessons from the Phase 1 smoke run

These are real findings from the 10-plugin smoke output and should guide the next fixes:

1. **CPG sink line attribution is wrong in 63/65 survivors.**
   `cog4_gates/engines/cpg_scanner.py::_split_statements` keeps a whole function body
   as one logical statement because brace depth stays > 0; `line` is therefore the
   function declaration line. Example: branda reported L121 but the `update_site_option`
   sink is L133; median delta +11 lines (range −191..+90). Fix: record per-line offsets
   inside the statement and report the line where the sink token matched. Add a regression
   fixture where the sink is deep in a function.
2. **Guarded source still produces survivors (15/65 have a guard token within 40 lines).**
   Examples: `branda_update_option()` has `current_user_can($required_cap)`; devdome
   `includes/adminbar.php:142` has `if (empty($_GET['bp_export']) || !current_user_can('manage_options'))`.
   All 65 survivors have `auth_context=unknown` because mock triage does not claim
   dominance. Improve by attaching *observed guard evidence* (file/line/expression) to
   provisional candidates and by resolving compound/negated capability conditions and
   variable capability names.
3. **Duplicate same-line candidates** (11 redundant rows across 3 plugins; up to 6 on one line).
   Dedupe by canonical `(class, file, sink_line)` before Cog 5/6.
4. **Cog 1 intake is the runtime bottleneck** — 59.4% of total stage time (132s of 216s
   for branda, 222 files ingested / 303 excluded). Cache extracted/canonical workspaces
   by ZIP hash and/or parallelize hashing/filtering before the 100-plugin run.
5. **Policy/status explainability:** 4,697 G0 kills were `WORDFENCE_DECJAN_OUT_OF_SCOPE_CLASS`;
   only CWE-862/22/434 survived. Surface eligible vs excluded classes and top kill reasons
   in `pipeline_summary.json`. Also 8/10 runs are `cog6 INCOMPLETE` only because offline
   dedupe is `UNKNOWN`; add a distinct incomplete reason code so valid static analysis is
   not confused with broken runs. All runs emitted a cache-fingerprint warning on fresh
   output dirs; check cache scoping.
6. **Mock mode fairness:** mock triage deliberately does not claim reachability or
   impact. Keep this boundary; improve evidence without converting mock into confirmed
   findings (prior decision: candidates remain provisional).

## 8. Testing protocol (Phase 1 / Phase 2)

- `EchoGraph Testing/PHASE1_PROTOCOL.md` is the authoritative test plan.
- Sets: `10 Test Plugins` = smoke/plumbing; `50 Test Plugins` = dev tuning;
  `100 Test Plugins` = evaluation (don't tune against it); `controls/seed20` = regression /
  guard anchor (labels are reason categories, not truth); `plugins/` = 3,156 source ZIPs.
- `phase1_selection.csv` (enriched with slug/version/sha256/zip stats), `inventory_sha256.csv`,
  `phase2_exclusions.txt`, `labels_template.csv`, `phase1_config.json`, `run_phase1.py`.
- Runner invokes `python -m wp_audit_harness --plugin-zip ... --out-dir ...
  --wpharness-home ... --offline --triage-mode mock` per plugin, records wall time,
  exit code, survivor count in `runs/phase1_runs.csv`.
- Phase 2 must draw from `plugins/` excluding all names in `phase2_exclusions.txt` and
  use a new recorded seed and new plugin set.
- Review labels: dispositions (`true_positive`, `false_positive`, `out_of_scope`,
  `unresolved`, `needs_runtime`), always with cited file/line evidence and
  `runtime_status=not_run` by default. Never promote static candidates to confirmed
  findings without human source review or separate runtime confirmation.
- Benchmarks/metrics: precision on adjudicated candidates, disposition coverage,
  top-10 precision, duplicate rate, unresolved rate/reasons, per-plugin runtime and peak
  RSS, determinism (two-run hash equality), guard/regression comparison on seed controls.
  `wp_audit_harness/evaluation.py` has leakage-aware metric helpers.
- Accuracy benchmark plan lives in `instructive/informative/docs/` history and the
  original benchmark doc (Phase 164 seed: 20 cases, proposed targets 90% top-10 precision
  and 85% recall for confirmed in-scope benchmark vulnerabilities — proposed, not measured).

## 9. Future plans (active)

### Development plans (`instructive/dev plans active/`)
- **01 Artifact Ledger & Version-History Engine** (P0): content-addressed storage,
  append-only intake ledger, same-version re-upload detection by hash, version history
  from WP.org SVN/API, changed-file diffs as analysis input, cross-plugin file dedupe.
- **02 Code Property Graph & Semantic Analysis** (P0, timeboxed two-week spike):
  evaluate Joern PHP vs extending current graph; AST+CFG+data-dependence, interprocedural
  summaries, guard dominance proof, Datalog rules with proof trees, slicing, Z3 only for
  ambiguous survivors. Fact schema is engine-agnostic.
- **04 Corpus-Scale Ecosystem Graph** (P1): index plugins/hooks/options/symbols/vendored
  libraries/advisories across corpus; Zoekt text search, SCIP-style symbols, clone and
  gadget detection, cross-plugin combinations; embeddings retrieval only.
- **05 Cross-Request & Cross-Plugin State-Flow Analysis** (P1): model containers,
  writers/readers, privilege-boundary crossings, option poisoning, stored XSS/sqli,
  versioned WordPress core semantic model, runtime reconciliation.
- **07 Data & Workflow Substrate** (P2/P3): DuckDB/Parquet analytical queries, Temporal
  durable workflows for audits/human triage/disclosure, OpenTelemetry traces, tree-sitter
  incremental parsing, ast-grep prototyping, Kafka gate only after schemas stabilize.

> Status note (2026-12-26): first pass landed in the worktree — `storage_adr`/ledger
> already covered most of old Plan 01 (added ledger query helpers), CPG sink-line
> attribution fixed (`_locate_substatement_line` + `tests/test_cpg_sink_line.py`),
> new `wp_audit_harness/ecosystem.py` (old Plan 04 start), `cog4_gates/state_flow.py`
> (old Plan 05 start), `wp_audit_harness/observability.py` + pipeline span hook (old
> Plan 07 start). See `tests/test_ecosystem_and_state_flow.py` and
> `tests/test_ledger_queries_and_observability.py`.

### NEW: `ECHOGRAPH-DEV-PLANS-ALL.md` — “Money-First Upgrades” (22 plans)
File: `instructive/dev plans active/ECHOGRAPH-DEV-PLANS-ALL.md` (created 2026-12-26).
North-star metric: **validated finds per human hour and expected dollars per pending-report
slot** (survivor count is not success). All 22 plans are marked "Proposed, not
implemented" and follow the same template (purpose, problem, goals, non-goals, operator
workflow, architecture, schemas, core computation, phases with acceptance criteria,
testing, metrics/kill criteria, risks, open decisions, rollout, definition of done).

**Build waves:**
- **Wave 1:** 02 Zip-Stream Sieve & Global AST Memoization; 04 Actor-Lattice Registration
  Solver; 05 Guard-Dominance & Ineffective-Guard Prover; 20 Active-Learning Triage Slice.
- **Wave 2:** 01 EV Bandit Scheduler; 03 Fresh-Diff Race Queue; 07 Closure-Completeness &
  Prerequisite Solver; 08 Sanitizer-Context Lattice & Value-Domain Solver; 09 Hook-Mediated
  Interprocedural Summaries; 12 Upload-Executability & Path-Normalization Model; 13 SQL
  Query-Context Solver; 18 Duplicate Predictor & Exclusive-Program Router; 21 Portfolio
  Optimizer; 22 Synthetic Mutant & Patch-Pair Calibration Factory.
- **Wave 3:** 06 Nonce-Exposure Graph; 10 Mass-Assignment & Key-Control Detector;
  11 Type-Juggling Comparison Oracle; 14 Second-Order State-Flow & Read-Context Mismatch;
  15 Chain-to-Compromise Synthesizer; 16 Differential Sibling-Handler Asymmetry;
  17 Patch-Pair Variant Miner & Clone Amplification.
- **Wave 4:** 19 Lab Differential Confirmer with Delta Debugging.

**Plan index (number, primary module, dependencies):**

| # | Plan | Primary module | Depends on |
| --- | --- | --- | --- |
| 01 | EV Bandit Scheduler | `wp_audit_harness/ev_scheduler/` | 02 sieve, 18 router, 20 labels |
| 02 | Zip-Stream Sieve & Global AST Memoization | `cog1_intake/sieve.py`, `wp_audit_harness/cache/` | none |
| 03 | Fresh-Diff Race Queue | `wp_audit_harness/freshness/` | 02, 01, online fetcher |
| 04 | Actor-Lattice Registration Solver | `cog3_graph/actor_lattice.py` | 02, 09 summaries |
| 05 | Guard-Dominance & Ineffective-Guard Prover | `cog4_gates/guard_prover/` | 04, 09 |
| 06 | Nonce-Exposure Graph | `cog4_gates/nonce_exposure.py` | 04, 05 |
| 07 | Closure-Completeness & Prerequisite Solver | `cog5_agent/closure.py` | 04, 05, 09 |
| 08 | Sanitizer-Context Lattice & Value-Domain Solver | `cog4_gates/value_domain/` | 05, 12, 13 |
| 09 | Hook-Mediated Interprocedural Summaries | `cog3_graph/summaries/` | 02 AST cache, 04 |
| 10 | Mass-Assignment & Key-Control Detector | `cog4_gates/mass_assignment.py` | 04, 08 |
| 11 | Type-Juggling Comparison Oracle | `cog4_gates/type_juggling.py` | 04, 08 |
| 12 | Upload-Executability & Path-Normalization Model | `cog4_gates/file_model/` | 04, 08 |
| 13 | SQL Query-Context Solver | `cog4_gates/sql_context/` | 08, 14 |
| 14 | Second-Order State-Flow & Read-Context Mismatch | `cog3_graph/state_flow/` | 09, 08, 13 |
| 15 | Chain-to-Compromise Synthesizer | `cog5_agent/chain_synth/` | 10, 12, 14 |
| 16 | Differential Sibling-Handler Asymmetry | `cog5_agent/sibling_diff/` | 04, 05, 09 |
| 17 | Patch-Pair Variant Miner & Clone Amplification | `wp_audit_harness/variant_miner/` | 02, 03, 16 |
| 18 | Duplicate Predictor & Exclusive-Program Router | `cog6_export/router/` | 01, 07, 21 |
| 19 | Lab Differential Confirmer with Delta Debugging | `runtime_lab/differential/` | 04, 06, 20 |
| 20 | Active-Learning Triage Slice | `wp_audit_harness/triage/` | 04, 05, 18 |
| 21 | Portfolio Optimizer (slots/rejection/tier unlock) | `cog6_export/portfolio/` | 01, 18, 19 |
| 22 | Synthetic Mutant & Patch-Pair Calibration Factory | `wp_audit_harness/evaluation/mutants.py`, `tests/mutants/` | 02, 20 |

Plan problems are grounded in our Phase 1 smoke evidence (ev scheduler cites 65
survivors/10 plugins/581s; sieve cites Cog 1 = 59.4% runtime; actor lattice cites all 65
survivors with `auth_context=unknown`; guard prover cites 15/65 nearby guards; triage
slice cites wrong sink lines in 63/65; mutant factory cites seed20 labels as reason
categories and the held-out 100-plugin rule). Guardrails: offline by default, opt-in
online fetcher, human-approved submissions only, no live-site probing, unknown never
treated as clean/safe/in-scope, every decision carries evidence/receipt, do not tune on
the held-out 100-plugin evaluation set.

### Product/UX recommendations
`instructive/informative/docs/product-ux-audit-and-innovation-recommendations.md`:
- Make an **Audit Passport** the central read model: what was inspected / not inspected /
  observed / why it matters / what is uncertain / safest next action. It is a presentation
  layer over run manifest + SARIF/remediation exports, not a second engine.
- Keep these separate: technical severity, confidence/evidence strength, reachability/actor,
  program eligibility, dedupe state, validation state, priority. No opaque AI risk score.
- Expose validated reviewer workflow actions (CLI first): record lab check, human
  disposition with reason/actor/time, show unmet prerequisites; keep submission manual.
- Root README should stay task-oriented; phase notes are archived in `instructive/`.

### Short-term engineering priorities
1. Fix CPG sink line/snippet attribution with regression fixture.
2. Add observed-guard evidence and compound/negated capability guard handling.
3. Deduplicate same-line candidates.
4. Profile and optimize Cog 1 intake; cache workspace by ZIP hash.
5. Surface policy exclusions and separate "offline dedupe unknown" from stage failure.
6. Freeze (commit) the local scan-mode feature work and add tests/CI for it before
   running the 100-plugin evaluation.
7. Use Phase 1 misses as backlog items, requiring a fixture + metric for every change.

## 10. Working conventions and gotchas

- Offline is the default (`--offline`), online is opt-in (`--online`).
- Mock triage is default; keep candidates provisional. Real mode fails closed on missing
  or stale evidence/caches — never lower that bar; report unknowns instead.
- Don't leak secrets into repo/artifacts; don't run runtime_lab on untrusted plugins;
  never submit packets automatically.
- PHP dependencies: run `composer install --no-interaction --prefer-dist --working-dir=cog3_graph/php_bridge`
  and `... --working-dir=php_worker`. Requires PHP 8.2+ and Composer; parser pinned v5.3.0.
- Python: `python -m pytest -q` with CI ignores for stale phase snapshots
  (`test_echograph_phase13/15/151/157/165` are excluded in CI).
- CLI uses `python -m wp_audit_harness` from repo root; tests import packages directly.
- On Windows/Git Bash use forward-slash paths in bash but remember Python needs
  `C:/...` or escaped Windows paths; `run_phase1.py` runs with cwd=repo.
- `verification` outputs and run artifacts always carry provenance (hashes, receipt
  chains, tool versions). Preserve that when modifying code.
- Repo housekeeping: informative docs are under `instructive/informative/`; active
  engineering plans under `instructive/dev plans active/`; this memory at
  `instructive/ECHOGRAPH_MEMORY.md`.

## 11. Quick commands

```bash
# Run an audit
python -m wp_audit_harness --plugin-zip path/to/plugin.zip --out-dir out --offline --stop-after cog6

# Stage-limited run
python -m wp_audit_harness --plugin-dir dir --out-dir out --offline --stop-after cog4

# Optional analyzers / modes
python -m wp_audit_harness --plugin-zip p.zip --out-dir out --offline --run-php-worker --run-opengrep --run-psalm --run-phpstan
python -m wp_audit_harness --plugin-zip p.zip --out-dir out --offline --wordfence-decjan-mode
python -m wp_audit_harness --plugin-zip p.zip --out-dir out --offline --scan-mode full

# Tests
python -m pytest -q

# Phase 1 runner (from EchoGraph Testing)
python run_phase1.py --repo "C:\Users\ACER\Desktop\EchoGraph" --sets "10 Test Plugins" --mode baseline_offline_mock
```

## 12. Who to ask / where to look

- Architecture summary: `PROJECT_OVERVIEW.md`, `README.md`, `instructive/informative/docs/product-ux-audit-and-innovation-recommendations.md`.
- Phase history: `instructive/informative/docs/echograph-phase*.md`, `PHASE157_NOTES.md`, `IMPLEMENTATION_MATRIX.md`.
- Benchmark & seed labels: `instructive/informative/frontier-label-sample-phase164.*`, `instructive/informative/scan-results/`.
- Future plans: `instructive/dev plans active/*.md`.
- Phase 1 test setup + analysis: `C:\Users\ACER\Desktop\EchoGraph Testing\` (`PHASE1_PROTOCOL.md`, `phase1_config.json`, `runs/phase1/SMOKE_ANALYSIS.md`).
- Code entry points: `wp_audit_harness/pipeline.py`, `wp_audit_harness/__main__.py`, each `cog*/` package, `wp_audit_harness/echograph/` (dynamic proof modules).
