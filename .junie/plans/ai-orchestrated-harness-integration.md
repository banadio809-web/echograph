---
sessionId: session-261221-012144-1bv6
---

# Requirements

### Goal
Harden and streamline `wp-audit-harness` so MCP-capable AI clients can guide individual Cog operations across WordPress plugins and receive accurate, detailed, auditable signals. Preserve the deterministic six-Cog core; improve precision and throughput through typed evidence, control-flow-aware checks, optional analyzer witnesses, and measured evaluation—not a large regex expansion or scanner replacement.

### Scope
- Fix verified correctness and efficiency gaps in Cog 4, Cog 5, and incremental scanning; strengthen Cog 1 intake without adding unsupported archive formats.
- Build on existing semantic evidence, receipt chains, OSV lookup/cache, and SARIF 2.1.0 rather than duplicating them.
- Extend WordPress source/sink and storage models; add optional, version-pinned Psalm/Opengrep/PHPStan evidence that cannot independently kill candidates.
- Add an optional Composer/nikic/php-parser worker for compiler-grade WordPress hook/route, guard, and context-labeled taint analysis; Python remains the orchestrator and deterministic authority, and missing/failed worker coverage stays explicitly incomplete.
- Add source-cited backward slices and deterministic AST mutation tests for the static PHP worker; treat the proposed 70% precision and 80,000-plugin scale as unverified targets until held-out data and resource measurements support them.
- Add a separate, disabled-by-default disposable WordPress lab tracer, isolated from static audits and permitted to execute only explicitly selected local fixtures/plugins inside an egress-blocked container.
- Expose validated stage-level MCP operations for AI-directed sequencing, retain current CLI and one-shot audit, and support traceable multi-plugin runs.
- Measure changes using plugin-grouped, leakage-controlled data with per-sink-class metrics and explicit unknown/incomplete outcomes.

### Acceptance Criteria
- SQL, XSS, option, path, and authorization candidates are only killed by evidence proven relevant to the specific value, sink context, object, and control-flow path; sanitizer-name presence alone cannot kill.
- Cog 5 triages every open candidate exactly once per run; concurrent work cannot share unsafe SQLite writes or hold write transactions across LLM/subprocess calls.
- Incremental Cog 4 scans scope supported engines to changed files, while cross-file/whole-program checks retain a full-sweep mode.
- Archive intake stays ZIP/directory-only and preserves pre-extraction path, symlink, entry-count, and size defenses on the declared Python 3.11+ baseline; no unverified `tarfile` dependency is introduced.
- AI clients can operate individual Cogs, inspect evidence/artifacts, resume validated runs, and process multiple plugins; existing CLI behavior remains compatible.
- Cog 6 dedupe preserves `UNKNOWN` for missing/stale/corrupt/inapplicable data; SARIF and raw analyzer evidence are deterministic and traceable.
- The optional PHP worker is isolated per plugin, has pinned dependencies and bounded resources, emits normalized evidence with source citations, and cannot independently kill a candidate.
- The runtime tracer is never invoked by default, MCP static tools, or ordinary CLI audits; it runs only for an explicitly selected local fixture/plugin in a disposable, egress-blocked container with read-only source mounts and bounded CPU, memory, and wall time.
- The PHP worker emits backward slices bounded by configured line/token limits, with verified source citations; AST mutation fixtures run offline and do not execute plugin code.
- Runtime tracing is a separate explicit opt-in lab operation; its container has no external network, uses disposable storage, mounts the selected plugin read-only, and never runs as part of static Cog operations.
- Quality claims are backed by plugin-separated held-out measurements; absent or quiet analyzers never imply safety.

# Technical Design

### Current Implementation
- `cog4_gates/gates.py::gate_g9_sanitizer_aware` checks function calls in a sink snippet and searches context assignments; it has typed evidence and explicitly leaves option-update classes open in G9, but matching an escaper call does not prove correct output context or dataflow. `ALLOWLIST_GUARD_RE` is regex-based; guard dominance and allowlist provenance need structural evidence. Audit all gates for any other sanitizer-only kills rather than assume `esc_sql` is currently a G9 kill.
- `cog4_gates/pipeline.py::run_cog4_pipeline` passes `rel_files` to Psalm, built-in, and CPG runners, but not to `run_opengrep`; `opengrep_runner.py::run_opengrep` has no changed-file argument and scans the workspace. Cog 4 records gate kills in the receipt chain. The checked-out source is missing `cog4_gates/engines/builtin_scanner.py`, an import blocker that must be resolved before claiming full-pipeline validation.
- `cog5_agent/loop.py::Cog5Loop.run` has placeholder concurrency code and a sequential fallback where `path_id` processing is outside the inner candidate loop, so only the last candidate in each sink-file group is handled. Use separate readers and serialized SQLite writes rather than sharing a connection between workers.
- `cog1_intake/fetcher.py::safe_extract_zip` validates members before writing, rejects traversal and symlinks, and caps entries and extracted bytes. Intake has no `tarfile` path; `pyproject.toml` declares Python `>=3.11`, and `tests/test_cog1.py` covers ZIP traversal and symlinks.
- `cog3_graph/wp_stubs_contract.json` catalogs WordPress escaping/sanitization, authorization/nonce, DB methods, sinks, and a limited set of request sources. `cog4_gates/engines/psalm_runner.py` already invokes Psalm 7 and normalizes JSON/SARIF; PHPStan is not yet a runner.
- `cog6_export/dedupe.py` already has an unversioned OSV connector for GIT-range discovery and a freshness-checked, fail-closed cache, but does not group OSV aliases or prove package/version applicability robustly. `sarif_export.py` already emits SARIF 2.1.0 and semantic partial fingerprints; stable ordering, line-hash fingerprints, and raw analyzer-result provenance remain.
- `wp_audit_harness/pipeline.py::run_pipeline` is the overall orchestrator; `wp_audit_harness/mcp_server.py` exposes stdio JSON-RPC tools. Stage-level, versioned run contracts are not yet the shared interface for pipeline and AI clients.
- The approved PHP analysis design is an optional subprocess worker using Composer and nikic/php-parser; it is not present as a production analyzer yet. Its proposed passes are symbol/filesystem resolution, WordPress hook/REST/shortcode graphing, guard summaries, and multi-label taint evidence; worker absence or parse/analysis gaps must not be interpreted as clean.

### Key Decisions
- **Deterministic authority:** optional scanners generate candidates, traces, and corroborating type/witness evidence. Cog 4 deterministic gates retain kill authority; missing tools, quiet results, unresolved taint, and unverifiable guard claims stay open or unknown.
- **Contextual kills:** require evidence tied to the sink argument and context. SQL kills require verified parameterization or strict identifier/clauses allowlisting; escapers must match HTML/attribute/JS/URL contexts; option updates require authorization or verified safe-key allowlisting; path/file kills require normalization/containment evidence.
- **Safe concurrency:** use WAL and per-connection `busy_timeout=5000`, worker-local read-only connections for slicing/evaluation, and a single writer queue for verdict/symbol changes; do not hold write transactions during model or subprocess work.
- **Optional tool policy:** prefer a pinned Opengrep bridge and vendored/licensed rulepacks with hashes in run provenance; maintain compatible ingestion for explicitly configured Semgrep outputs. Pin and canary-test Psalm 7/stub features; PHPStan WordPress is a type witness, not a taint verdict.
- **PHP worker boundary:** keep the worker optional, per-plugin, resource-bounded, and invoked through a versioned JSON contract. It contributes candidate paths and explainable evidence only; Cog 4 gates remain authoritative, and unsupported syntax, unresolved dynamic hooks, missing Composer/PHP, or worker failures produce incomplete/unknown coverage.
- **Runtime lab boundary:** keep runtime tracing in a separate lab package and explicit API, disabled by default and unavailable to static audit tools. Require verified container isolation, disabled external networking, immutable plugin mounts, disposable database/filesystem state, fixed execution budgets, harmless sentinels, and human-selected local targets; if any control is unavailable, refuse execution and report incomplete.
- **Compatibility and archive scope:** preserve Python standard-library core, CLI, existing artifacts and tool names; do not add TAR intake. If TAR is proposed later, require runtime checks for `tarfile.data_filter` plus independent member/path/size validation.

### Data Models / Contracts
- Version each run and record plugin identity/hash, Cog statuses, input/output artifact hashes, gate/ruleset/stub versions, external tool versions, rulepack license/hash, cache provenance, coverage, warnings, and receipt-chain verification.
- Each stage declares required/produced artifact types. Validate `run_id`, artifact identity/hash, prerequisite state, and allowed paths before execution; return stable JSON with bounded evidence/citations and artifact references.
- Gate evidence distinguishes `clears`, `does_not_clear`, `partial`, and `unknown` by vulnerability and sink context. Findings retain attacker role, entry point, object binding, guard dominance, transformations, and cited source lines.
- PHP worker output records worker/dependency versions, analysis-pass completion, parse errors, hook/route reachability, guard relations, taint labels/transforms, sink argument/context, and verified relative source locations; only validated fields cross the Python boundary.
- OSV dedupe resolves aliases into groups keyed by advisory group, ecosystem, package, and version/commit evidence; keep upstream/related links distinct. Unorderable GIT ranges and uncertain `last_affected` edges remain `UNKNOWN` unless repository/version evidence can resolve them.

### Proposed Changes
- Correct G9 and any other relevant kill paths: prevent bare `esc_sql`, text/key sanitization, `basename`, or generic escaper presence from closing unrelated risks; recognize verified SQL placeholders and strict identifier allowlists, and flag unsafe LIKE/double-prepare patterns. Use Cog 3/5 relation and dominance evidence for authorization/allowlist guards.
- Extend WordPress graph and sink evidence for REST file parameters, `WP_Filesystem_Direct`, archive extractors, upload hooks/filters, `phar://`, `unserialize` options and magic methods including `__unserialize`, reversible transforms, and storage read/write flows.
- Fix Cog 5 candidate iteration, then implement controlled parallel analysis with single-writer persistence. Add scoped `rel_files` to Opengrep; use full scans when cross-file taint semantics require them. Invalidate caches on content, harness/gate, ruleset, analyzer, stub, and taxonomy changes.
- Add Psalm 7 keyed stores, conditional/array sinks, return-key sources, purity/capability annotations, and taint-graph canaries only where the pinned installed version validates them. Add PHPStan WordPress type-witness ingestion. Silence is no evidence.
- Implement the optional PHP worker only after contract and baseline steps: parse/index supported PHP without executing plugin code; resolve bounded constants and callable forms into WordPress hook/REST/shortcode entry points; record privilege assumptions; summarize guards only when branch polarity and terminating failure are supported; propagate typed taint across supported expressions, calls, arrays, storage, and sinks; report unknown for unresolved control/dataflow rather than guessing.
- Add a bounded PHP AST backward slicer that follows supported assignments and control conditions from a candidate sink, emits concise source-cited packets for Cog 5, and reports incomplete slices for unsupported CFG/dataflow forms.
- Add a separate disposable WordPress lab tracer, exposed only through an explicit runtime-lab API. Require a verified container runtime, no network, read-only plugin source, bounded resource limits, disposable WordPress state, and harmless sentinel-only fixtures; refuse to run if any control cannot be verified.
- Add deterministic AST mutation tests for safe WordPress fixtures and their one-change security mutations; execute only the test harness and generated code in a restricted test process, never during ordinary plugin audits.
- Extend Cog 6 alias-aware dedupe and offline snapshots; complete deterministic SARIF (sorted results, normalized content, relative paths, `primaryLocationLineHash`, stable semantic fingerprints without timestamps) and preserve raw analyzer SARIF byte-for-byte in the report bundle with hashes.
- Extract shared Cog operation wrappers from `run_pipeline`, expose stage-level MCP calls, and let AI clients choose sequence. The service validates dependencies and state, not the next step; retain full-audit convenience and CLI compatibility.

### Components and File Structure
- Modify `cog4_gates/gates.py`, `pipeline.py`, `engines/opengrep_runner.py`, and `cog4_gates/engines/` to resolve the missing scanner import and implement typed/scope-aware gates and analyzer invocation.
- Modify `cog5_agent/loop.py`, `db.py`, and `primitives.py` for correct enumeration and safe persistence; extend `cog1_intake/fetcher.py` only for regression coverage and ZIP safeguards, not TAR support.
- Extend `cog3_graph/wp_stubs_contract.json`, `stub_generator.py`, graph schema/indexing, and Psalm/PHPStan adapters for WordPress semantic evidence.
- Add a separately packaged optional PHP worker subtree (Composer manifest, worker entry point, versioned JSON request/response contract, isolated per-plugin execution, and focused fixture suite); integrate it through Python adapters without making Composer a core runtime dependency.
- Add `php_worker/src/Slicing/BackwardSlicer.php` and an adapter to attach bounded, citation-validated slices to Cog 5 packets; add a separate `runtime_lab/` package, tracer `mu-plugin`, disposable container definition, and explicit allow-listed invocation API; add AST mutation fixtures and tests under `php_worker/tests/`.
- Extend `cog6_export/dedupe.py`, `sarif_export.py`, and report packaging for aliases, deterministic SARIF, and scanner attachments.
- Add `wp_audit_harness/stage_api.py` and `schema/audit_run.schema.json`; modify `wp_audit_harness/pipeline.py`, `mcp_server.py`, `batch.py`, `README.md`, and `mcp_config.example.json` for shared contracts, AI operations, and onboarding.
- Extend `tests/test_cog1.py`, `test_shadow3_tuning.py`, `test_perf_optimizations.py`, `test_mcp_server.py`, `test_pipeline_e2e.py`, `test_cog5.py`, `test_cog6.py`, and semantic fixtures; add held-out benchmark tests.

### Architecture Diagram
```mermaid
graph LR
AI[AI client] -->|chooses each operation| MCP[MCP Cog tools]
MCP --> Ops[Shared stage API and contract checks]
CLI[wp-audit CLI] --> Pipe[run_pipeline]
Pipe --> Ops
Ops --> Cogs[Cogs 1 to 6]
Cogs --> Artifacts[Versioned run artifacts]
Ops --> Artifacts
MCP -->|evidence and artifact refs| AI
```

### Risks
- Replacing regex kills with deeper evidence can increase survivors; uncertain cases should park and the recall/precision trade-off must be measured.
- Parallel model calls can duplicate work or reorder verdicts; idempotent candidate IDs and serialized writes are required.
- Incremental scans may miss cross-file paths; maintain explicit full-sweep validation and record coverage mode.
- Optional analyzer syntax/APIs and licenses change; pin binaries/rulepacks and validate capabilities with canary fixtures.
- Compiler-grade PHP analysis is a large precision-sensitive surface; start with explicit supported-subset/capability reporting, and keep unsupported dynamic dispatch, templates, and inter-file flows open or unknown until fixtures prove the analysis.
- Existing ZIP safeguards do not imply TAR safety; keep TAR unsupported unless separately designed and tested.

# Testing

### Validation Approach
- First resolve Cog 4 importability, then run unit, integration, and protocol tests for each change slice. Compare stage-by-stage and one-shot results for equivalent inputs.
- Use targeted positive/negative fixtures, one-change mutations, and deterministic replay to prove each kill, witness, cache, and export behavior.
- Benchmark on plugin-grouped folds after deduplicating clones and contradictory labels; reserve entire plugins for held-out testing.

### Key Scenarios
- SQL: `esc_sql` alone, dynamic `ORDER BY`, unsafe/double `prepare`, LIKE without `esc_like`, valid placeholders, supported `%i`, and strict identifier allowlists.
- XSS/options/path/auth: output-context mismatches, value/key sanitization without authorization, empty/user-controlled allowlists, guards that do not dominate sinks, path traversal, `phar://`, and archive extraction members.
- Cog 5: several candidates in one sink file are all triaged; worker reads and queued writes complete without SQLite lock errors or duplicate terminal decisions; no write lock spans an LLM call.
- Incremental Cog 4: Opengrep receives changed file paths; full-sweep cross-file checks still catch relations touching unchanged files; cache keys invalidate on every recorded version/hash change.
- Cog 1: retain current ZIP-slip/symlink/size-limit tests and run them on supported Python 3.11 versions; verify the intake does not claim TAR support.
- Cog 6: OSV aliases deduplicate; package/version mismatches do not falsely clear; unknown GIT/`last_affected` ranges remain unknown; SARIF ordering and fingerprints are stable across line endings and repeated runs.
- AI integration: valid operation order, resumable artifacts, batch plugins, invalid run references, schema errors, path confinement, and legacy CLI compatibility.
- Report per-sink precision, recall, false-positive rate, kill-audit accuracy, survivor triage time, inconclusive rate, and entry-point coverage; validate citations against source lines.

# Delivery Steps

### ✓ Step 1: Unblock execution and formalize run evidence
The pipeline imports Cog 4 and records versioned, verifiable stage and artifact provenance.
- Resolve the missing `cog4_gates/engines/builtin_scanner.py` dependency by restoring the intended implementation or providing an explicit supported fallback; never silently report skipped coverage as clean.
- Add `schema/audit_run.schema.json` and a shared run/artifact contract with plugin identity, stage status, hashes, ruleset/stub/tool versions, cache provenance, coverage, and receipt-chain state.
- Add shared stage wrappers in `wp_audit_harness/stage_api.py` and refactor `wp_audit_harness/pipeline.py::run_pipeline` to use them without changing CLI sequencing.
- Verify imports and end-to-end handoffs with `tests/test_pipeline_e2e.py` and `tests/test_cross_stage_fixes.py`.

### ✓ Step 2: Make deterministic kills context- and flow-aware
Cog 4 kills only when typed evidence proves the relevant input is safe for the actual sink and path.
- Tighten `cog4_gates/gates.py::gate_g9_sanitizer_aware` so sanitizer presence in a snippet or matching assignment is insufficient without matching sink argument, taint relation, and relevant context.
- Audit G2/G6/G7 and related gate paths: `esc_sql` alone must not clear identifier/ORDER BY risk; check placeholders, supported `%i`, LIKE handling, double-prepare, option authorization/key allowlists, path containment, and context-specific XSS escaping.
- Pair authorization and allowlist patterns with graph/control-flow dominance, failure termination, allowlist provenance, and attacker-role evidence; keep nonce as CSRF evidence only.
- Add regression fixtures to `tests/test_shadow3_tuning.py` and `tests/test_wp_semantic_enhancements.py` for safe controls and adversarial near-misses; assert receipt evidence names the exact proof.

### ✓ Step 3: Repair safe parallel triage and incremental scanning
Cog 5 processes every candidate safely, and Cog 4 avoids redundant Opengrep workspace scans.
- Fix `cog5_agent/loop.py::Cog5Loop.run` so candidate processing remains inside the candidate loop and each open `path_id` is handled once.
- Use worker-local read-only SQLite access for slicing/evaluation, WAL and `busy_timeout=5000`, and a single writer queue for mutations through `primitives.py`; keep transactions closed during external model/tool calls.
- Add `rel_files` handling to `cog4_gates/engines/opengrep_runner.py` and pass it from `cog4_gates/pipeline.py`; use full-workspace mode for cross-file checks and expose which coverage mode ran.
- Add strict cache invalidation for content, gate/harness, ruleset, analyzer, WordPress stub, and sanitizer-taxonomy versions; verify with `tests/test_perf_optimizations.py` and multi-candidate concurrency tests.

### ✓ Step 4: Expand WordPress semantics and optional witnesses
The graph and candidates cover high-impact WordPress flows, with optional analyzers contributing evidence but never authoritative kills.
- Extend `cog3_graph/wp_stubs_contract.json`, `stub_generator.py`, and graph indexing for REST uploads, `WP_Filesystem_Direct`, archive extraction, upload hooks/filters, `phar://`, `unserialize` options, magic methods including `__unserialize`, reversible transforms, and storage writer-reader relations.
- Add source/sink and control-flow evidence to Cog 3/4 for path containment, authorization dominance, object binding, output context, and parameterized SQL.
- Pin and canary-test Psalm 7 features before adding keyed stores, conditional sinks, taint graph diagnostics, and capability/purity annotations; add Opengrep as preferred optional LGPL bridge with pinned, hashed rulepacks.
- Add optional PHPStan WordPress integration as a type witness; preserve the normalized `CandidatePath` boundary and treat absent/quiet/conflicting witnesses as unknown or triage signals.

### ✓ Step 5: Strengthen dedupe and reproducible SARIF
Cog 6 produces conservative alias-aware dedupe decisions and deterministic, provenance-complete reports.
- Extend `cog6_export/dedupe.py` to group OSV/CVE/GHSA/MAL aliases by ecosystem, package, and version/commit evidence; distinguish related/upstream links and leave unresolved GIT ranges or uncertain `last_affected` cases as `UNKNOWN`.
- Add an offline OSV snapshot format and verify freshness/corruption fail-closed behavior, building on `load_dedupe_cache` and `OSVAdvisoryConnector`.
- Complete deterministic SARIF in `cog6_export/sarif_export.py`: stable ordering, normalized line endings, relative URIs, `primaryLocationLineHash`, semantic fingerprints free of volatile timestamps, and pinned tool metadata.
- Preserve raw Opengrep/Psalm SARIF bytes in the report bundle with content hashes; validate SARIF 2.1.0 and dedupe regressions in `tests/test_cog6.py`.

### ✓ Step 6: Expose validated AI-directed Cog tools
MCP clients can operate individual stages and inspect results while legacy workflows use the same implementations.
- Extend `wp_audit_harness/mcp_server.py` with stage-level intake, eligibility, graph, gate, triage, export, run-inspection, and batch operations backed by `stage_api.py`.
- Let AI clients choose call sequence; validate prerequisites, run IDs, artifact hashes, allowed roots, and size limits without silently invoking subsequent stages.
- Return versioned structured evidence, concise text summaries, artifact references, warnings, and paginated lists; keep existing tool names and `run_audit` behavior compatible.
- Update `README.md`, `mcp_config.example.json`, and `tests/test_mcp_server.py` for one-time setup, per-Cog workflows, resume/batch use, safety boundaries, and protocol compatibility.

### ! Step 7: Prove accuracy and document operational limits
The harness has reproducible accuracy/performance evidence and clear multi-plugin onboarding guidance.
- Audit labeled findings for duplicates, contradictory labels, and clone families; create plugin-grouped tuning and held-out folds so one plugin cannot leak across splits.
- Measure precision, recall, false-positive rate, gate-kill audit accuracy, survivor triage time, inconclusive rate, and entry-point coverage per sink class.
- Add controlled fixtures for SQL/XSS/options/path/auth, uploads/deserialization, external witness silence/failure, citations, alias dedupe, and incremental/full-sweep parity.
- Extend batch and developer documentation with resource limits, cache/version invalidation semantics, analyzer licensing/version provenance, Python 3.11 ZIP support, and explicit TAR non-support; run focused and cross-stage regression suites.

### ✓ Step 8: Add the optional compiler-grade PHP analysis worker
The harness can use an isolated PHP AST worker to enrich WordPress reachability, taint evidence, and bounded source-cited backward slices without changing Python's role as orchestrator or treating worker silence as safety.
- Define and validate a versioned JSON contract, worker capability/version manifest, execution timeout/memory/file limits, and stable normalized evidence ingestion; no plugin code or plugin-controlled configuration is executed.
- Build symbol and filesystem-constant indexing, then resolve supported constant/dynamic hook names, callable forms, filters, REST routes, shortcodes, and privilege tiers; preserve unresolved registrations as coverage gaps.
- Add path-sensitive guard summaries for capability/nonce checks, branch polarity, terminating failure branches, and helper postconditions only where the supported CFG model proves them; do not treat nonce as authorization.
- Add context-labeled taint propagation for request/REST sources, storage/global flows, WordPress sinks, and typed sanitizer transformations; ensure escapers and SQL placeholders are matched to the sink argument and context, with unresolved states remaining unknown.
- Add a bounded backward slicer for supported statements and conditions; verify source lines and return an explicit incomplete reason when control/dataflow cannot be reconstructed.
- Run per-plugin isolation and positive/negative/canary fixtures for hook resolution, authorization bypasses, taint transformations, field-sensitive arrays, archive/path/SQL/XSS sinks, worker absence/failure, and deterministic evidence; feed validated worker evidence into Cog 4 as corroboration, never an authoritative kill.

### ✓ Step 9: Adopt the supplied ticket roadmap
The 196 tickets in the supplied Plans 01–20 archive are now the implementation sequence; completed Steps 1–8 remain intact.
- Follow the master index order serially to preserve the project’s one-step-at-a-time workflow: Plans 20, 15, 02, 03, 05, 08, 09, 04, 07, 01, 10, 06, 11, 12, 13, 19, 14, 17, 16, and 18.
- Treat the ticket JSON and Markdown plans as the detailed acceptance criteria for each corresponding step; keep the 70% precision and 80,000-plugin scale figures as unverified targets until measurements support them.
- Do not run plugin-controlled code during static worker, mutation, or bridge tests; reserve execution for the separate Plan 18 lab with explicit consent and verified isolation.

### ✓ Step 10: Isolate Python/PHP bridge IPC
Plan 20 is the first implementation tranche: the PHP parser must be unable to corrupt Python/Cog state through hangs, crashes, malformed framing, or resource exhaustion.
- Read and implement `tickets/20-python-php-bridge-isolation-tickets.md` in its declared dependency order, beginning with bad-input fixtures and a versioned handshake/error-code contract.
- Replace unbounded per-file protocol assumptions with bounded length-prefixed frames, deterministic request IDs, strict response validation, deadlines, and worker restart/kill handling.
- Enforce per-file and per-plugin memory/time/file budgets; record parser/PHP versions, exit status, stderr summary, timings, and incomplete coverage in receipts.
- Keep plugin source as data only: never `include`, evaluate, or execute plugin PHP as part of static parsing; add crash/timeout/oversized-frame tests using harness-controlled workers and input fixtures.
- Store stable per-file receipt hashes in atomic JSONL and mirror them to DuckDB only when the optional `bridge-receipts` extra is installed; JSONL remains authoritative, and unavailable external process memory caps remain explicitly incomplete.

### ✓ Step 11: Make gate receipts deterministic and schema-validated
Plan 15 strengthens the receipt and closure-evidence contract before wider semantic analysis.
- Read and implement `tickets/15-hash-chained-gate-receipts-tickets.md`; version and validate receipt schemas, stable IDs, ordering, evidence references, and chain verification.
- Reject malformed or unknown receipt fields/codes fail-closed; verify deterministic replay and corruption/tampering cases.

### * Step 12: Resolve dynamic include paths and constants
Plan 02 extends the PHP worker’s bounded constant propagation into filesystem paths.
- Implement supported `__FILE__`, `__DIR__`, `plugin_dir_path`, `trailingslashit`, and constant concatenation cases without reading outside the plugin root.
- Keep dynamic/unresolved include targets as explicit coverage gaps and add traversal/symlink/relative-root canaries.

###   Step 13: Model OOP inheritance, traits, and late static binding
Plan 03 improves symbol and callable resolution across supported PHP class structures.
- Resolve inherited methods, trait composition, interfaces, `self`, `static`, and bounded `parent` dispatch; do not guess for ambiguous multiple implementations.
- Add fixtures for trait aliases/conflicts, overridden methods, and dynamic late-static calls with explicit unresolved outcomes.

###   Step 14: Track nested and dynamic array-key taint
Plan 05 extends field-sensitive taint for nested arrays and attacker-controlled keys.
- Preserve per-key taint for nested writes/reads and use conservative wildcard joins for dynamic keys; avoid collapsing a whole array when a field is independently proven clean.
- Add positive/negative fixtures for nested values, dynamic key aliases, and sanitize-one-field-only cases.

###   Step 15: Model WordPress slashing and unslashing
Plan 08 tracks WordPress magic-quote boundaries and taint restoration through `wp_unslash`/`stripslashes`.
- Treat request superglobals as untrusted regardless of core slashing; unslashing restores taint and is never a sanitizer.
- Add direct, stored, and reassigned-flow regression fixtures with exact source/sink citations.

###   Step 16: Track mixed-template context and escaping order
Plan 09 extends output analysis across interleaved PHP/HTML and ordered transformations.
- Track quoted/unquoted attribute, HTML body, URI, and JavaScript contexts only for supported template forms; escapers clear only labels proven safe for that exact context and order.
- Leave dynamic templates and unsupported parser states incomplete; test one-change context mutations.

###   Step 17: Model reference aliases and pass-by-reference transforms
Plan 04 follows supported PHP references so aliases cannot hide sanitizer or taint changes.
- Track `&` assignment, reference parameters, and bounded alias writes; report unknown when alias sets exceed limits or escape the supported scope.
- Add fixtures for sanitizer-by-reference helpers, alias overwrites, and cross-function reference boundaries.

###   Step 18: Add Boolean path-condition narrowing
Plan 07 analyzes only supported branch predicates and short-circuit semantics.
- Narrow values on proven true/false branches for strict comparisons, `isset`, null checks, and supported allowlists; preserve type-juggling and bypass uncertainty.
- Keep guard kills contingent on polarity, terminating failure, object binding, and dominance; add Boolean mutation canaries.

###   Step 19: Add bounded points-to and callable type inference
Plan 01 resolves callback receivers and factory results only where local evidence proves the target.
- Track `$this`, `self`, `static`, literal class strings, and simple factory assignments into hook callbacks; report unresolved dynamic receivers rather than selecting one target.
- Add alias/callable canaries and resource caps for points-to sets.

###   Step 20: Handle closure captures and anonymous-class scopes
Plan 10 extends symbol scope into closures, arrow functions, and anonymous classes.
- Preserve lexical `use` captures, `$this` binding, nested-class scopes, and source citations; isolate sibling closures and avoid cross-scope variable merging.
- Add positive/negative closure and anonymous-class reachability fixtures.

###   Step 21: Model filter priority and multi-argument flow
Plan 06 connects `apply_filters` to all compatible registered callbacks with priority and argument-count semantics.
- Preserve registration order, accepted argument counts, return-to-callsite flow, and unresolved dynamic tags as incomplete graph edges.
- Add multi-filter mutation fixtures for callback ordering and second-argument propagation.

###   Step 22: Add WordPress capability/meta-capability mapping
Plan 11 records role/capability implications without treating nonce checks as authorization.
- Model supported meta-cap mapping and object-bound checks; distinguish low-privilege checks from administrative capabilities and preserve multisite uncertainty.
- Validate guard dominance, branch termination, target object identity, and role assumptions with fixtures.

###   Step 23: Summarize custom helper guard semantics
Plan 12 adds interprocedural guard summaries only where return paths prove them.
- Model helper return values, inverted checks, early exits, and `noreturn` behavior for pinned known functions; do not infer security from helper names.
- Add paired guarded/bypass fixtures, including optional nonce branches and non-terminating error helpers.

###   Step 24: Parse REST route schemas and callback semantics
Plan 13 resolves `register_rest_route` options, permission callbacks, argument schemas, validation, and sanitization.
- Keep `permission_callback` distinct from `validate_callback`/`sanitize_callback`; treat `__return_true` and unresolved callbacks conservatively.
- Add route, method, argument, callback, and role-level regression fixtures.

###   Step 25: Add deterministic AST mutation testing
Plan 19 introduces reproducible one-change mutations after the relevant gate semantics are implemented.
- Mutate safe fixtures for capability/nonce bypass, non-terminating failure, unsafe key control, SQL placeholders, output context, and path guards; mutation analysis never executes generated plugin code.
- Report mutation detection separately from real-world precision/recall and preserve fixture/operator hashes and seeds.

###   Step 26: Deduplicate content-addressed libraries
Plan 14 groups duplicate vendored code and nested archive contents by verified content hashes.
- Keep source intake ZIP/directory-only unless archive formats receive a separate safe design; do not execute or extract unsupported formats.
- Preserve original plugin identity while deduplicating reusable library analysis and reporting provenance.

###   Step 27: Normalize cross-request and cross-plugin state
Plan 17 models bounded storage/global state without merging unrelated plugins or requests.
- Track explicit writer-reader keys, reset boundaries, tenant/object binding, and unresolved state lifetimes; keep second-order flows incomplete absent verified provenance.
- Add storage and cross-request fixtures with non-leaking plugin identity.

###   Step 28: Complete backward slicing for agent triage
Plan 16 extends the implemented slice subset to bounded CFG/data-dependence slices.
- Include relevant assignments and controlling predicates, preserve line/hash citations, and mark unsupported loops/aliases/interprocedural flow incomplete.
- Ensure Cog 5 packets prefer verified slices under token limits and fall back conservatively when unavailable.

###   Step 29: Harden and validate the disposable runtime tracer
Plan 18 completes the opt-in lab after bridge, receipts, and static semantics are stable.
- Read and implement `tickets/18-disposable-sandbox-runtime-tracing-tickets.md`; keep runtime traces separate from static evidence and never treat silence as safety.
- Require local digest-pinned images, a local Docker endpoint, internal no-egress networking, read-only plugin source, disposable database/storage, strict resource limits, and explicit host feature flag plus per-call consent.
- Use harmless local fixtures/sentinels only; refuse on any failed verification and do not add live-site probing, exploit generation, or disclosure submission.

###   Step 30: Measure accuracy and 80,000-plugin feasibility
This is a measurement target, not a precision guarantee; real-world claims require reviewed labels and held-out plugin groups.
- Use the supplied 01–20 tickets and plugin-grouped folds to quantify per-sink precision, recall, false-positive rate, gate-kill accuracy, inconclusive rate, triage time, and entry-point coverage.
- Benchmark corpus dedupe, caching, memory, throughput, and queue behavior before claiming 80,000-plugin capacity; report hardware, versions, dataset hashes, and incomplete runs.
- Keep the work blocked for real-world accuracy reporting until an adequately sized reviewed ground-truth dataset and leakage-controlled held-out split exist.