# Canonical PHP parser (Cog 3 bridge)

## Decision (roadmap section 9, item 3)

The framed PHP bridge in `cog3_graph/php_bridge/` (nikic/php-parser-5,
protocol `1.0.0`) is the **canonical PHP parser** for the whole harness.
Every other parser is a degraded fallback and is labelled as such.

## Stage rules

| Stage | Bridge required? | Behaviour without a successful bridge parse |
|---|---|---|
| Cog 3 indexing (`cog3_graph`) | Preferred, not hard-required by default | Falls back via `_resolve_fallback`; run is labelled `degraded` (see below). With `--require-php-bridge` it fails closed instead. |
| Cog 3 with `--require-php-bridge` / `PipelineConfig.require_php_bridge=True` | **Required** | `BridgeRequiredError`; the stage fails, no degraded result is produced. |
| Cog 4 engines (builtin, CPG, echograph, php_worker, psalm, opengrep, phpstan) | Independent text/AST scanners | Not Cog 3 bridge consumers; they run on workspace files / `php_texts`. Their coverage is receipted via `engine_statuses` in the Cog 4 manifest. |
| Cog 5 triage, Cog 6 export, Cog 7 closure | Downstream of Cog 3 | Consume Cog 3 output as-is; the `degraded` label propagates through the run manifest coverage and `PipelineSummary.degraded` so downstream readers never treat fallback output as bridge-parsed. |

## The single degraded label

`IndexResult.degraded: bool` + `degraded_reasons: list[str]` +
`degraded_files: list[str]` in `cog3_graph/indexer.py` is the one label.
It is set in exactly one place (end of `Cog3Indexer.run`) and holds true
whenever **any** file was produced without a successful canonical bridge
parse:

- bridge `partial`/`error` per file (`bridge_status` per file),
- bridge startup failure / unavailable bridge (`bridge_status=incomplete`),
- tree-sitter fallback used,
- Python fallback used, including `--no-php-bridge`
  (`python_fallback_requested_no_bridge`),
- quarantined source hashes or truncated receipts.

Propagation:

- Per-file bridge receipts (`cog3/php_bridge_receipts.jsonl`) carry
  `degraded` + `fallback_parser` on every record.
- Run manifest: `coverage.cog3_php_bridge.{degraded,degraded_label,degraded_reasons,degraded_files}`.
- Run summary: `PipelineSummary.degraded` / `degraded_reasons`, and
  `stages.cog3.{degraded,degraded_label,degraded_reasons,degraded_files}`.
  `stages.cog3.status` is `INCOMPLETE` when degraded.
- Stage warnings read `DEGRADED: ...` instead of the old bridge-status
  text, in both pipeline paths (main run and stage-API).

## Fallback entry points (audited)

Every entry point funnels through `Cog3Indexer._resolve_fallback` and
records status, reason and affected files:

1. Bridge `partial` (syntax errors with a partial nikic AST): tree-sitter
   (only with `--allow-tree-sitter-fallback`) else Python fallback; the
   partial nikic AST is merged over the fallback facts.
   Reason recorded: `bridge_partial:<error_code>`.
2. Bridge `error` with `E_PARSE_SYNTAX`/`E_RECURSION_LIMIT`: same funnel.
   Reason: `bridge_error:<error_code>`.
3. Other bridge errors (fatal/timeout/memory/frame): Python fallback only.
   Reason: `bridge_error:<error_code>`.
4. Bridge startup failure (missing PHP CLI, missing bridge script/autoload):
   `bridge_status=incomplete`, engine `python-fallback-ast`.
   Reason: `bridge_startup_failed` (+ `bridge_status:incomplete`).
5. `--no-php-bridge` / `prefer_php_bridge=False`: direct Python fallback.
   Reason: `python_fallback_requested_no_bridge`.
6. Resource-budget skips (`E_PLUGIN_BUDGET_EXCEEDED`, `E_TIMEOUT_FILE`,
   `E_MEMORY_EXHAUSTED`, `E_FRAME_TOO_LARGE`): file skipped, recorded in
   `bridge_errors` and `degraded_reasons`. Not retried.
7. AST cache hits are not bridge parses; cached results keep their
   original parser identity (`bridge_parser`) and never downgrade a
   bridge-parsed run.

With `allow_python_fallback=False` (and no tree-sitter), `_resolve_fallback`
raises `BridgeRequiredError` — fail closed.

## Fallback fate

- **Python fallback (`cog3_graph/php_parser_fallback.py`)**: KEPT, behind
  flags (`--no-python-fallback` disables it; `allow_python_fallback` in
  `PipelineConfig`/`Cog3Indexer`). It is also the normalizer consumed by
  the tree-sitter fallback and by `cog3_graph/summaries`, so removing it
  would delete three consumers. Every use is labelled `degraded`.
- **Tree-sitter fallback (`cog3_graph/tree_sitter_fallback.py`)**: KEPT
  but **off by default**; requires the explicit opt-in
  `--allow-tree-sitter-fallback` / `allow_tree_sitter_fallback=True` plus
  the optional `tree-sitter`/`tree-sitter-php` packages. It validates
  syntax with the real grammar, then normalizes with the Python fallback,
  and is labelled `tree-sitter-php+python-fallback-ast` + `degraded`.

## Adopted engines

### Cog3 CPG -> Cog4 `cpg` engine (ADOPTED)

- Implementation: `cog4_gates/engines/cpg_scanner.py::scan_workspace_cpg`
  (Skoruppa et al. 2017 two-phase backward taint traversal).
- Contract: input `(workspace, eligible_classes, rel_files, php_texts)`;
  output `list[CandidatePath]` with `engine="cpg"`, filtered by Cog 2
  eligibility aliases. Wired in `cog4_gates/pipeline.py` behind
  `use_cpg` (default on in most scan modes).
- Receipted coverage: `engine_statuses["cpg"]` in the Cog 4 manifest /
  summary (`pending`/`completed`/`failed`/`not_requested`/...).
- The duplicate entry point in `cog3_graph/cpg_analyzer.py` was removed
  (item 3 dedupe): its `scan_workspace_cpg` now delegates to the Cog4
  engine, so there is exactly one CPG implementation on the scanning path.
  The legacy Skoruppa helper API in that module (`trace_backward_flows`,
  `find_low_sources`, `resolve_unique_method_name`) is kept only for its
  unit tests and is marked DEPRECATED. Sink/sanitizer patterns for both
  copies already live in the single policy plane (`policies/constants.py`).

### tools/wp-audit-utility php-engine (ADOPTED)

- Implementation: `tools/wp-audit-utility/php-engine/` (PHP 8.3,
  nikic/php-parser) + Go orchestrator in `tools/wp-audit-utility/orchestrator/`;
  built and tested in CI (`.github/workflows/python-ci.yml`: Go tests +
  PHPUnit).
- Findings contract: the engine emits `findings.ndjson` records
  (`plugin_slug`, `plugin_version`, `sha256`, `privilege`, `category`,
  `entry{kind,hook,file,line}`, `sink{name,file,line}`, `code_slice`,
  `evidence{taint_sources}`); `cog7_seven/scanner_bridge.py::
  findings_to_candidates` maps them deterministically into the EchoGraph
  candidate envelope (`origin=echograph_adapter`). Malformed findings are
  reported in the `unknown` list, never promoted.
- Gating: only via `PipelineConfig.scanner_enable` or
  `WP_AUDIT_SCANNER_BRIDGE=1`; outputs land in `cog7/`
  (`scanner_findings.ndjson`, `scanner_candidates.jsonl`,
  `obligations.jsonl`, `closure.json`) and never become verified findings
  without an isolated-lab receipt.
- Contract tests: `tests/test_seven_system.py::
  test_scanner_bridge_maps_findings_to_candidate_schema` and
  `tests/test_echograph_recipes.py` (scanner parameters flow into typed
  request recipes).
