# EchoGraph + EchoSpider System Overview

Updated: 2026-12-31 (working snapshot; absorbs the former PROJECT_OVERVIEW.md - component map below)

## Component map

| Stage | Package | Role |
| --- | --- | --- |
| Cog 1 | `cog1_intake/` | Safely extracts/canonicalizes plugin input, filters vendor/test noise, records intake history. |
| Cog 2 | `cog2_eligibility/` | Policy-based program eligibility and scope routing. |
| Cog 3 | `cog3_graph/` | SQLite code graph + source/AST surface indexing; WordPress stubs, optional PHP parser bridge. |
| Cog 4 | `cog4_gates/` | Deterministic static checks and receipt-backed gates (verifiable hash chain). |
| Cog 5 | `cog5_agent/` | Constrained disproof-first triage; mock is pattern-only, real mode fails closed on unknowns. |
| Cog 6 | `cog6_export/` | Deduplication, SARIF/JSONL remediation output, human-reviewed packet drafts. Canonical scope verdict at packaging is `cog6_export/scope_engine/gate.py:evaluate_scope`. |
| Cog 7 | `cog7_seven/` | Seven-theme graph, EchoSpider event joins, binding of separately supplied lab results. Closure is not proof. |

Main entry point: `python -m wp_audit_harness` (plugin ZIP or directory -> stage artifacts + `pipeline_summary.json`). Other pieces: `wp_audit_harness/` (orchestrator, batch driver, MCP server), `wp_audit_harness/echograph/` (separate allowlisted-sandbox hypothesis workflow), `npm_leg/` (fail-closed npm eligibility gate), `policies/` + `schema/` (policy/validation inputs), `runtime_lab/` (opt-in disposable Docker execution door). Requires Python 3.11+; run tests with `python -m pytest -q`. Passing tests are not a security certification; static output requires human review.

## 1. Purpose

This document describes the current system assembled around **EchoGraph**:

- a defensive WordPress plugin auditing pipeline (Cogs 1–6),
- a fast static scanner (Go orchestrator + PHP AST engine),
- the Cog 7 seven-system graph/obligation/closure layer,
- and **EchoSpider**, a local lab exposure service that activates plugins,
  crawls them per role, and emits event-level exposure observations.

The goal is an auditable path from **candidate** to evidence-backed decision.
Static findings and EchoSpider exposure labels are leads or corroboration, not
proof. Two distinct local-lab paths exist: Cog 7 closure binds separately
produced lab results to obligations, while `wp_audit_harness.echograph` runs a
limited differential workflow against explicitly allowlisted sandbox hosts.
Neither path automatically submits reports.

## 2. System map

```text
                    ┌─────────────────────────────────────────┐
                    │            EchoGraph core               │
                    │ Cogs 1–6: intake -> eligibility ->      │
                    │ graph -> gates -> triage -> export       │
                    └─────────────────────────────────────────┘
                                       ▲
                                       │ candidates / evidence
┌──────────────────────────┐           │
│ Fast static scanner      │ findings.ndjson
│ Go + PHP AST             ├───────────┤
└──────────────────────────┘           │
                                       ▼
┌─────────────────────────────────────────────────────────────┐
│ Cog 7 (`cog7_seven/`)                                      │
│ graph / obligations / scanner bridge / resumable batches    │
│ EchoSpider event joins / closure binding                   │
└─────────────────────────────────────────────────────────────┘
                         ▲                   ▲
                         │ exposure events   │ lab result + binding
                         │                   │
┌────────────────────────┴───┐   ┌───────────┴─────────────────┐
│ EchoSpider (`tools/`)       │   │ Local EchoGraph workflow    │
│ Go daemon + browser workers │   │ `wp_audit_harness/echograph`│
│ WordPress introspection     │   │ scope -> compile -> sandbox │
└────────────────────────────┘   │ -> differential -> replay   │
                                 │ -> receipts / evaluation    │
                                 └─────────────────────────────┘
```

## 3. EchoGraph core (existing)

The original harness is a local, defensive, offline-first auditing pipeline:

| Stage | Package | Role |
|---|---|---|
| Cog 1 | `cog1_intake/` | Safe extraction, canonicalization, noise filtering, manifest |
| Cog 2 | `cog2_eligibility/` | Policy eligibility and scope routing |
| Cog 3 | `cog3_graph/` | SQLite code graph, symbols, call/data-flow edges, entry points |
| Cog 4 | `cog4_gates/` | Deterministic gates, receipt chain, Wave detectors |
| Cog 5 | `cog5_agent/` | Disproof-first triage loop, survivors |
| Cog 6 | `cog6_export/` | Dedupe, SARIF/JSONL remediation, packet drafts |

Key properties: deterministic receipts, feature flags default-off, no live-site
probing, no auto-submission.

Wave 3 detector modules (Plan 07/11/15/16/17) and evidence merge live in
`cog5_agent/`, `cog4_gates/`, `wp_audit_harness/evidence_merge.py`, and
`wp_audit_harness/variant_miner.py`.

### Decision, proof, and learning components

`wp_audit_harness/echograph/` is a separate local-lab workflow, not an automatic
extension of the EchoSpider batch. Its relevant modules are:

| Concern | Current component and guarantee | Boundary / missing capability |
|---|---|---|
| Corpus intake | `corpus.py` reads WordPress.org metadata, applies an install floor, records normalized plugin/version metadata and archive SHA-256, and can persist fetch history in the lifecycle store. With `--refresh-known`, known slugs are re-fetched so source hashes can be compared. | A changed version/hash stales linked candidate occurrences and queues a durable scan work item, but a worker does not yet dispatch that queue automatically. Automatic refresh of every previously known slug, introduced/fixed version ranges, SVN trunk/tag diffing, and 632/648 manifest reconciliation remain open. |
| Program eligibility | Cog 2 loads versioned Wordfence, Patchstack standard/mVDP, and own-program policy inputs; stale or invalid mVDP cache data fails closed. `routing_matrix()` exposes the active policy snapshot, and `revalidate_report_routing()` compares the stored decision, current decision, source hash, and policy version. | Cog 2 remains authoritative and distinct from EchoGraph research scope. Revalidation requires the caller to supply current hashes and never marks a report ready; human review and evidence remain separate gates. |
| Research scope and ranking | `scope.py` applies its configured time window, install threshold, actor floor, sink categories, and heuristic score. `priors.py` adds an auditable expected-value-per-effort model with payout band, scope/install band, probability, duplicate/rejection risk, effort, pending-slot capacity, and explicit unknowns. | Payout/outcome/capacity inputs are supplied, not guessed. A confidence proxy or detector reliability without held-out calibration provenance is labeled uncalibrated; missing essentials yield no expected-value score, and ranking never changes Cog 2 eligibility. |
| Candidate identity | `models.py` emits stable plugin, content-addressed source-version, occurrence, root-cause, obligation, evidence, and report identities. `LifecycleStore` persists source lineage, candidate occurrences, status events, and idempotent scan work; occurrence identity is source-version-specific. | `root_cause_id` is an exact-context identity, not semantic cross-plugin deduplication. The queue can ingest advisory, patched-changelog, submitted, rejected, shared-component, and clone records and propose explainable links; there is not yet a live advisory feed or automatic human merge. |
| Patch / clone variants | `variant_miner.py` is a feature-flagged foundation that emits sibling-handler and clone candidates from supplied records. | No end-to-end patch-diff extraction, similarity store/threshold, variant search loop, or automatic return to the review queue is wired. |
| Source triage | `triage.py` extracts handler registration, nearby source, and nonce-minting context for a candidate. `evidence_merge.py` assembles detector evidence and preserves unknowns. | Extraction is partial and heuristic; it is not a complete PHP/WordPress semantic model or a verdict. |
| Local proof | `recipes.py` carries typed request/parameter/nonce/seed/effect/control/cleanup context from scanner bridge and triage into compiled hypotheses. `state.py` supports five actor/nonce attempts with actual state read-back, per-attempt snapshot restoration, a separate guarded no-effect control, bounded response/event/request budgets, and replay receipts; `StateSnapshotAdapter` verifies live state by read-back and enforces a sandbox URL allowlist. | Snapshot/state readers and writers are provider-supplied; the standalone `--state` CLI has no concrete WordPress database adapter and stays inconclusive. `state-hash.php` is a hash utility, not restore. Other class-specific provers, full role/configuration matrices, and broader seed objects remain incomplete. |
| Evidence and persistence | `store.py` retains the initial per-plugin tables and adds versioned lifecycle and review-queue schemas through `003_review_queue.sql`. JSONL candidate ingestion, receipt import, corpus source lineage, policy decisions, duplicate signals, ranking inputs, operator actions, root-cause links, and per-plugin report selection are queryable. | Most existing producers are not yet wired through it and there is no program-outcome feed. Receipt hashes do not by themselves establish exploitability. |
| Evaluation | `wp_audit_harness/evaluation.py` audits labeled benchmark records, supports plugin/clone-grouped splits, and calculates precision/recall, false-positive, coverage, and triage-time metrics by class/rule. | Evaluation is not yet a continuously fed outcome loop. Submission, duplicate, rejection, acceptance, payout, and revalidation labels are not joined to the queue, and scores are not calibrated from those outcomes. |
| Report lifecycle | `python -m wp_audit_harness.echograph queue` provides group, assign, snooze, reject, promote, and per-plugin report-selection actions with reasons and actors. | These are review-queue states only; pending/embargo/patch/retest outcomes and complete packet lifecycle remain unimplemented. Cog 6 export still requires human-reviewed fields and evidence. |

The layers use different vocabularies and must not be conflated:

- A **static candidate** is a source-derived hypothesis.
- An **EchoSpider label/joiner** corroborates observed surface/reachability; the fixture's subscriber-visible nonce does not prove authorization failure because its handler checks `manage_options`.
- `confirmed_candidate` from the local differential runner means its limited O1–O5 checks were supported; minimized replay adds O6 for supported workflows. It is still bounded to that lab/configuration and is not a general reportability or program-eligibility decision.
- Cog 7 `closure.py` is a **binder**, not the prover: only a separately supplied `CONFIRMED` isolated-lab result with a matching explicit binding can promote an obligation to `verified_violation`.
- Cog 2 eligibility, lab evidence, human verification, and packet readiness are separate gates; none substitutes for another.

## 4. Fast static scanner (Go + PHP)

Location: `tools/wp-audit-utility/`

- **Go orchestrator** (`orchestrator/`, binary at `bin/orchestrator.exe`):
  corpus manifest intake, pre-filter by entry surface/install band, worker
  pool, timeout/restart, NDJSON + SARIF + summary output.
- **PHP AST engine** (`php-engine/`, nikic/php-parser + composer vendor):
  entry-point indexer (AJAX, admin_post, REST, shortcodes, blocks),
  guard dominance analyzer, typed taint tracker, rule engine.
- Findings are ranked by CVSS then installs/confidence.

Finding fields include: `plugin_slug`, `plugin_version`, `privilege`, `entry`
(`kind`, `hook`, `file`, `line`), `sink`, `guard_analysis`
(`caps_dominating`, `nonce_dominating`, `traps`, `missing`), `call_graph`,
`code_slice`, `evidence`, `routing`.

Build:

```bash
cd tools/wp-audit-utility/orchestrator
go build -buildvcs=false -o ../bin/orchestrator.exe ./cmd/orchestrator
```

## 5. Cog 7 seven-system layer

`cog7_seven/` implements the graph and obligation layer for the seven research
themes (rendered exposure, update/diff, clone correlation, read-side IDOR,
browser/JS surface, business-logic state machines, feature/config state).

### Contract (`contract.py`)
Deterministic sealed nodes (`principal`, `resource`, `code_location`, `version`,
`runtime_state`, `observation`, `obligation`, `verification`) and edges
(`observes`, `exposes`, `guards`, `authorizes`, `changes`, `shares_component`,
`verified_by`, `refuted_by`). Every record carries a SHA-256 receipt.

### Adapters (`adapters.py`)
Static handler inventory, snapshot diff, corpus fingerprint, crawler
observations, runtime state. Preserves source/timestamp/confidence; fail-closed.

### Obligations (`obligations.py`)
`authorization`, `confidentiality`, `state_transition`, `value_conservation`.
Adapter outputs are always `candidate_signal`; only closure with an isolated-lab
receipt can produce `verified_violation`.

### Closure (`closure.py`)
Binds CONFIRMED isolated-lab results to obligations using explicit
`lab_id -> obligation_id` bindings and subject fingerprint matching.

### Scanner bridge (`scanner_bridge.py`)
Maps scanner findings (`findings.ndjson`) into the EchoGraph candidate schema:
- normalizes entrypoint kinds,
- maps guard analysis to `guards_observed`,
- builds `static_path` from call graph,
- builds candidate authorization obligations and lab bindings,
- fixes empty `taint_sources`, validates schema-conformant output.

### Candidate pipeline (`candidate_pipeline.py`)
Resumable batch over `findings.ndjson`:
- groups findings by plugin (`slug@version`),
- maps to candidates + obligations,
- appends `candidates.jsonl` / `obligations.jsonl`,
- maintains `bookmark.json` with processed plugin keys.

### EchoSpider event ingestion (`echospider.py`)
Validates EchoSpider events, computes state fingerprints, labels exposure
(`subscriber_visible_nonce_on_admin_action`), summarizes events.

### EchoSpider streamline (`echospider_pipeline.py`)
`activate -> explore -> validate -> label -> static join -> obligations -> claim graph`.
CLI: `python -m cog7_seven.echospider_pipeline`.

### Fast HTTP probe (`http_probe.py`)
No-browser probe: activates plugin via the Go daemon, logs in as subscriber over
HTTP, fetches pages, extracts candidate-matching forms/nonces, labels and joins,
writes `joiners.jsonl` and bookmark. This is the current large-scale runner.

### Playwright batch (`batch.py`)
Full-browser resumable batch over scanner findings (slower; deep JS coverage).
Note: batch activation requires snapshot/restore callbacks the batch runner
does not yet supply, so batch runs fail closed with `blocked_setup`.

## 6. EchoSpider stack

Location: `tools/echospider/`

### Go daemon (`daemon/`, built `bin/echospider.exe`)
- `activate` — Docker cp + WP-CLI install/activate (`--force`, activation fallback)
- `introspect` — calls PHP introspection endpoint and emits surface events
- `explore` — runs introspection + concurrent role workers (each worker killed
  at its crawl budget + grace timeout)

### TypeScript + Playwright worker (`workers/src/worker.ts`)
- per-role Chrome context, login, page extraction (`state.observed`, `action.discovered`, `nonce.observed`, `endpoint.called`, `exploration.completed`)
- streams events incrementally to JSONL
- no form interaction: interactive canaries were removed (they required a
  per-attempt reset provider that does not exist); the worker only observes

### PHP introspection mu-plugin (`php/echospider-introspection.php`)
Local-lab REST endpoint (`/?rest_route=/echospider/v1/introspect`) returning
registered AJAX priv/nopriv actions, REST routes, shortcodes, blocks, cron,
roles/caps, localized scripts.

### Fixture (`fixtures/echospider-fixture/`)
Subscriber-visible nonce form posting to an admin AJAX handler that also checks
`manage_options`. Used to validate exposure labeling and joins.

### Contracts
`contracts/event.schema.json` and `contracts/labels.json`.

## 7. Lab environment

Docker Compose WordPress lab (existing): WordPress 6.8.3, MariaDB.
Containers: `eglab-wordpress-1`, `eglab-db-1`. WP-CLI installed in container.

Accounts JSON (`echospider_accounts.json`) maps roles to credentials:
administrator + subscriber. Baseline active plugin: WooCommerce.

## 8. End-to-end dataflow

```text
Existing scanner / Cog 7 / EchoSpider path:
scanner findings.ndjson
  -> cog7_seven.candidate_pipeline / scanner_bridge
  -> candidates.jsonl + obligations.jsonl + bookmark
  -> EchoSpider activate / introspect / crawl / fast probe
  -> event labels + static joins (candidate signals only)
  -> cog7_seven.closure, if a separately produced CONFIRMED lab result
     and explicit lab_id -> obligation_id binding are supplied

Newer local EchoGraph path:
WordPress.org metadata -> corpus selection / ZIP + SHA-256 manifest
  -> local candidate adapter or existing scanner output
  -> Cog 2 program eligibility (routing) + EchoGraph research scope
  -> compiler (hypotheses, obligations, within-run canonical merge, priors)
  -> triage context -> allowlisted local sandbox -> differential evidence
  -> provenance / receipts -> minimized replay where supported
  -> human review / Cog 6 packet draft
  -> labeled benchmark evaluation (currently not an automatic feedback loop)
```

These are related but not fully unified pipelines: EchoSpider joiners are not
automatically local-runner confirmations, and a candidate is not made a finding
by entering either dataflow. Join key in the Cog 7/EchoSpider path: normalized
handler identity (`wp_ajax_<action>`, REST route / action / callback names). A
joiner record contains:
`plugin_slug`, `plugin_version`, `label`, `role`, `handler`, `ajax_action`,
`static_candidate_id`, `static_candidate_count`, `signal_level: candidate`,
`label_record` (sealed).

## 9. Bookmarks and resumability

| Runner | Bookmark |
|---|---|
| Scanner corpus | `EchoGraph Testing/go_scan/progress.json` |
| Candidate pipeline | `EchoGraph Testing/cog7_candidate_pipeline/bookmark.json` |
| EchoSpider fast probe | `EchoGraph Testing/echospider_fast/bookmark.json` |
| EchoSpider Playwright batch | `EchoGraph Testing/echospider_batch/bookmark.json` |
| Corpus fetcher | known slugs / `installs.json` plus `scope_corpus.json` manifest |
| Lifecycle store | `echograph-lifecycle.sqlite3` under the corpus output directory by default; override with `--lifecycle-db` |

The scanner and Cog 7 bookmarks store processed keys and counters; they remain
resumability markers, not content-addressed invalidation. The corpus lifecycle
store now tracks plugin/source-version identities and can stale occurrences and
queue changed-source work when a plugin is re-acquired. `--refresh-known` is
needed to bypass a slug-only external known list and re-fetch those archives;
the durable work queue is not yet connected to a scanner dispatcher.

## 10. Current corpus status snapshot

Historical working snapshot recorded 2026-12-28; the numbers below are run
counters, not current live state or adjudicated findings.

- Go scanner: **1,170 / 3,156 plugins done** (batch 54), **9,040 findings**,
  16 errors, 1 skipped; still running in background.
- Candidate pipeline: **632 plugins**, **8,527 findings processed**,
  **4,818 candidates** (about **56.5%** conversion), **4,818 obligations**,
  0 errors. This is candidate volume, not verified report yield.
- EchoSpider fast probe: **32 / 648 plugins processed** (about **4.9%**),
  1 error, 0 non-fixture joiners at that snapshot. The 632 and 648 denominators
  are not reconciled by a shared corpus manifest; do not assume they identify
  the same plugin set.
- Fixture validation: 1 label, 1 joiner, Playwright streamline produced 1,379
  events, 1 label, 1 join, 1 obligation.
- Test suite: latest full implementation run **895 passed, 3 skipped**,
  **69 subtests passed**. These are software regressions, not detection-quality
  precision/recall metrics.

Candidate mix (4,818): Broken Access Control 2,266; Reflected XSS 866; SQLi 306;
SSRF 192; Stored XSS 189; Auth Bypass 134; Path Traversal 128; RCE 121; PHP
Object Injection 117; Open Redirect 103; Arbitrary File Write 97; Deletion 96;
CSRF 85; LFI 74; Upload 44.

Dominant missing guards: `manage_options` (3,346), `nonce` (3,049),
`edit_others_posts` (362). These are static observations; a missing nonce is not
an authorization failure, and a surfaced nonce is not proof of an exploitable
state change.

## 11. Commands quick reference

Build Go tools:
```bash
# scanner orchestrator
cd tools/wp-audit-utility/orchestrator
go build -buildvcs=false -o ../bin/orchestrator.exe ./cmd/orchestrator

# echospider daemon
cd tools/echospider/daemon
go build -buildvcs=false -o ../bin/echospider.exe .

# TS worker
cd tools/echospider/workers && npm install && npm run build
```

Scan corpus:
```bash
python "C:/Users/ACER/Desktop/EchoGraph Testing/run_go_scan.py"
```

Candidate pipeline:
```bash
python -m cog7_seven.candidate_pipeline \
  --findings "C:/Users/ACER/Desktop/EchoGraph Testing/go_scan/findings.ndjson" \
  --out "C:/Users/ACER/Desktop/EchoGraph Testing/cog7_candidate_pipeline"
```

Fast EchoSpider probe:
```bash
python -m cog7_seven.http_probe \
  --findings "C:/Users/ACER/Desktop/EchoGraph Testing/go_scan/findings.ndjson" \
  --plugins-dir "C:/Users/ACER/Desktop/EchoGraph Testing/plugins" \
  --out "C:/Users/ACER/Desktop/EchoGraph Testing/echospider_fast" \
  --accounts "C:/Users/ACER/Desktop/EchoGraph Testing/echospider_accounts.json" \
  --daemon "C:/Users/ACER/Desktop/EchoGraph/tools/echospider/bin/echospider.exe"
```

Baseline-aware EchoSpider batch (uses separate plugin-free and target labs;
interactive form canaries remain opt-in):
```bash
python -m cog7_seven.echospider_pipeline \
  --plugin fixture-plugin --version 1.0.0 \
  --baseline-url http://127.0.0.1:8090 --base-url http://127.0.0.1:8091 \
  --roles anonymous,subscriber,contributor,author,editor,customer,shop_manager,administrator \
  --accounts echospider_accounts.json --daemon tools/echospider/bin/echospider.exe \
  --worker tools/echospider/workers/dist/worker.js --out echospider_out
```

Single-plugin EchoGraph CLI with scanner bridge and EchoSpider:
```bash
python -m wp_audit_harness --plugin-zip plugin.zip --out-dir out \
  --scanner-bridge --scanner-findings findings.ndjson \
  --echospider --echospider-accounts accounts.json \
  --echospider-daemon tools/echospider/bin/echospider.exe \
  --echospider-worker tools/echospider/workers/dist/worker.js
```

Tests:
```bash
OPENBLAS_NUM_THREADS=1 python -m pytest -q -p no:cacheprovider
```

Lifecycle review queue (ranking inputs are optional; unknown values remain
explicit and no score is treated as eligibility or proof):
```bash
python -m wp_audit_harness.echograph queue list \
  --db out/echograph-lifecycle.sqlite3 --policy-version CURRENT_POLICY_VERSION
python -m wp_audit_harness.echograph queue match-catalog \
  --db out/echograph-lifecycle.sqlite3 --file known-issues.json
python -m wp_audit_harness.echograph queue propose-groups \
  --db out/echograph-lifecycle.sqlite3
python -m wp_audit_harness.echograph queue assign --db out/echograph-lifecycle.sqlite3 \
  --root-cause RC_ID --assignee reviewer --reason "prove the lead"
python -m wp_audit_harness.echograph queue select-plugin \
  --db out/echograph-lifecycle.sqlite3 --root-cause RC_ID \
  --plugin-slug plugin-slug --selection selected --reason "best supported version"
python -m wp_audit_harness.echograph queue review-link \
  --db out/echograph-lifecycle.sqlite3 --link-id LINK_ID \
  --selection accepted --reason "same component trace"
```

The actor/state runner is callable with explicit snapshot, restore, read-back,
and guarded negative-control providers. The EchoSpider pipeline requires
snapshot/restore callbacks before plugin activation. Interactive form canaries
remain disabled until per-attempt rollback is implemented. No concrete
WordPress database provider is bundled yet; CLI activation requests fail closed
until a local provider is configured through the Python API.

`queue list` returns occurrence-level items and a separate `groups` view built
from exact root-cause identities and proposed/accepted correlation links. The
group view includes all linked occurrences even when `--limit` truncates the
item list; it never silently merges the underlying identities.

`match-catalog` accepts a JSON array with `signal_type`, `external_ref`, and
exact fields such as `plugin_slug`, `affected_versions`, `handler`,
`source_path`, `sink_kind`, `root_cause_fingerprint`, `shared_component_id`,
or `clone_group_id`. A match is an unreviewed signal with its match basis; it
does not declare a duplicate or merge candidates. `queue list --ranking-inputs`
accepts JSON keyed by occurrence ID with payout, calibrated detector, duplicate
and rejection probabilities, estimated proof/package minutes, and current
pending-slot/capacity values; each probability and estimate should carry its
source. A calibration is marked calibrated only with a reference and
`calibration_split: "held_out"`.
Accepting a correlation link keeps the component root causes separate; it is
not a merge, finding confirmation, or report submission.

## 12. Known limitations / gaps

- **P0 — Queue quality:** the review queue, reasoned actions, expected-value inputs, duplicate-signal catalog matcher, reviewable/adjudicable root-cause links, and per-plugin report selection now exist. Remaining: populate trustworthy payout/calibration/effort inputs, connect current advisory and outcome feeds, and improve cross-plugin component/fork/clone fingerprints.
- **P0 — Scope policy:** Cog 2 exposes the active policy matrix and report-time source/policy revalidation; keep it authoritative and versioned. The current evaluator chooses a single route by precedence; explicit cross-program `both` adjudication and a richer interactive policy browser are not implemented. Do not copy policy assumptions into EchoGraph's separate research-scope gate.
- **P0 — Proof semantics:** typed recipes and a read-back/cleanup/negative-control state prover now exist for programmatic local runs. Add a concrete allowlisted WordPress snapshot/restore provider to the CLI, receipts bound to the provider and all controls, and further class-specific evidence; preserve the distinction between exposure, supported obligations, verified violations, and report readiness. This is still not a universal prover.
- **P1 — Corpus lifecycle:** automatic discovery/refresh and scanner dispatch are still missing; retain the new stable identity, hash-change invalidation, and queued-work behavior while adding fixed/introduced ranges, 632/648 manifest reconciliation, report-time source revalidation, and SVN trunk/tag diffing.
- **P1 — EchoSpider coverage:** separate baseline crawling/diff, customer/shop-manager/custom-role contracts, introspection-derived GET REST routes, a bounded same-origin link frontier, JavaScript nonce-source observations, fail-closed missing-account taxonomy, and snapshot/restore callback gates around activation now exist. Remaining: provide disposable accounts for all roles, explore settings/setup unlock states, seed broader private objects, and bundle a WordPress database provider for per-plugin snapshot/reset/rollback; interactive canaries remain disabled until per-attempt restoration exists, and baseline comparison is required before labels are emitted.
- **P1 — Static semantics and class coverage:** expand WordPress entrypoint, hook/registration, permission mapping, nonce-as-CSRF, sanitizer context, SQL placeholder, shared-code, second-order, and cross-request models; connect the source-evidence thesaurus to rules, obligations, labels, and candidate contracts. Treat heuristic dominance as uncertain evidence, not proof.
- **P1 — Variant and feedback loop:** connect patch/clone mining to evidence merge and queue ingestion; capture human labels and submission outcomes (duplicate/rejection/acceptance/payout/time), then evaluate precision, recall, and effort by rule/class/guard/entry/actor on held-out confirmed and refuted cases. Current benchmark helpers do not ingest bounty outcomes automatically.
- **P2 — Report operations and contracts:** initial IDs/migrations and queue actions exist, including per-plugin report selection. Add complete cross-layer query, outcomes, packet completeness validation, and pending/embargo/patch/retest tracking; keep packet drafting human-reviewed and never auto-submit.
- The HTTP fast probe (`http_probe.py`) discovers logged-in admin pages and
same-site frontend pages, still without a browser. The browser worker now explores bounded same-origin links and introspected GET REST routes; it does not yet unlock configuration/setup states or reset the plugin database after opt-in canary interactions.
- No DOM XSS / `postMessage` / general JavaScript taint oracle; read-side IDOR, business-logic state machines, and feature/config exploration are partial or adapter-only.
- EchoSpider role coverage depends on the accounts map; missing credentials are recorded as `blocked_setup` and never relabeled anonymous. Baseline labs should include WordPress plus WooCommerce; the standalone CLI has no bundled database rollback provider. The newer sandbox has seeded administrator/editor/author/contributor/subscriber accounts and limited posts/options, narrower than the full role/object matrix.
- Joiners only appear when a candidate action is actually rendered/observed; otherwise candidates remain unresolved. The fixture's nonce exposure label is not an authorization proof.
- Scanner and corpus slug/version identities now normalize known slugs and preserve dotted-slug versions when matched against the corpus; unmatched archive filenames remain explicitly ambiguous rather than being split on the final dot. Cross-manifest identity reconciliation is still outstanding.
