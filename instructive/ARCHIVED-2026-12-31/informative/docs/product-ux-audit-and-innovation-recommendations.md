# Product UX, Application Layering, and Innovation Review

**Review date:** 2026-12-23  
**Scope:** Repository-level review of the WordPress plugin audit harness, its user-facing workflows, and current product guidance.  
**Deliverable type:** Findings and recommendations; this is not a usability study, security certification, or claim that proposed features have been implemented.

## Executive assessment

The harness has a stronger analysis and trust foundation than its first-use experience currently communicates. It already combines intake, eligibility, code-graph construction, deterministic gates, constrained triage, deduplication, remediation exports, reproducible run manifests, and guarded disclosure workflow. The largest product opportunity is to make those layers feel like one understandable auditor journey instead of a collection of commands, JSON files, databases, phase notes, and optional integrations.

**Recommendation:** Make an evidence-first **Audit Passport** the central user experience. For every run, it should explain what was inspected, what was not inspected, what the tool observed, why a finding is worth attention, what remains uncertain, and the safest next action. Build this as a presentation/read-model layer over the existing run manifest, SARIF/remediation exports, and workflow state—not as a second analysis engine or a new source of truth.

The product should reward *review quality and completeness*, not raw finding counts or autonomous activity. Keep policy eligibility, technical severity, confidence, reachability, deduplication, lab verification, and human approval as separate dimensions. Static or AI-assisted evidence can guide the reviewer; it must not silently become proof, scope approval, or submission authority.

## What is already in place

| Layer | Evidence in this repository | Product value to preserve |
| --- | --- | --- |
| Analysis pipeline | `PROJECT_OVERVIEW.md`; `wp_audit_harness/pipeline.py` | Six stages provide a meaningful end-to-end progression from plugin intake to export. |
| Run provenance | `wp_audit_harness/stage_api.py`; `wp_audit_harness/pipeline.py` | Versioned run manifests, stage status, coverage, warnings, artifact hashes, and receipt-chain information support replay and auditability. |
| Constrained inspection | `wp_audit_harness/stage_api.py`; `wp_audit_harness/mcp_server.py` | A run can be inspected without re-executing a stage; text artifacts are paged and bounded. MCP exposes stage execution, run inspection, and artifact reading. |
| Finding context and action | `cog6_export/sarif_export.py` | SARIF and remediation JSONL include code locations/snippets, missing controls, auth context, rationale, defensive suggestions, and dedupe metadata. |
| Human-control boundaries | `cog6_export/workflow.py`; `cog6_export/__main__.py`; `PROJECT_OVERVIEW.md` | State transitions and circuit breakers exist; packets are drafts and the documented pipeline does not auto-submit. |
| Batch/portfolio signals | `wp_audit_harness/batch.py`; `wp_audit_harness/registry.py`; `wp_audit_harness/dashboard_export.py` | Checkpoints, resume, version-diff support, queue data, and stale-aware snapshots can underpin a review queue. The dashboard component currently exports JSON; it is not itself an interactive dashboard. |
| Safe defaults | `wp_audit_harness/__main__.py`; `wp_audit_harness/mcp_server.py` | Mock triage is the CLI default and MCP audits explicitly run offline. The main CLI's actual offline default conflicts with its help text; see the finding below. |

These are real product differentiators. The next step should surface and connect them, not replace them with a flashy front end that obscures the evidence.

## Audit findings

### P1 — The canonical entry point does not orient a new user

The root `README.md` currently reads as a Phase 15.6.1 registration-gates implementation note: its lead explains one narrow analysis behavior and its “Apply” section asks users to copy tests. `PROJECT_OVERVIEW.md` provides a better architectural summary, but it does not replace a clear first-run guide. The repository therefore presents a phase artifact as the product’s front door.

**User impact:** A new auditor may not know which command represents a normal audit, which options are safe defaults, what outputs matter, or whether “no findings” means “safe” or “incomplete.” This is a trust and adoption issue, not merely a documentation polish issue.

**Recommendation:** Rework the root README into a task-oriented guide: purpose and boundaries; one short local ZIP/directory example; what `mock` and `real` triage mean; how to read completed versus incomplete runs; a compact artifact map; and links to phase/implementation notes as advanced material. Keep phase notes, but do not use them as the main product narrative.

### Resolved — Main CLI now defaults to offline operation

**Status:** Fixed after this review. The main CLI now defaults `offline=True`, retains `--offline`, and exposes mutually exclusive `--online` as the explicit opt-in for network-backed lookups. Regression tests cover the default, compatibility flag, and online opt-in.

`PipelineConfig.offline` defaults to `True`, and MCP audit entry points explicitly set `offline=True`. Before the fix, `wp_audit_harness/__main__.py` defined `--offline` with `action="store_true"` and passed `bool(args.offline)` into `PipelineConfig`; when the user omitted the flag, that explicitly passed `False`. The help string called offline mode the “recommended default.” With `offline=False`, Cog 6 connector code could make network requests (for example, the Wordfence feed connector performs an HTTP fetch), so a normal CLI invocation could do external lookups when it reached deduplication.

**Historical user impact:** Before the fix, users could reasonably believe that the main command was offline by default while it might perform network lookups. That undermined the offline-first/privacy expectation and made run behavior less predictable.

**Original recommendation (implemented):** Align implementation and help; keep offline-by-default with `--online` as the explicit opt-in and add regression coverage. Recording the effective mode and connector activity in the run summary remains a follow-up improvement. MCP's offline-only contract remains unchanged.

### P1 — Powerful evidence is split across separate artifacts and components

The run contract, `pipeline_summary.json`, stage artifacts, SARIF, remediation JSONL, `dedupe_summary.json`, a SQLite workflow database, batch outputs, and `dashboard.json` each expose part of the story. `dashboard_export.py` deliberately labels its result a snapshot, tracks source age, and reports missing data honestly; these are good semantics, but users still have to assemble the review context themselves.

**User impact:** Reviewers can spend more effort locating and reconciling evidence than deciding what it means. A pipeline status, an eligibility decision, a candidate finding, and a disclosure state can be mistakenly read as one verdict if the interface does not make their differences explicit.

**Recommendation:** Add one per-run summary/read model that links existing artifacts by run and finding IDs. Present a short summary first and preserve drill-down to the original evidence. Every displayed claim should point to its source artifact, code location, policy/cache version, or receipt when one exists.

### P1 — The workflow model is richer than the visible reviewer flow

`cog6_export/workflow.py` defines `SURVIVOR`, `DEDUPE_CLEAR`, `LOCAL_LAB_VERIFIED`, `PACKET_READY`, `HUMAN_APPROVED`, and manual-submission states, along with hold states and transition history. The normal `cog6_export/__main__.py` path registers findings and records dedupe outcomes, then writes SARIF/remediation outputs and packet drafts; the parser does not expose reviewer actions for the later approval states. Packet builders are called with `local_lab_verified=False`.

**User impact:** The code models a careful sign-off lifecycle, but an auditor cannot infer from the normal command flow how to record a lab check, a human disposition, or a reasoned rejection. This leaves an important safety feature latent and risks treating “draft exists” as “ready to submit.”

**Recommendation:** Expose explicit, validated review actions (CLI first, or a local UI) that write to the existing state/history model. Require a decision reason where appropriate; show actor and timestamp; make the state transition and unmet prerequisites visible; and keep manual submission separate from packet generation. Do not label a candidate “confirmed” merely because it survived static gates or dedupe.

### P2 — Finding quality is present in data, but the reviewer needs a single explanation

`cog6_export/sarif_export.py` exports meaningful context including source code snippets, auth context, reachability rationale, missing controls, typed gate evidence, and remediation suggestions. Elsewhere, the project computes priority using vulnerability class, actor role, install count, and optional CVSS. These are useful inputs, but they answer different questions.

**Recommendation:** On each finding, show a compact “why this is here” explanation: the observed source/path/sink or missing control; the relevant authorization context; the evidence and counter-evidence; the rule/gate and source lines; and why it is prioritized. Present independent fields for:

- **Technical severity/impact** — estimated consequence if real.
- **Confidence/evidence strength** — how directly the repository evidence supports the claim.
- **Reachability/actor** — who can reach the relevant code, as currently inferred.
- **Program eligibility** — whether a selected policy appears to accept this class/actor/version.
- **Dedupe state** — clear, match, or unknown, with connector freshness/gaps.
- **Validation state** — static candidate, lab checked, or human confirmed.
- **Priority** — a queue-order suggestion with its inputs visible, not a substitute for any of the above.

Avoid a single opaque “AI risk score.” Missing or stale data must be shown as unknown, never as zero or “safe.”

### P2 — Feedback and repeat audits can become a learning loop, but should be explicit

The workflow database supports actor/note history, the registry supports version comparisons, and the dashboard export can count an optional annotations sidecar. These pieces suggest a useful review loop, but they are not yet presented as one durable, reviewer-facing decision history.

**Recommendation:** Define a stable review-decision record tied to `finding_id`, `run_id`, plugin version/archive hash, and evidence references. Use a short controlled disposition list (for example: confirmed, needs lab validation, not a finding, duplicate, out of scope, accepted risk) plus a required/optional rationale. Re-scan comparisons should show what is new, resolved, changed, or unchanged and preserve the original evidence. Treat reviewer feedback as local, privacy-conscious data; do not silently transmit source or decisions to a model/service.

### P2 — The product has no evident dedicated visual review interface

The repository surfaces inspected here are primarily Python CLI/MCP components and machine-readable exports; searches for common front-end assets (`.html`, `.js`, `.css`, `.tsx`, `.jsx`) did not surface a dedicated web interface. This is scoped to the repository review and does not rule out an external wrapper.

**Recommendation:** Do not start with a networked multi-user SaaS dashboard. First improve the CLI summary and create a local, read-only review surface over the run contract. A generated static report or a loopback-only UI can fit the offline-first promise. If rendering untrusted plugin snippets in HTML, escape them as text, use a restrictive content security policy, and never execute or serve analyzed plugin files.

## Proposed experience: the Audit Passport

The differentiating idea is a **proof-carrying finding and run summary**—a human-readable passport that binds conclusions to evidence and uncertainty. It should be a progressive-disclosure experience, usable in CLI text and a local review view, with the same underlying data.

1. **Start / intake:** Identify the plugin slug/version and source hash; show the input accepted, the offline/network setting, policy date, and optional analyzers. Provide a recommended safe command and explain what optional integrations change.
2. **Run timeline:** Show each Cog’s state, duration, coverage, artifacts, and warnings. Separate “not configured,” “skipped,” “incomplete,” “failed,” and “completed with zero findings.” Surface stale/missing caches and partial analysis before the finding list.
3. **Review inbox:** Sort with transparent priority; filter by actor, class, program eligibility, evidence strength, dedupe state, and review state. Group duplicates without hiding their individual locations or histories.
4. **Finding proof card:** Show code location and excerpt, source-to-sink/reachability explanation where available, relevant guard evidence, rule/gate receipts, policy rationale, counter-evidence or known limitation, and links to original artifacts. Clearly label generated remediation as a suggestion requiring code review.
5. **Decision / next action:** Offer context-sensitive actions such as inspect source, refresh a stale cache, request lab verification, record a reasoned disposition, or prepare a disclosure draft. Explain why an action is available or blocked. Require an explicit human action for confirmation and approval.
6. **Run and version comparison:** Reuse the registry and content hashes to show finding deltas across plugin versions. This makes maintenance and regression work more valuable than a one-time scan and avoids presenting repeated findings as new discoveries.
7. **Export / hand-off:** Provide SARIF for code-host integrations, remediation JSONL for automation, and a concise human packet draft. Show packet completeness and verification state; never imply that generated output has been submitted.

### Application layering that supports this experience

Keep the existing six Cogs as the analysis/domain pipeline. Add a thin presentation layer over versioned contracts rather than coupling UI decisions to analyzer internals:

`Cogs and receipts → versioned run/finding read model → CLI, MCP, local review UI, and exports`

The read model should normalize references without discarding source-specific evidence. Review decisions should be stored separately from analyzer findings and be append-only or history-preserving. Views should call the same validated actions; no front end should implement its own eligibility, dedupe, or approval logic. Keep the system operable from files and CLI when the UI is absent.

## Incentives and “smart” behavior

Good security UX should make careful review easier, not reward more findings. Use a completion checklist for quality gates—scope checked, coverage understood, evidence opened, unknowns resolved or acknowledged, lab verification recorded when needed, and final disposition explained. Offer progress and helpful nudges, not points or leaderboards.

Useful opt-in assistance can summarize a finding or draft remediation, but each statement should cite the exact run artifact/line/evidence supporting it. Show which statements are deterministic, model-generated, or human-entered. Preserve the original finding, expose uncertainty, and never let a model decide scope, exploitability, reportability, or submission. This directly reduces automation bias while still using AI to lower review effort.

## Delivery order

### Phase 1 — Fix orientation and first-run confidence

- Make `README.md` the canonical product quickstart and move phase-specific content behind clearly labeled links.
- Add one copy/paste example and an artifact guide explaining completed/incomplete/unknown states and safe defaults.
- ✅ Align the main CLI's effective offline default with its help text and offline-first positioning; `--online` explicitly opts into network-backed lookups.
- Ensure the CLI’s final summary foregrounds run ID, plugin/version, stages completed, finding count, unknowns, and the single best next step.

### Phase 2 — Join the existing evidence

- Build the Audit Passport read model from `run_manifest.json`, `pipeline_summary.json`, SARIF/remediation JSONL, dedupe summary, and workflow history.
- Include provenance, coverage, cache age, and missing/optional analyzer states.
- Add tests for versioned artifact compatibility and for not converting missing/unknown evidence into a pass.

### Phase 3 — Make review actions real and auditable

- Expose state transitions and reviewer dispositions through validated commands or a local UI.
- Require a human reason for dismissals/overrides and retain actor, timestamp, run hash, and previous state.
- Add status-driven next steps and packet-readiness checks without automated submission.

### Phase 4 — Add local visual and portfolio workflows

- Prototype a local-only, read-only review view with keyboard-friendly triage and accessible status labels.
- Add version-delta views using existing registry/hash capabilities.
- Consider team collaboration only after privacy, storage, and permission needs are defined; it is not required for the first useful product experience.

## Success measures to validate with auditors

These are proposed targets, not measured baselines:

- A first-time user can find the safe end-to-end command and understand the output directory in under five minutes.
- Every displayed finding distinguishes technical severity, evidence strength, program eligibility, dedupe, and validation status; unknowns remain visible.
- Every incomplete run tells the user what was skipped, what failed, what coverage is missing, and what action would resolve it.
- In a small usability study, reviewers can answer “why was this flagged?”, “what evidence supports it?”, and “what is not yet verified?” in under one minute per finding.
- Every human review decision is traceable to an actor, reason, timestamp, run, and plugin version/hash.
- A normal CLI run makes no network requests; any external lookup requires explicit opt-in and is visible in the run record.
- The UX adds zero live-target probing and zero automatic report submission.

Measure false-positive disposition and review effort, but do not optimize only for low finding counts: that can reward missed coverage. Pair precision-oriented measures with coverage, unresolved-unknown rate, and reviewer confidence.

## External product guidance consulted

Research performed 2026-12-23 against official documentation and OWASP guidance:

- [GitHub: Code scanning alerts](https://docs.github.com/en/code-security/concepts/code-scanning/code-scanning-alerts) — alert context includes the code location, severity, and details that help explain the problem.
- [GitHub: Resolving code scanning alerts](https://docs.github.com/code-security/how-tos/manage-security-alerts/manage-code-scanning-alerts/resolving-code-scanning-alerts) — resolution and dismissal are explicit alert-management actions rather than an implicit scanner verdict.
- [Semgrep: Triage and remediate findings](https://semgrep.dev/docs/semgrep-code/triage-remediation) — triage is represented as an explicit finding lifecycle, including ignore/reopen actions.
- [Semgrep: Finding details page](https://semgrep.dev/docs/semgrep-appsec-platform/details-page) — details and activity history provide a model for keeping evidence and review context together.
- [OWASP WSTG: Human-AI Collaborative Testing](https://owasp.github.io/www-project-web-security-testing-guide/latest/3-The_OWASP_Testing_Framework/2-Human-AI_Collaborative_Testing) — AI can accelerate candidate generation, triage, and report normalization, while humans retain scope, methodology, validation, context, and reporting accountability; the guide also warns about false positives, over-trust, and opaque reasoning.

These are reference patterns, not proof that any one commercial workflow should be copied wholesale. The recommended adaptation is to preserve this project’s offline, source-evidence, and fail-closed strengths while making each reviewer decision easier to understand and reproduce.

## Review limitations

This document is based on repository and documentation inspection plus the cited web research. No application was run, no usability tests or user interviews were conducted, and no security certification is implied. Recommendations are product proposals; this change adds this review document only and does not implement the proposed UX.