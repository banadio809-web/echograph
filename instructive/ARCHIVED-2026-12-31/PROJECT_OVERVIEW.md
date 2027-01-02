# Project Overview

**Snapshot date:** 2026-12-28

## Purpose

`wp-audit-harness` is a defensive, offline-first source-code auditing toolkit for WordPress plugins. Its Cogs 1–6 pipeline produces reviewable analysis artifacts and disclosure packet drafts; Cog 7, EchoSpider, and the newer `wp_audit_harness.echograph` package provide separate research, local-lab, and evidence workflows.

The intended workflow is source review, static analysis, evidence-backed triage, and human review. The Cogs pipeline does not probe live sites or submit vulnerability reports automatically. The separate EchoGraph runner is constrained to generate bounded test variants for explicitly allowlisted local sandboxes; its output still requires human verification. See [README.md](README.md) for the full usage guide and CLI options.

## Pipeline at a glance

| Stage | Package | Current role |
| --- | --- | --- |
| Cog 1 | `cog1_intake/` | Safely extracts and canonicalizes plugin input, filters common vendor/test noise, and records intake history. |
| Cog 2 | `cog2_eligibility/` | Applies policy-based program eligibility and scope routing. |
| Cog 3 | `cog3_graph/` | Builds a SQLite code graph and indexes source/AST surfaces; includes WordPress stubs and an optional PHP parser bridge. |
| Cog 4 | `cog4_gates/` | Runs deterministic static checks and receipt-backed gates, with a verifiable hash chain. |
| Cog 5 | `cog5_agent/` | Performs constrained, disproof-first triage; mock mode is the default, while real mode requires cache-backed deduplication and fails closed on unknowns. |
| Cog 6 | `cog6_export/` | Deduplicates findings and writes SARIF/JSONL remediation outputs and human-reviewed packet drafts. |
| Cog 7 | `cog7_seven/` | Builds the seven-theme graph, joins static candidates to EchoSpider observations, and binds separately supplied lab results to obligations. Closure does not itself produce proof. |

The main entry point is `python -m wp_audit_harness`. A run accepts either a local plugin ZIP or extracted plugin directory and writes stage artifacts plus `pipeline_summary.json` to the chosen output directory. Processing can be stopped after a selected stage.

## Other included components

- `wp_audit_harness/` contains the top-level orchestrator, batch driver, and MCP server entry point.
- `wp_audit_harness/echograph/` contains a separate local-sandbox hypothesis workflow: corpus acquisition, scope/prior ranking, candidate compilation, differential evidence, replay, receipts, and labeled-dataset evaluation. Its verification and corpus coverage remain intentionally limited; see [SYSTEM_OVERVIEW.md](SYSTEM_OVERVIEW.md).
- `npm_leg/` is a separate fail-closed eligibility gate for npm package candidates against the project’s Patchstack scope policy. Unknown eligibility facts are not treated as a pass.
- `policies/` and `schema/` hold policy and validation inputs used by the harness.
- `tests/` contains tests for individual cogs, policy regressions, real triage, batch behavior, and related workflows.
- `Dockerfile` and `docker-compose.yml` provide a container setup; the audit and MCP services disable network access and mount plugin input read-only. Optional Psalm and Opengrep installation is configurable.
- `fix_gates.py` and `mcp_config.example.json` are repository-level utility and configuration example files. Generated local experiment outputs are grouped under `artifacts/`.

## Runtime and checks

- Requires Python 3.11 or newer; the core package declares no required runtime dependencies.
- Optional integrations include `jsonschema`, the PHP parser bridge, and external static-analysis tools such as Psalm and Opengrep.
- Run the test suite with:

  ```text
  python -m pytest -q
  ```

- Passing tests do not constitute a security certification; static-analysis results still require human review.

## Review and operating boundaries

- Prefer offline runs for reproducibility and to avoid external lookups. External bridges and cache-backed deduplication are opt-in.
- In real triage mode, missing, stale, or invalid deduplication data is treated as unknown; unresolved cases are held for review rather than promoted as confirmed findings.
- Static candidates and EchoSpider exposure labels are leads/corroboration, not proof. The local EchoGraph runner is constrained to allowlisted sandbox hosts, and its limited per-class evidence is not a substitute for human verification.
- Exported reports and packet drafts require human validation. Packet readiness remains gated on lab confirmation and completion of human-supplied fields; the harness does not auto-submit them.
- Static-analysis output is evidence for auditors, not by itself proof that a vulnerability is exploitable or a finding is eligible for disclosure.

## Where to go next

- Start with [README.md](README.md) for installation, command examples, optional components, and container workflows.
- Run the unit and integration test suite using the command above when validating a checkout.
- Review the applicable policy files before evaluating a plugin or preparing any disclosure draft.