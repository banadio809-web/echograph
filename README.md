# WordPress Audit Harness

An offline-first toolkit for defensive static auditing of WordPress plugin source. It runs a staged pipeline that records provenance, routes eligibility, builds a PHP code graph, applies deterministic security gates, triages candidate paths, and exports review artifacts. Findings and disclosure drafts require human verification; the harness does not probe live sites, generate exploit payloads, or submit reports automatically.

## Pipeline

| Stage | Package | Purpose |
| --- | --- | --- |
| Cog 1 | `cog1_intake/` | Safely ingest ZIPs or plugin directories, canonicalize source, filter noise, and record artifact history. |
| Cog 2 | `cog2_eligibility/` | Apply declarative program eligibility and scope policies. |
| Cog 3 | `cog3_graph/` | Index PHP surfaces, hooks, and call relationships into SQLite. |
| Cog 4 | `cog4_gates/` | Run deterministic static checks and record verifiable gate receipts. |
| Cog 5 | `cog5_agent/` | Triage evidence; real mode requires eligibility and dedupe evidence and parks unknowns for review. |
| Cog 6 | `cog6_export/` | Deduplicate and export SARIF/JSONL remediation results and human-reviewed packet drafts. |

`wp_audit_harness/` coordinates the stages and provides batch, storage, and MCP interfaces. `npm_leg/` contains a separate fail-closed npm eligibility check. Policies and schemas live in `policies/` and `schema/`; optional PHP worker and runtime observation lab components live in `php_worker/` and `runtime_lab/`.

## Run a local audit

Requires Python 3.11 or newer. Cog 3's PHP parser bridge needs PHP 8.2+ and Composer. Install both pinned PHP parser packages, then install the Python package and schema validation extra:

```powershell
composer install --no-interaction --prefer-dist --working-dir=cog3_graph/php_bridge
composer install --no-interaction --prefer-dist --working-dir=php_worker
python -m pip install -e ".[schema]"
python -m wp_audit_harness --plugin-dir .\path\to\plugin --out-dir .\out --offline --stop-after cog6
```

To audit a ZIP instead, replace `--plugin-dir` with `--plugin-zip .\path\to\plugin.zip`. Add `--run-echograph` to enable the EchoGraph scanner, or use `--scan-mode full` to enable it together with the other optional engines. The default is offline and uses mock triage; use `--triage-mode real` only with configured evidence/cache inputs. Mock triage is for dry runs and must not be treated as confirmed vulnerability evidence.

Runtime state (audit jobs and immutable graph shards) is stored under `--wpharness-home` (default `./var/wp-audit-harness`). Because completed shards are immutable, use a fresh `--wpharness-home` when deliberately re-running the same plugin after changing scanner code or output, rather than reusing an existing shard directory.

Run tests with:

```powershell
python -m pytest -q
```

## Container workflow

Build the image:

```powershell
docker build -t wp-audit-harness:local .
```

The Compose `audit` service mounts `./plugins` read-only and writes reports to `./out`; it runs offline in mock triage mode. Start it with:

```powershell
docker compose up --pull always audit
```

Set `INSTALL_PHP_WORKER=1` at build time to install the optional Cog 4 PHP worker dependencies. `INSTALL_PSALM=1` and `INSTALL_OPENGREP=1` enable other optional analyzers. Do not bake credentials or other secrets into the image. The optional PostgreSQL profile requires an explicit `POSTGRES_PASSWORD` environment variable.

## Optional components

- **Audit workspace GUI:** `control-panel/` now provides a Temodar-inspired
  sidebar dashboard, real single-plugin and ZIP-folder batch scan builder, live
  Cog 1–6 stream, persistent history, evidence vault, artifact downloads, and
  version diffs. Batch runs isolate each ZIP and write `batch_summary.json`.
  Start it with
  `python -m uvicorn backend.app:app --host 127.0.0.1 --port 8765` from
  `control-panel/`; the original panel remains at `/classic`. See
  `control-panel/README.md` for details.
- **PHP AST worker:** its pinned parser dependency is installed with the setup commands above, or in the image with `INSTALL_PHP_WORKER=1`; enable per run with `--run-php-worker`. Worker findings are candidates only. If the worker subprocess times out, Cog 4 records its status as `completed_partial` and keeps the raw worker status in `coverage_details.php_worker_analysis` instead of hiding the partial coverage; `failed` runs remain incomplete.
- **EchoGraph options-update scanner:** offline static detector for unauthenticated or low-privilege `update_option()` paths reached through plugin hooks (for example `wp_ajax_nopriv_*`). Enable with `--run-echograph`; the `full` scan mode enables it by default. Results are written to `cog4/echograph_candidates.jsonl` and `cog4/echograph_summary.json` and enter the normal Cog 4 gates. Repeated entrypoints to the same sink are collapsed within EchoGraph, and a sink site reported by multiple engines is kept once as an `OPEN` primary with the other engines recorded as `MERGED` corroboration in `merged_duplicates` instead of double-counted.
- **Runtime observation lab:** an explicitly separate, opt-in facility under `runtime_lab/`. It executes selected plugin code in a disposable local Docker environment and is not part of static audits. Follow `runtime_lab/README.md` prerequisites and use only disposable fixtures.
- **MCP server:** run with `python -m wp_audit_harness.mcp_server`; configure allowed local roots before exposing it to an MCP client.
- **Artifacts:** generated local experiment outputs are grouped under `artifacts/`; normal audit output is written to the selected `--out-dir`.

## Review boundaries

Static analysis is evidence, not proof of exploitability or eligibility. Review paths, source context, unresolved coverage, policy decisions, and deduplication status manually. Unknown, stale, or incomplete evidence should remain unresolved rather than being promoted to a positive finding.

For a component map and storage design rationale, see [SYSTEM_OVERVIEW.md](SYSTEM_OVERVIEW.md). Historical plans (S1-S10) and worklogs are archived under [instructive/ARCHIVED-2026-12-31/](instructive/ARCHIVED-2026-12-31/).
