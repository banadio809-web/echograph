# EchoSpider (Phase 0–2 slice)

Stack: **Go daemon** + **TypeScript/Playwright browser workers** + **PHP mu-plugin
introspection** + **Python/EchoGraph ingestion**.

```
tools/echospider/
  contracts/event.schema.json      # idempotent event contract
  contracts/labels.json            # label taxonomy
  php/echospider-introspection.php # WP mu-plugin: registered surface REST endpoint
  fixtures/echospider-fixture/     # subscriber-visible nonce on admin action
  daemon/ (Go)                     # echospider introspect | explore
  workers/ (TS + Playwright)       # per-role browser crawl -> JSONL events
  bin/echospider[.exe]           # built daemon (gitignored; build below)
```

EchoGraph ingestion lives at `cog7_seven/echospider.py`:
- validates events against the contract
- computes/verifies state fingerprints (parity with the TS worker)
- labels exposure: `subscriber_visible_nonce_on_admin_action`
- produces sealed, candidate-only label records (closure still required for proof)

## Run

Deploy mu-plugin + fixture into the lab WordPress container, then:

```bash
echospider explore \
  --base-url http://localhost:8089 \
  --plugin echospider-fixture --version 1.0.0 \
  --roles anonymous,subscriber,administrator \
  --accounts accounts.json \
  --worker workers/dist/worker.js \
  --out events.jsonl --outdir out --path / --budget-ms 60000
```

Python ingestion:

```python
from cog7_seven.echospider import load_events, validate_events, label_events
events = load_events("events.jsonl")
assert validate_events(events)["valid"]
labels = label_events(events, plugin_slug="echospider-fixture")
# -> subscriber_visible_nonce_on_admin_action @ wp_ajax_echospider_admin_action
```

## Verified on fixture (local lab)

- introspection endpoint returns registered AJAX/REST/shortcodes/blocks/cron/roles
- explorer ran anonymous/subscriber/administrator concurrently
- subscriber observed `echospider_admin_action` + nonce; labeler produced the
  candidate exposure label; TS/Python state fingerprint parity matched.

Remaining phases: interaction explorer, claim-graph join, proof handoff, UI,
seed packs, scale hardening.

## Streamline pipeline (Cog 7)

```bash
python -m cog7_seven.echospider_pipeline \
  --base-url http://localhost:8089 \
  --plugin echospider-fixture --version 1.0.0 \
  --accounts accounts.json \
  --daemon tools/echospider/bin/echospider  # omit to auto-resolve (WP_AUDIT_ECHOSPIDER_BIN > PATH > bin/)
  --worker tools/echospider/workers/dist/worker.js \
  --out echospider_out \
  --plugin-zip /path/plugin.zip \
  --findings findings.ndjson
```

Pipeline chain:
1. optional `echospider activate` (Go lab manager -> WP-CLI)
2. `echospider explore` (introspection + concurrent role workers, streaming events)
3. Python validation + `label_events`
4. join labels with scanner candidates (`--findings`) by handler/action
5. obligations (candidate signals) + sealed claim graph + summary artifacts

Artifacts: `events.jsonl`, `labels.jsonl`, `joined_candidates.jsonl`,
`obligations.jsonl`, `claim_graph.json`, `summary.json`.

### System map

```
static Go+PHP scanner --findings.ndjson--> cog7_seven.scanner_bridge
                                                  |
EchoSpider Go daemon -> events.jsonl -> cog7_seven.echospider.label_events
                                                  |
                                          echospider_pipeline join
                                                  |
                                     candidate obligations + claim graph
                                                  |
                                cog7_seven.closure (isolated-lab proof)
```
