# cog7_seven

Seven-system graph contract, evidence adapters, obligation checks, and lab closure.

- `contract.py` — sealed node/edge contract (principal, resource, code_location,
  version, observation, obligation, verification).
- `adapters.py` — static handler inventory, snapshot diff, corpus fingerprint,
  crawler observations, runtime state.
- `obligations.py` — authorization/confidentiality/state_transition/value_conservation
  candidate obligations; candidate signals stay separate from verified violations.
- `closure.py` — binds isolated-lab receipts to obligations; only CONFIRMED lab
  evidence with an explicit binding becomes verified_violation.
- `scanner_bridge.py` — maps wp-audit-utility `findings.ndjson` into EchoGraph
  candidate schema and obligations.

## Fast scanner pipeline usage

```bash
python -m wp_audit_harness \
  --plugin-zip /path/plugin.zip \
  --out-dir ./out \
  --scanner-bridge \
  --scanner-findings /path/findings.ndjson \
  --scanner-lab-results /path/lab_results.json
```

Or run the Go orchestrator first:

```bash
wp-audit-utility/orchestrator -manifest plugins.jsonl \
  -engine wp-audit-utility/php-engine/bin/analyze.php \
  -out findings.ndjson
```

Artifacts written: `cog7/scanner_candidates.jsonl`, `cog7/obligations.jsonl`,
`cog7/closure.json`.

## Scanner location

The Go orchestrator + PHP (nikic/php-parser) engine now live inside the repo:

```
tools/wp-audit-utility/
  orchestrator/   # Go orchestrator source
  php-engine/     # PHP analyzer + composer vendor
  bin/orchestrator.exe
```

Build: `cd tools/wp-audit-utility/orchestrator && go build -buildvcs=false -o ../bin/orchestrator.exe ./cmd/orchestrator`
