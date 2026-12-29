# echograph-go — Parallel Plugin Scanner Prototype

## What It Does

Reads WordPress plugin zips, hashes dedupes identical files by SHA-256, scans PHP for functions/hooks/sinks/guards/nonces, and emits compact JSON summaries with full arrays for Python parity checking.

## Usage

```bash
./echograph-go.exe --zips-dir "./plugins" --limit 100 --out results.json --concurrency 4
```

## Output Schema

Each plugin in `plugins_summary`:
- **functions**: Full array of unique function names found via regex
- **hooks**: Array of hook names (add_action/add_filter targets)
- **sinks**: Array of SinkEvent objects: {function, sink, offset, guard_mask, source_mask}
- **nonces**: Array of nonce action mint names
- **entrypoints**: All hook+rest entrypoint identifiers
- **candidates**: Collapsed count of unique (function|sink|guard_mask) triples
- Timing metrics per stage (read_ms, hash_ms, scan_ms)

## Performance

| Workers | 20 zips (19.6 MB) | Speedup |
|---|---|---|
| 1 | 21.5s | baseline |
| 4 | 11.9s | 1.8x |
| 8 | 13.4s | diminishing returns |

Parallelism uses per-worker local caches that batch-merge into global cache, eliminating mutex contention during file scanning.

## Design Decisions

- Go reads zips → hashes files → analyzes content → writes result to indexed slot → merges at end
- No serialization bottleneck: only emits final summaries + surviving candidates back to Python
- Hash cache shared across workers prevents re-analysis of identical files (across versions/plugins)
- Function/hook/sink detection via compiled regexes on comment-stripped text
- Candidates = collapsed unique (function|sink|guard_mask) combinations
- Guard masks computed by matching against enclosing function body brace range
- Source mask set when $_POST/$_GET/$_REQUEST appears within ±500 chars of sink call

## Known Limitations

1. **Nonces array** contains some code fragments from multi-line regex groups — use only short action names (last entries), not fragments
2. **Large plugins** (>5MB PHP total): Go may find fewer functions than Python due to stripComments edge cases with heredocs/nowdocs
3. **Worker=4 optimal** at current scale; higher concurrency adds overhead for small zip sets
4. Not yet porting complete sink list from Python definitions — currently covers update_option family

## Next Steps for Parity Matching

1. Generate sink/guard/source/thesaurus tables from Python → embed in Go binary
2. Expand Go's sinkRe to cover all Python sink families (file model, SQL context, etc.)
3. Add capability-strength checks to Go's early pruning
4. Compare candidate-set parity normalized by file hash + function + sink offset

## Files

- `main.go` — Single-file scanner (~400 lines)
- `go.mod` — Module definition
- `echograph-go.exe` — Compiled Windows binary
