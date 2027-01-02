# Cog 3 framed PHP parser bridge

> **Canonical parser decision:** see [CANONICAL_PARSER.md](CANONICAL_PARSER.md). The bridge is the canonical PHP parser; fallbacks are opt-in and labelled `degraded`.

Cog 3 starts `parse_plugin.php --worker` as a supervised subprocess and sends
only source bytes plus a plugin identity and workspace-relative PHP path. The
worker never receives an absolute plugin path and never includes or executes
plugin code. The request, handshake, response, and receipt schemas are in
`cog3_graph/bridge/` and use protocol version `1.0.0`.

The protocol uses 4-byte big-endian length-prefixed UTF-8 JSON frames, a
16 MiB request cap, a 32 MiB response cap, a 12 MiB per-file source cap, a
64 MiB per-plugin source budget, a 10,000-file cap, and a bounded in-flight
queue. It records a 5-second soft timeout, kills at 10 seconds per file, and
caps total plugin analysis at `min(600, 120 + 2s per 100 PHP files)` seconds.
`E_WORKER_EXITED` is retried once; fatal, timeout, memory, or budget failures
are not retried. Repeated failures quarantine the same source hash across
incremental runs. Workers recycle after 250 requests (single ceiling, shared by the Python
supervisor and the PHP loop) or a 256 MiB reported PHP
heap threshold. Parser errors return `partial`; eligible failures may use the
Python fallback while preserving incomplete bridge coverage.

The supervisor disables PHP startup configuration and dangerous network or
process functions, restricts PHP file access to the bridge package directory,
and applies `prlimit`/`RLIMIT_AS` where available. Host support is reported in
`cgroup_mode`; on platforms with only PHP's internal heap limit, bridge coverage
is marked incomplete. Per-file receipts record source hashes, parser/protocol
versions, attempts, exit status, timings, memory peaks, and redacted stderr.
They are written to
`cog3/php_bridge_receipts.jsonl` with a SHA-256 chain. DuckDB mirroring is
optional (`pip install .[bridge-receipts]`) and never replaces the JSONL chain.

The worker's symbol, hook, constant, and parser support is a bounded subset.
Unresolved aliases, dynamic calls, parse errors, source budgets, and resource
failures must remain visible as incomplete coverage rather than being treated
as clean analysis.