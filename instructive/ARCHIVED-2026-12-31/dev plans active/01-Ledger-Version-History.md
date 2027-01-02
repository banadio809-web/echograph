# 01 — Artifact Ledger & Version-History Engine
**Priority:** P0 · **Effort:** 3–5 weeks MVP · **Depends on:** nothing · **Blocks:** 02, 04, 06

## Problem
Intake skips a plugin when the expected ZIP filename exists. It does not persistently compare slug, version, `last_updated`, and SHA-256 across runs, and each run overwrites the manifest. A same-version re-upload is silently `skipped_existing`; prior intake history is lost. Filename is being used as identity.

## Goals
- Immutable, content-addressed storage (CAS) for ZIPs, extracted files, graph fragments, evidence bundles, tool outputs.
- Append-only intake ledger: every observation recorded, never overwritten.
- Version history per slug reconstructed from WordPress.org SVN tags/trunk + API metadata.
- Previous-version diff as a first-class input to analysis (changed-code prioritization).
- Deduplication: identical vendored files across hundreds of plugins stored once.

## Non-goals
- Replacing the scanner/gates. This plan only changes identity, storage, and history.
- Mirroring all of SVN history for every plugin on day 1 (lazy/backfill instead).

## Architecture
```text
WP.org API / SVN ──> Intake worker ──> hash ZIP ──> CAS (blobs by sha256)
                        │                              │
                        ├─> Ledger (append-only)       ├─> Extractor ──> file blobs + manifest
                        └─> Diff engine <── prev version manifest
                                  │
                                  └─> changed files/functions/entrypoints event
```

### CAS layout
```text
cas/sha256/ab/cd/<full-hash>          # blob, write-once, chmod read-only
cas/manifests/<artifact-hash>.json    # {slug, version, files:[{path, sha256, size, mode}]}
```
Local filesystem first; interface (`put/get/exists` by hash) must allow S3-compatible backend later without caller changes.

### Ledger schema (SQLite/Postgres, append-only)
```sql
intake_events(event_id UUID PK, ts, slug, observed_version, last_updated,
  source_url, zip_sha256, zip_size, disposition,  -- new|unchanged|same_version_reupload|version_bump|metadata_only
  prev_zip_sha256, run_id, schema_version)
artifacts(zip_sha256 PK, slug, version, first_seen_ts, manifest_hash, file_count, total_bytes)
plugin_versions(slug, version, zip_sha256, released_ts, svn_tag, svn_rev, PRIMARY KEY(slug, version, zip_sha256))
files(sha256 PK, size, mime, first_seen_ts)
artifact_files(zip_sha256, path, file_sha256, PRIMARY KEY(zip_sha256, path))
```
Note `plugin_versions` PK includes hash: same version, different bytes = two rows, flagged, never merged.

## Intake decision logic (replaces filename check)
| Observation vs ledger | Disposition | Action |
|---|---|---|
| slug unseen | `new` | store, extract, full analysis |
| version + hash identical | `unchanged` | log event only |
| version same, hash differs | `same_version_reupload` | store as new artifact, diff vs prior, **priority re-analysis**, alert |
| version newer | `version_bump` | store, diff vs previous version, changed-code-first analysis |
| metadata changed, hash same | `metadata_only` | log event, update metadata snapshot |

## Phases
### Phase 0 — Stop the bleeding (2–3 days)
- [ ] Persist manifest per run (`manifests/<run_id>.json`), never overwrite.
- [ ] Record slug/version/last_updated/sha256 in a JSONL ledger even before CAS exists.
- [ ] Change skip condition to hash comparison; log `same_version_reupload` explicitly.
- **Accept:** re-running intake twice produces two ledger entries and zero data loss; a tampered same-version ZIP is detected in a test.

### Phase 1 — CAS + extractor (1–2 weeks)
- [ ] `cas put/get/exists`, atomic write (tmp + rename), hash verify on read.
- [ ] Safe extraction: zip-slip, symlink, absolute path, decompression-bomb limits (count, total size, ratio).
- [ ] Per-artifact manifest JSON; file-level dedup metrics.
- [ ] Migrate existing ZIPs: hash, ingest, backfill ledger with `source=backfill`.
- **Accept:** ingesting same ZIP twice adds 0 bytes; 100 plugins sharing a vendored lib store it once; corrupted blob fails verification loudly.

### Phase 2 — Version history (1–2 weeks)
- [ ] WP.org API poller (version, last_updated, download link) with conditional requests + rate-limit respect.
- [ ] SVN tag listing per slug (`svn ls tags/`), map tag→version, record revision; trunk tracked separately, never treated as a release.
- [ ] Backfill strategy: latest + previous version for all slugs first; deeper history on demand / for labeled plugins (feeds Plan 06).
- [ ] Diff engine: file added/removed/modified; function-level diff via AST hash per function (reuse parser from Plan 02 spike if available, else token-normalized hash).
- **Accept:** for a known patched plugin, diff shows exactly the security-relevant file/function change between vulnerable and patched tags.

### Phase 3 — Consumers (1 week)
- [ ] Emit `artifact.ingested`, `artifact.reuploaded`, `version.diff_ready` events (envelope from index).
- [ ] Incremental analysis hook: unchanged file hashes reuse prior graph fragments/verdicts.
- [ ] CLI: `ledger show <slug>`, `ledger diff <slug> <v1> <v2>`, `cas verify`.
- **Accept:** re-audit of unchanged version completes from cache; changed-code queue lists new entry points/sinks first.

## Testing
- Fixtures: same-version re-upload, version bump with renamed files, zip-slip payload, symlink entry, huge-ratio bomb, duplicate vendored tree.
- Property test: ledger is append-only (no UPDATE/DELETE path in code; DB permissions enforce).
- Replay test: rebuild all derived state from ledger + CAS alone.

## Metrics
Dedup ratio, re-upload detections, intake latency, % analysis served from cache, diff precision (changed functions vs manual check on 20 plugins).

## Risks
- **SVN scale/rate limits:** cache tag listings, backfill lazily, respect WP.org guidance.
- **Storage growth:** CAS dedup + compression of blobs; retention policy for graph fragments (regenerable) vs ZIPs (keep).
- **Hash collisions:** negligible with SHA-256; still store size alongside.

## Open decisions
SQLite vs Postgres (start SQLite, schema portable); local CAS vs object storage threshold; how deep to backfill history by default.
