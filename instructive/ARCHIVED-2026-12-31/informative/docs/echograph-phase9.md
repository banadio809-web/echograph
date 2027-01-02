# EchoGraph Phase 9: scope-filtered corpus

First enrichment: 105 fetched, 9 at or above 1,000 installs,
96 below. Recently updated skews tiny, so filter at scan time
instead of after download.

## Run

Dry run first, scanning the updated list without downloading:

    py -m wp_audit_harness.echograph.corpus --out-dir ..\..\plugins --known installs.json --limit 50 --dry-run

Then for real, merging new slugs into installs.json:

    py -m wp_audit_harness.echograph.corpus --out-dir ..\..\plugins --known installs.json --installs installs.json --limit 50

Pages query_plugins browse=updated at 100 per page, skips known
slugs and sub-threshold installs, downloads slug.version.zip
for the rest, writes scope_corpus.json manifest with SHA-256.
--browse popular is available if updated runs dry; popular
plugins are more scrutinized, so updated stays the default
during the slow-down.

Summary fields: pages_scanned, plugins_scanned, below_min,
skipped_known, selected, downloaded, installs_at_or_above_min.
The ratio below_min / plugins_scanned is the yield signal: if
50 selected needs more than 20 pages, raise --max-pages.

## Apply

Merge zip into repo root, then:

    py -m unittest discover -s tests -p "test_echograph_*.py" -v

Expect 163 tests (156 + 7).
