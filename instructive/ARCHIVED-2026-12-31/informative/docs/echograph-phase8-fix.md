# EchoGraph Phase 8 fix: installs enrichment

The scope gate needs active installs; the fetcher state does not
record them. This resolves slugs and queries WordPress.org
plugin_information, with a 7-day cache.

## Run against the fetched corpus

From the repo root, with the plugins folder one level up:

    py -m wp_audit_harness.echograph.installs --state ..\plugins\.fetch_recent_plugins_state.json --out installs.json

Alternatives: --dir ..\plugins, --candidates candidates.jsonl,
--slugs akismet,jetpack. Themes: --kind theme.

Outputs: installs.json ({slug: active_installs}, scope CLI
shape), installs_detail.json (version, last_updated, rating),
installs_cache.json. Summary prints requested, enriched,
at_or_above_min, below_min, missing_or_closed, errors,
from_cache.

Closed or removed plugins are missing_or_closed, never zero.
That distinction matters: a recently closed plugin with a High
Threat bug is a different conversation than a 300-install one.

## Then scope

    py -m wp_audit_harness.echograph.scope candidates.jsonl --installs installs.json --out scoped.json

## Apply

Merge zip into repo root, then:

    py -m unittest discover -s tests -p "test_echograph_*.py" -v

Expect 156 tests (147 + 9). No patcher, no container change.
