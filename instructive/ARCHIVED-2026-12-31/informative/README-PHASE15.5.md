# Phase 15.5: custom-cap pricing and wildcard triage

Dominating checks against manage_woocommerce, aipkit_manage_*,
wpaicg_settings, and backwpup_* now price the actor above subscriber
under default configuration. Triage entries may use entrypoint "*"
to label every group in a plugin.

triage.json updates: gpt3 image/ai-forms settings saves are manual
kills (module defaults administrator-only); xagio-seo is manual_live
plugin-wide, conditional on review widget/shortcode placement printing
xagio_nonce to a logged-in subscriber.

Run:
```
py -m unittest tests.test_echograph_phase155 -v
py -m wp_audit_harness.echograph.frontier candidates.jsonl --top 20 --triage triage.json --out frontier.jsonl
```
