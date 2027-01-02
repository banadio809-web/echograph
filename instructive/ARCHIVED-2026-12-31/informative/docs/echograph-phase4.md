# EchoGraph Phase 4: differential runner

The runner closes the loop Phase 3 proved by hand.

- Request template derived from entrypoint: wp_ajax and
  wp_ajax_nopriv map to admin-ajax with the action parameter,
  admin_post likewise, rest entrypoints map under wp-json.
  Unknown entrypoints require a template override.
- Variants chosen by sink oracle: sql runs benign, quote,
  comment, boolean; html runs benign, html.
- Each request slices new agent events by file offset, issues
  tokens into the provenance ledger, and records plugin-scope
  observations with oracle states.
- Obligation evidence: O1 dispatch observed, O2 benign token at
  plugin sink, O3 sink provenance, O4 probe breakout state,
  O5 benign contained versus probe breakout. O6 minimized
  replay remains pending Phase 5.
- Verdict confirmed_candidate requires O1 to O5 supported.
  Benign control without grammar effect is refuted_candidate.
  Anything else is inconclusive, never silently upgraded.
- Safety governor rejects non-sandbox base URLs before any
  request is sent.

CLI: echograph run hypotheses.json --slug <slug>
--events runtime_lab/echograph/data/events.jsonl
--ledger runtime_lab/echograph/data/ledger.jsonl
--out run.json
