# EchoGraph Phase 3: tokens, provenance, oracles

Phase 2 proved the agent sees dispatch, sink, and scoped coverage
inside a real WordPress sandbox. Phase 3 gives those observations
provenance.

- Echo tokens bind hypothesis, parameter, and variant. Benign is
  the token alone; quote, comment, boolean, and html variants
  append grammar payloads after the token.
- Manifests now carry echo_tokens for the source parameter.
- The provenance ledger records issuance and sink observation as
  append-only entries, with site scope and transformation.
- SQL oracle states: absent, contained_literal, quote_breakout,
  comment_truncation, boolean_injection, unquoted.
- HTML oracle states: absent, escaped, text_node,
  attribute_context, script_context, tag_breakout.
- Sink summaries classify site scope so core queries through a
  hooked sink are labeled core, not mistaken for plugin evidence.

Next: Phase 4 runner substitutes token values into requests,
executes benign versus probe differentials, and feeds events
through the ledger.
