# Phase 5 fix 1: LIKE-escaped token provenance

The safe SQLi fixture calls wpdb::esc_like before prepare.
esc_like backslash-escapes percent, underscore, and backslash,
so an eg_ token reaches the sink as eg\_... and exact token
matching in the provenance ledger missed every observation:
dispatch observed, sink reached, zero observations, verdict
inconclusive instead of refuted_candidate.

The ledger now recognizes known token transformations
(like_escaped, url_encoded, html_escaped), normalizes the
matched form back to the raw token for oracle classification,
and records the transformation. A defended LIKE sink therefore
produces contained_literal observations with transformation
like_escaped, which is stronger refutation evidence than mere
absence: reach plus control plus a named defense transform.
