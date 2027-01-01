# EchoGraph fixtures (EG-003)

Sandbox only. Never install these on a production or public site.

Three safe/vulnerable pairs. Each pair registers identical hooks
and differs by one variable, so a verdict difference is
attributable to that variable alone. Install one variant at a
time, never both members of a pair together.

- sqli-search: anonymous AJAX search. Concatenated LIKE literal
  versus prepare plus esc_like. Note sanitize_text_field is
  present in both and changes nothing in SQL context.
- xss-stored-bio: subscriber writes bio to user meta with a valid
  nonce in both variants. Unescaped echo versus esc_html on
  output. Writer is subscriber, reader can be administrator.
- authz-notice-option: subscriber updates an option. No guard
  versus capability plus nonce. Read side is escaped in both, so
  the write authorization is the only question.

Obligations: O1 entrypoint reachable by actor, O2 source
controlled, O3 sink reached with provenance, O4 context grammar
or state effect, O5 differential causality, O6 minimized replay.
Safe variants discharge O1 to O3 and refute O4. That is what
refuted means. Unreached is a different state and neither member
of any pair here should ever report it.

index.json is the machine readable expected verdict list.
benchmark_pairs.example.jsonl shows the labeled pair format.
