# Phase 6: cross-request stored differential

Stored classes split proof across requests. The stored runner
logs in as the hypothesis actor (sandbox seed user), harvests
the form nonce from the reader page, writes benign and html
variants through the writer entrypoint, then reads the reader
page per variant.

Echo attribution: the agent emits the whole output buffer, so
an echo observation counts only with a storage_read for the
hypothesis chain in the reader request and a token-bearing
storage_write in the writer request.

Safe rendering records transformation html_escaped with oracle
text_node. Vulnerable rendering records raw with tag_breakout.
O6 stored replay remains pending.
