# Phase 5 fix 2: double-escaped LIKE token provenance

Fix 1 recognized the esc_like form eg\_token. The live safe
run still produced zero observations because wpdb::prepare
then applies SQL string escaping to the %s argument, doubling
the backslash esc_like added. The token reaches
wpdb::get_results as eg\\_token with two backslashes, and
probe quotes arrive backslash-escaped.

The ledger now also recognizes like_sql_escaped
(sql_escape(like_escape(token))) and sql_escaped forms,
normalizes them back to the raw token for oracle
classification, and records the transformation. The faithful
safe transport in tests simulates esc_like followed by
mysqli-style escaping, which is what the fixture actually
does. Lesson: simulate the defense stack in order, not each
defense in isolation.
