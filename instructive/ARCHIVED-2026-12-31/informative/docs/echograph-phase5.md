# EchoGraph Phase 5: minimized replay and refutation

O6: replay chooses the shortest probe variant that already
broke out, replays benign control plus that probe fresh, then
greedily trims suffix characters after the token while the live
sink observation stays in a breakout state. The token is never
trimmed. The bundle carries exact parameters and curl commands
for the local sandbox. O6 supported plus prior O1 to O5
supported upgrades the verdict to confirmed.

Refutation: the SQL oracle now treats an escaped quote after
the token, doubled or backslash, as contained_literal instead
of quote_breakout. That is what wpdb prepare produces in the
safe fixture. O5 is discharged either by benign contained
versus probe breakout, or by benign contained and all probes
contained under actor control. Benign control with no grammar
effect remains refuted_candidate.

Safe run: docker-compose.safe.yml mounts the safe fixture
alongside the vulnerable one. Deactivate vulnerable, activate
safe, regenerate the manifest for eg-fixture-sqli-safe, clear
events and ledger, run the differential for the safe slug.
Never activate both members of the pair.
