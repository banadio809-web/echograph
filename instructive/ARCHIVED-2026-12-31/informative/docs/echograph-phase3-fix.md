# EchoGraph Phase 3 fix: structured echo tokens in agent

The Phase 3 manifest changed echo_tokens from a list of strings
to structured entries with token, parameter, variant, and value.
The agent passed those entries directly to strpos, so every sink
hook threw a TypeError and emitted sink_hook_error instead of a
sink event. Dispatch and coverage were unaffected.

The agent now normalizes both shapes: plain strings pass through,
structured entries contribute their token string. Sink hook
degradation reasons now include exception class and message so
the next hook failure is diagnosable from the summary alone.
