# S3 — Make G3T/G10 earn their keep

## Goal
The advanced proof planes (taint-map trie G3T, escaping-state, guard prover, G10 SSRF) must actually produce kills on the production path — with concatenation-aware proofs, not regexes — and every engine toggle must be in the Cog4 cache fingerprint so flipping a flag invalidates cached decisions.

## Current state (verified)
- Fingerprint partially fixed: quick win added ssrf_gate_enabled to _fingerprint_components (cog4_gates/pipeline.py:96; _ssrf_gate_on helper). Already present: guard_prover_enabled, taint_map_enabled, escaping_state_enabled, source hashes for pipeline/gates/ledger/scanners/guard_prover tree.
- Still absent — every other flag-gated module: privilege_crossing (privilege_crossing.py:32), mass_assignment_key_control, sql_query_context_solver, sanitizer_context_value_domain, type_juggling_oracle, template_engine, artifact_ledger, ecosystem_feed, nonce_exposure_graph, duckdb_layer (+motherduck/parquet), active_learning_triage_slice, plus cog3-side flags that feed cog4 inputs. Flipping any of these today serves stale cached kills/opens.
- G10 default-off: WP_AUDIT_SSRF_GATE=1 gates the kill (gates.py:2086,2092); evidence-only without it. Hash fixed by quick win; default-off remains a policy choice — keep, but make it loud (below).
- Regex proofs, not trie proofs: pipeline.py:850-930 attaches taint_map_proof / escaping_state_proof before evaluate_all_gates using local regexes (_OPT_SINK_RE, _REQ_RE, _CALL_RE at :872-874) over snippet text: option-sink key/value taint by regex, escaping only when wp_unslash|stripslashes appears in the window, credit via detect_wp_unslash_preservation / detect_key_injection with masks 0x400/0xFFFF. The real TaintMap trie (taint_map.py:130, depth-8, budget collapse) is not what runs.
- G3T kill rule (gates.py:669-712): kills on combined taint+escaping proofs, provenance-checked (cog4_taint_map / cog4_escaping_state). Sound shape; starved inputs.
- Escaping credit: _CALL_RE already matches sanitize_*, but credit only flows inside the unslash-window branch. value_domain.py:36-58 maps sanitizers to contexts (sanitize_text_field -> html_body etc.) and escaping_state.py:200-221 has mask logic — not wired as general per-variable credit. Guard-prover credit exists for dominating guards (gates.py:713,1034,1249) but not for sanitize_* flows.
- Flags are default-on opt-outs for taint_map / escaping_state / guard_prover (feature_enabled defaults '1') — good; the rest are opt-in.

## Plan
### 1. Fingerprint completeness (do first — pure safety)
- Add a _feature_flag_components() helper in cog4_gates/pipeline.py enumerating every cog4 (and cog3-input) feature_enabled() via the registry in wp_audit_harness/scan_modes.py KNOWN_ENV_FLAGS — do not hand-list again; the registry guard test already enforces completeness.
- Stamp each as '<flag>_enabled': '1'/'0' next to the existing four. Guard with a test: toggle each flag, assert fingerprint changes (extend tests/test_cog4_cache.py:14 pattern per flag).
- Bump fingerprint schema version comment so old caches invalidate once.

### 2. Drain regex proofs into the trie TaintMap (prod path)
- Replace pipeline.py:866-924 regex attachment with a builder that walks Cog3 graph facts (_attach_graph_facts already ran at :782) into a real TaintMap, then queries per-candidate sink-arg masks.
- Keep regex path only as fallback when graph facts unavailable, labelled provenance cog4_taint_map_regex_fallback — G3T must not kill on fallback provenance (tighten gates.py:632/655 provenance check to an allowlist).
- Persist proofs to metadata_json as today (:923-929) so kills stay receipted/replayable; keep never-break-the-kill-path try/except but count fallback attachments in cog4_summary.

### 3. Escaping credit for sanitize_* via guard/value-domain prover
- Generalise escaping-state attach: for each candidate, compute per-variable escaping state from escaping_state.py masks without requiring an unslash window; grant credit when guard prover proves domination OR value_domain.sanitizer_context covers the sink context (sql_value/html_body/...). sanitize_* gets context-specific credit only — never blanket (sanitize_text_field is not SQL-safe; keep gates.py:1658 warning as a test).
- esc_sql/absint/intval keep today's credit; add tests that sanitize_text_field -> SQL sink does not kill, esc_sql -> SQL does, sanitize_file_name -> path sink does.

### 4. G10 honesty
- Keep default-off; add cog4_summary field ssrf_gate: on|off(evidence-only) so a run cannot silently look SSRF-gated. Fingerprint already covers it.
- Ensure run_ssrf kill path is the only consumer of analyze_ssrf_sink verdict 'killed' with a safe reason (gates.py:2086).

## Files
cog4_gates/{pipeline,gates,taint_map,escaping_state,value_domain,ssrf_gate}.py, guard_prover/, scan_modes.py (registry cross-check).

## Tests
tests/test_cog4_cache.py (fingerprint per flag), tests/test_policy_plane_g3t.py (existing), new: trie-proof kill on concatenated taint, regex-fallback does not kill, sanitize context matrix above, G10 off => evidence-only + summary stamp.

## Acceptance
Fingerprint changes for every registered flag; G3T kills cite trie proofs with cog4_taint_map provenance on graph-backed runs; no kill on regex fallback; cog4_summary reports ssrf_gate state.
