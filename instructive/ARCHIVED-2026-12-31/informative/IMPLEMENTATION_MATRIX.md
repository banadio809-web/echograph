# Improvement Log Implementation Matrix (Items 1–110)

**Date:** 2026-12-22  
**Summary:** IMPLEMENTED: **44**, ALREADY_PRESENT: **46**, WIRED_OPTIONAL: **3**, EXTERNAL_DEFERRED: **17**

| # | Status | Location / Notes |
| ---: | --- | --- |
| 1 | `IMPLEMENTED` | Dockerfile pinned to vimeo/psalm:^7.0; cog4_gates/log_rules.py:generate_psalm7_wp_stubs() |
| 2 | `EXTERNAL_DEFERRED` | Requires local enshrined/wp-taint PHP runtime benchmark |
| 3 | `ALREADY_PRESENT` | cog4_gates/rules/wp_ast_rules.yaml + opengrep_runner.py |
| 4 | `ALREADY_PRESENT` | wp_audit_harness/evaluation.py (plugin-grouped splits) |
| 5 | `ALREADY_PRESENT` | cog4_gates/gates.py G0-G9 Wordfence/Patchstack priority gates |
| 6 | `ALREADY_PRESENT` | cog3_graph/cpg_analyzer.py + cog4_gates/semantic_evidence.py |
| 7 | `ALREADY_PRESENT` | cog4_gates/gates.py dominance-aware _condition_dominates_sink() |
| 8 | `ALREADY_PRESENT` | cog4_gates/semantic_evidence.py detect_second_order_flow() |
| 9 | `IMPLEMENTED` | cog5_agent/log_helpers.py validate_guard_before_sink() |
| 10 | `IMPLEMENTED` | cog4_gates/gates.py sanitize_text_field marked does_not_clear for path/file_deletion |
| 11 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-011-BYPASS-WP-HANDLE-UPLOAD |
| 12 | `IMPLEMENTED` | cog4_gates/gates.py G3 excludes csrf/cross_site_request_forgery from cap kill |
| 13 | `IMPLEMENTED` | cog4_gates/gates.py G7 stripslashes guard + WPAH-013-PHAR-TRIGGER-TAINTED |
| 14 | `ALREADY_PRESENT` | cog1_intake/fetcher.py safe_extract_zip() rejects traversal & symlinks |
| 15 | `ALREADY_PRESENT` | cog1_intake/fetcher.py archive extraction checks |
| 16 | `ALREADY_PRESENT` | cog1_intake/noise_filter.py vendor/SDK/test exclusion + hashes |
| 17 | `WIRED_OPTIONAL` | Manual/future extension list expansion beyond .php |
| 18 | `ALREADY_PRESENT` | cog1_intake/artifact_ledger.py tree_sha256() |
| 19 | `ALREADY_PRESENT` | cog1_intake/manifest.py excluded_paths |
| 20 | `ALREADY_PRESENT` | cog1_intake/canonicalizer.py main plugin header resolution |
| 21 | `ALREADY_PRESENT` | utf-8 errors='replace'/ignore safe reads across Cog 1/3/4 |
| 22 | `EXTERNAL_DEFERRED` | Web-server config inventory (.htaccess/web.config) deferred |
| 23 | `IMPLEMENTED` | wp_audit_harness/storage_adr.py BlobStore + cog1_intake optional wpharness_home |
| 24 | `ALREADY_PRESENT` | policies/patchstack-*.json + cog2_eligibility/evaluator.py |
| 25 | `ALREADY_PRESENT` | policies/wordfence-*.json + cog2_eligibility/evaluator.py |
| 26 | `EXTERNAL_DEFERRED` | Requires scheduled live network refresh of mVDP directory |
| 27 | `ALREADY_PRESENT` | cog2_eligibility/policy_loader.py parse_iso_date() |
| 28 | `ALREADY_PRESENT` | wp_audit_harness/catalogue.py install band bucketing |
| 29 | `ALREADY_PRESENT` | cog2_eligibility/evaluator.py role routing tags |
| 30 | `ALREADY_PRESENT` | cog2_eligibility/decision.py policy hashes |
| 31 | `ALREADY_PRESENT` | cog1_intake/canonicalizer.py version alignment check |
| 32 | `ALREADY_PRESENT` | cog2_eligibility/evaluator.py wordfence-slowdown / decjan mode |
| 33 | `EXTERNAL_DEFERRED` | Requires PHP CLI + composer vendor update to nikic/php-parser v5.x |
| 34 | `EXTERNAL_DEFERRED` | Applies inside PHP bridge NodeConnectingVisitor runtime |
| 35 | `ALREADY_PRESENT` | cog3_graph/bridge/worker.py timeout/crash quarantine |
| 36 | `IMPLEMENTED` | wp_audit_harness/storage_adr.py ControlDB WAL/PRAGMAs + existing cog3 indexes |
| 37 | `ALREADY_PRESENT` | cog3_graph/indexer.py WP hook edges |
| 38 | `ALREADY_PRESENT` | cog3_graph/indexer.py REST route & permission_callback |
| 39 | `ALREADY_PRESENT` | cog3_graph/indexer.py shortcode/cron surfaces |
| 40 | `ALREADY_PRESENT` | cog3_graph/cpg_analyzer.py resolve_unique_method_name() |
| 41 | `EXTERNAL_DEFERRED` | Full PHP trait/inheritance resolution requires PHP AST bridge |
| 42 | `EXTERNAL_DEFERRED` | Full closure/arrow-function scope resolution requires PHP AST bridge |
| 43 | `EXTERNAL_DEFERRED` | Bounded field-sensitive object taint deferred to PHP worker |
| 44 | `ALREADY_PRESENT` | cog3_graph/cpg_analyzer.py find_low_sources() key modeling |
| 45 | `ALREADY_PRESENT` | cog4_gates/semantic_evidence.py STORAGE_READERS/WRITERS |
| 46 | `ALREADY_PRESENT` | cog4_gates/gates.py _if_branch() / _condition_dominates_sink() |
| 47 | `EXTERNAL_DEFERRED` | Bottom-up interprocedural summaries deferred to Phase 2 shard builder |
| 48 | `ALREADY_PRESENT` | wp_audit_harness/stage_api.py per-stage coverage diagnostics |
| 49 | `IMPLEMENTED` | cog4_gates/log_rules.py generate_psalm7_wp_stubs() |
| 50 | `IMPLEMENTED` | cog4_gates/log_rules.py @psalm-taint-escape stubs |
| 51 | `ALREADY_PRESENT` | cog4_gates/engines/opengrep_runner.py rel_files scoping + tests |
| 52 | `EXTERNAL_DEFERRED` | External community YAML rule import requires network fetch & license review |
| 53 | `EXTERNAL_DEFERRED` | Requires optional enshrined/wp-taint PHP installation |
| 54 | `ALREADY_PRESENT` | cog4_gates/gates.py _capability_guard_dominates() |
| 55 | `ALREADY_PRESENT` | cog4_gates/gates.py _xss_direct_escape_proof() |
| 56 | `IMPLEMENTED` | cog4_gates/gates.py G6 rejects double-quoted var interpolation in prepare() |
| 57 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-057-ESC-LIKE-ORDER |
| 58 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-058-RAW-SSRF-REMOTE |
| 59 | `ALREADY_PRESENT` | cog4_gates/gates.py G4 realpath containment proof |
| 60 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-011-BYPASS-WP-HANDLE-UPLOAD |
| 61 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-013-PHAR-TRIGGER-TAINTED |
| 62 | `ALREADY_PRESENT` | cog4_gates/gates.py G2/G2a option & user-meta key control |
| 63 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-063-PRIV-OPTION-WRITE |
| 64 | `ALREADY_PRESENT` | cog4_gates/gates.py G8 _unserialize_options_disable_classes() |
| 65 | `EXTERNAL_DEFERRED` | Full magic-method gadget chain indexing deferred to PHP AST bridge |
| 66 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-066-OPEN-REDIRECT |
| 67 | `ALREADY_PRESENT` | cog4_gates/semantic_evidence.py SHORTCODE_PATTERNS |
| 68 | `EXTERNAL_DEFERRED` | block.json render template parsing deferred |
| 69 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-069-CSV-FORMULA-INJECTION |
| 70 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-070-WEAK-CRYPTO-RNG |
| 71 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-071-UNSAFE-EXTRACT |
| 72 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-072-DYNAMIC-CODE-EXEC |
| 73 | `ALREADY_PRESENT` | cog5_agent/reachability.py AJAX/nonce authz separation |
| 74 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-074-WP-MAIL-TAINT |
| 75 | `IMPLEMENTED` | cog5_agent/log_helpers.py build_active_slice() |
| 76 | `IMPLEMENTED` | cog5_agent/log_helpers.py build_active_slice(max_chars=...) |
| 77 | `IMPLEMENTED` | cog5_agent/log_helpers.py fence_untrusted_source() |
| 78 | `ALREADY_PRESENT` | cog5_agent/real_adapter.py disproof-first verification |
| 79 | `IMPLEMENTED` | cog5_agent/log_helpers.py slice_hash + storage_adr.py domain_hash |
| 80 | `ALREADY_PRESENT` | cog5_agent/contracts.py citation verification guard |
| 81 | `IMPLEMENTED` | cog5_agent/log_helpers.py validate_guard_before_sink() |
| 82 | `EXTERNAL_DEFERRED` | LLM per-plugin wrapper spec mining requires live model endpoint |
| 83 | `ALREADY_PRESENT` | wp_audit_harness/dashboard_export.py metrics snapshot |
| 84 | `IMPLEMENTED` | cog6_export/log_helpers.py enrich_sarif_result_rank() |
| 85 | `IMPLEMENTED` | cog6_export/log_helpers.py consolidate_duplicate_findings() |
| 86 | `IMPLEMENTED` | cog6_export/log_helpers.py check_packet_quality_gate() |
| 87 | `ALREADY_PRESENT` | cog6_export/workflow.py rejection-rate circuit breakers |
| 88 | `IMPLEMENTED` | cog6_export/log_helpers.py compute_composite_priority() |
| 89 | `IMPLEMENTED` | wp_audit_harness/storage_adr.py ControlDB atomic BEGIN IMMEDIATE tx |
| 90 | `ALREADY_PRESENT` | npm_leg/gate.py PASS/FAIL/UNKNOWN checks |
| 91 | `IMPLEMENTED` | cog6_export/log_helpers.py cross_link_js_to_php_endpoints() |
| 92 | `IMPLEMENTED` | tests/test_improvements_2026_12_22.py + tests/test_log_integrations.py |
| 93 | `EXTERNAL_DEFERRED` | Requires downloading 3.5GB Dataset-PHPRepos corpus locally |
| 94 | `ALREADY_PRESENT` | wp_audit_harness/evaluation.py plugin-grouped splits |
| 95 | `ALREADY_PRESENT` | wp_audit_harness/registry.py VersionDiff |
| 96 | `EXTERNAL_DEFERRED` | Docker tmpfs/mount tuning applied in deployment host |
| 97 | `WIRED_OPTIONAL` | wp_audit_harness/registry.py supports WP_AUDIT_REGISTRY_URL=postgresql:// |
| 98 | `EXTERNAL_DEFERRED` | CI pipeline YAML configuration outside offline archive |
| 99 | `ALREADY_PRESENT` | wp_audit_harness/stage_api.py stage execution metadata |
| 100 | `IMPLEMENTED` | scripts/watch_feeds.py stdlib polling watcher with JSON state dedupe |
| 101 | `IMPLEMENTED` | Dockerfile Psalm 7 + log_rules.py stubs + enrich_sarif_result_rank() |
| 102 | `IMPLEMENTED` | cog5_agent/log_helpers.py score_precondition_capability_chain() |
| 103 | `IMPLEMENTED` | cog5_agent/log_helpers.py fuse_structural_semantic_score() |
| 104 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-104-REMOTE-FETCH-FILE-WRITE |
| 105 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-105 singleton facade & namespaced REST callback |
| 106 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-106-CSV-DOUBLE-UNSERIALIZE |
| 107 | `IMPLEMENTED` | cpg_analyzer.py & cpg_scanner.py NON_AUTH_GATE_FUNCTIONS + IDOR_CLASSES + SINK_OP_BATCHES |
| 108 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-108-REMOTE-ADMIN-NOTICE-XSS |
| 109 | `WIRED_OPTIONAL` | opengrep_runner.py enable_interfile=False flag (--enable-interfile); php-parser bump external |
| 110 | `IMPLEMENTED` | cog4_gates/log_rules.py WPAH-110-DIRECT-LOG-WRITE |
