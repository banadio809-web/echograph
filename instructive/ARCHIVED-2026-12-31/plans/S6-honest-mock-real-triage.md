# S6 — Honest mock / real triage

## Goal
Mock triage can never be mistaken for real reachability analysis; the contracts digest is either consumed or not computed; dead triage surface (deep_triage, verify_proof_path, query_data_flow, both log_helpers) is deleted.

## Current state (verified)
- Mock warning exists at CLI: __main__.py:345-353 prints a loud WARNING when --triage-mode mock (pattern matching, survivors are MOCK_UNVERIFIED review-only). Dashboard defaults triage_mode=real (app.py ScanIn) and its warning copy exists. Gaps: MCP run_audit (mcp_server.py:340,391 enum [mock,real] default real) has no warning; stage_api path and --enable-env-flag scan modes can select mock without the CLI banner. DeterministicMockAdapter (pattern_adapter.py:105) sets auth_context='unknown' honestly — keep that; make the labelling uniform.
- Contracts digest computed, threaded, dropped: built at loop.py:79 format_contracts_digest(self.contracts), passed to every adapter call (loop.py:145,149,244), and ignored with noqa ARG002 in pattern_adapter.py:115,157 and real_adapter.py:121,176. Dead weight on every triage call + a misleading signature.
- deep_triage is a pass-through: real_adapter.py:166-172 delegates straight to triage_path; loop.py:143-149 branches on hasattr(adapter, 'deep_triage') to call it. Two names, one behaviour.
- verify_proof_path: reachability.py:530 — grep finds no prod caller (only its own __all__).
- query_data_flow: primitives.py:537 — grep finds no caller outside its definition/comment (:535).
- log_helpers x2 — not both dead, check before deleting: cog6_export/log_helpers.py is live (check_packet_quality_gate imported by cog6_export/__main__.py:19 — the quick-win-5 gate). cog5_agent/log_helpers.py (fence/slice-hash helpers) is imported only by tests/test_log_integrations.py:16 — prod-unused. Deleting the cog5 one requires deleting/adjusting that test; deleting the cog6 one would break the packet gate. The original plan text ('delete both') is wrong for cog6 — split the decision.

## Plan
1. Uniform mock labelling: single helper warn_if_mock(triage_mode, surface) in pipeline; call from CLI (keep existing banner text), MCP run_audit, stage_api entry, and scan-mode resolution. Stamp summary.triage_mode + 'mock_unverified': true on survivors when mock (split_mock_survivors pipeline.py:972 already separates them — ensure packets carry the label into Cog6).
2. Contracts digest: consume or cut. Recommended cut (no LLM consumer exists): delete format_contracts_digest computation from loop.py:79, drop the parameter from both adapters + loop calls, remove from cog5_agent/__init__ exports. If a real LLM adapter lands later it re-adds the digest with a consumer. Alternative (consume): only if a concrete prompt-building consumer is written in the same commit.
3. Delete deep_triage: remove real_adapter.py:166-172 and the loop.py:143 hasattr branch; loop always calls triage_path.
4. Delete verify_proof_path (reachability.py:530) and query_data_flow (primitives.py:537) after a final caller grep including tests/dynamic strings; remove from __all__ if exported.
5. log_helpers: delete cog5_agent/log_helpers.py + its test_log_integrations cog5 half (test_cog5_log_helpers :98); keep cog6_export/log_helpers.py (live gate) — rename its test section to make the asymmetry obvious. If anything in cog5 prod needs fencing, inline the ~30 lines at the call site instead.

## Files
cog5_agent/{loop,real_adapter,pattern_adapter,primitives,reachability,log_helpers,contracts,__init__}.py, wp_audit_harness/{__main__,mcp_server,pipeline,stage_api}.py, tests/test_log_integrations.py, tests/test_mock_triage_provisional.py.

## Tests
- Mock via MCP and via stage_api => warning/stamp present (new).
- test_cog5_real_triage, test_mock_triage_provisional, test_triage_slice green.
- Grep guards: no deep_triage, verify_proof_path, query_data_flow, contracts_digest in cog5_agent after the pass.

## Acceptance
Mock is loud on every surface and labelled in artifacts; digest gone (or consumed); dead functions deleted; cog6 packet gate untouched.
