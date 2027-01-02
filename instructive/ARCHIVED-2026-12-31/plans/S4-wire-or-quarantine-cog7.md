# S4 — Wire or quarantine Cog7, finally

## Goal
One dynamic runner, called from the live pipeline behind existing flags, with a platform-resolved daemon path built from source. Either dynamic verdicts are produced in the live path, or cog7 moves to experimental/ beside the other honest quarantines. Delete the ACER-path / eglab-* hardcoding either way.

## Current state (verified)
- Consumer is live, producers mostly are not. pipeline.py:869 _apply_cog7_dynamic_feedback consumes cog7/echospider/{joined_candidates,labels}.jsonl + cog7/closure.json, promoting/demoting Cog5 survivors (called :2190-2200 and in the stage path :3164). _run_echospider (:1023) exists and is called at :1595 — so echospider is wired when its flags are set. The other runners are callerless in the live path: candidate_pipeline.py:68 run_candidate_pipeline, http_probe.py:428 run_fast_batch — grep finds no pipeline callers.
- Four runners: echospider_pipeline.py:302 run_echospider_pipeline, http_probe.py, candidate_pipeline.py, batch.py:88 run_batch (standalone universe — matrix #8: never invokes Cog1-6, no policies, no run manifest; its own not-applicable receipts at batch.py:41-57).
- Committed binary: tools/echospider/bin/echospider.exe (~10.6 MB) hardcoded as default daemon in 4 places: echospider_pipeline.py:43, batch.py:292, http_probe.py:610 (+ EchoSpiderConfig.daemon_path default).
- Hardcoded host path: http_probe.py:395 launches C:/Users/ACER/AppData/Local/Programs/DockerDesktop/Docker Desktop.exe.
- Hardcoded lab names everywhere: eglab-wordpress-1 / eglab-db-1 — http_probe.py:413,435,612; batch.py:96,295; echospider_pipeline.py:55,575; pipeline.py:263 echospider_container; __main__.py:240 CLI default.
- WP_AUDIT_ECHOSPIDER env flag registered (scan_modes) — the toggle exists.

## Decision needed (one line, then execute)
Wire: keep echospider as the single runner, retire the other three as entry points (code stays importable for tests or moves to experimental/). Quarantine: if the exe cannot be built/run reliably off this machine, move all of cog7_seven/ to experimental/cog7/ and delete the pipeline consumer hooks behind a flag. Recommendation: wire echospider only — the consumer already exists and is tested-shaped.

## Plan (wire variant)
1. Platform-resolved daemon: replace every .exe default with shutil.which('echospider') -> tools/echospider/bin/echospider[.exe] (platform suffix) -> env WP_AUDIT_ECHOSPIDER_BIN. Add build-from-source step (CMake — cmake-build-debug/ exists) to CI/docs; git rm --cached tools/echospider/bin/echospider.exe, gitignore tools/echospider/bin/. Missing daemon => clear status 'echospider: unavailable' in summary, never a crash.
2. One runner: delete pipeline reachability of http_probe / candidate_pipeline as paths; keep run_fast_batch / run_candidate_pipeline functions only if tests use them, else move to experimental/cog7/. cog7/batch.py keeps its standalone CLI (documented separate universe) but shares daemon/container resolution.
3. De-hardcode lab: container names from env (WP_AUDIT_ECHOSPIDER_CONTAINER, default eglab-wordpress-1 documented as the local lab name, overridable) — single resolver in cog7_seven/echospider_pipeline.py, imported by batch/http_probe/pipeline. Delete the ACER Docker lookup (http_probe.py:395): shutil.which('docker') or env WP_AUDIT_DOCKER_BIN; absent => unavailable status.
4. Live-path proof: run the gate-lab fixture (tests/lab/, quick win 1) with echospider on; assert cog7_dynamic_feedback counts appear and a label actually promotes/demotes a survivor (test_echospider_gate_lab pattern). If the lab cannot run in CI, the quarantine variant triggers.
5. Flags: keep run_echospider behind existing PipelineConfig / WP_AUDIT_ECHOSPIDER flags; default off stays (dynamic = opt-in), but summary must say cog7: not_requested|unavailable|ran.

## Quarantine variant (if step 4 fails)
Move cog7_seven/ -> experimental/cog7/, stub _apply_cog7_dynamic_feedback to a no-op returning {status: quarantined}, delete exe + ACER path, README in experimental/ stating why.

## Files
cog7_seven/{echospider_pipeline,batch,http_probe,candidate_pipeline}.py, wp_audit_harness/pipeline.py (:263,:1023,:1595,:869), __main__.py:240, tools/echospider/.

## Tests
Resolver unit tests (which/env/platform suffix), unavailable-daemon summary test, gate-lab e2e with feedback assertion, grep-guard: no .exe default, no ACER string, no bare eglab- outside the resolver default.

## Acceptance
One runner callable from the pipeline behind flags; daemon resolved not assumed; zero host-specific strings; dynamic feedback proven live — or an honest experimental/ quarantine.
