Fixture target for verifying the control panel against the real harness.
Run: python -m wp_audit_harness --plugin-dir control-panel/tests-fixture/demo-plugin --out-dir control-panel/tests-fixture/out --offline --scan-mode quick

The out/ and out2/ run trees are generated, not committed (quick win,
autopsy round 2): regenerate both with
  python control-panel/tests-fixture/generate-fixtures.py
verify_backend.py writes into out/ on demand, so it needs no snapshot.
