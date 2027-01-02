# EchoGraph Phase 7 fix 3: authz O6 replay + invariant

## Why

The uopz.exit=0 fall-through produced attempts with a guard
response and a state effect at the same time, and the differential
read that as confirmed. Two defenses now:

1. Contradictory-evidence invariant: any attempt with
   state_effect true plus a guard response, HTTP >= 400, or a
   success body with trailing 0 forces verdict inconclusive,
   classification contradictory_evidence, O4/O5 unsupported,
   O6 pending. Wired into run --state output by the patcher.
2. Minimized state replay (O6): fresh subscriber session, no
   nonce parameter, template params plus a fresh token only,
   anonymous control must stay blocked. Verdict confirmed when
   O1 to O5 were supported in the prior run and O6 reproduces.

## Apply

Merge the zip into the repo root, then:

    py runtime_lab\echograph\patch_state_replay.py
    py -m unittest discover -s tests -p "test_echograph_*.py" -v

Expect 132 tests (121 + 11). One test asserts the CLI wiring, so
run the patcher before the tests.

## Live replay (authz-vuln still active, manifest already vuln)

    Remove-Item runtime_lab\echograph\data\events.jsonl,runtime_lab\echograph\data\ledger.jsonl -ErrorAction SilentlyContinue
    py -m wp_audit_harness.echograph replay hypotheses.json --slug eg-fixture-authz-vuln --state --run run-authz-vuln.json --events runtime_lab\echograph\data\events.jsonl --ledger runtime_lab\echograph\data\ledger.jsonl --out replay-authz-vuln.json

Expect verdict confirmed, O6 supported, source attempt
subscriber_nonce_absent, minimized params exactly action and
message, subscriber state_effect true, anonymous false.

Fallback if the CLI patch anchors miss:
py -m wp_audit_harness.echograph.state_replay with the same flags
minus --state.
