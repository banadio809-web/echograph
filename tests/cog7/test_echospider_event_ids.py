"""Reproducible event IDs: deterministic across order, restarts, and
replay of the same stream. Go (TestGoldenEventIDsCrossLanguage) and the TS
worker (--golden) assert the same fixture: tools/echospider/contracts/
event-id-golden.json.
"""
from __future__ import annotations

import json
import random
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cog7_seven.echospider import (
    assign_event_ids,
    load_sequence_state,
    mint_event_id,
    save_sequence_state,
    sequence_state_from_events,
    verify_event_ids,
)

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = ROOT / "tools" / "echospider" / "contracts" / "event-id-golden.json"


def _ev(plugin="fixture", version="1.0", role="subscriber", etype="state.observed",
        data=None, source="browser_worker", fp=""):
    e = {
        "schema_version": "1.0.0", "event_id": "",
        "event_type": etype, "plugin_slug": plugin, "plugin_version": version,
        "role": role, "observed_at": "2026-12-29T00:00:00Z",
        "provenance": {"source": source},
        "data": data if data is not None else {"path": "/"},
    }
    if fp:
        e["fingerprint"] = fp
    return e


def test_golden_fixture_python_ids():
    fx = json.loads(GOLDEN.read_text(encoding="utf-8"))
    final = assign_event_ids(fx["events"])
    assert [e["event_id"] for e in final] == fx["expected_ids"]
    assert [e["occurrence"] for e in final] == fx["expected_occurrences"]
    assert verify_event_ids(final) == []


def test_ids_change_when_identity_changes():
    base = _ev()
    assert mint_event_id(base, 0) != mint_event_id(_ev(role="editor"), 0)
    assert mint_event_id(base, 0) != mint_event_id(_ev(data={"path": "/x"}), 0)
    assert mint_event_id(base, 0) != mint_event_id(_ev(source="daemon"), 0)
    assert mint_event_id(base, 0) != mint_event_id(_ev(fp="other"), 0)
    assert mint_event_id(base, 0) != mint_event_id(base, 1)


def test_duplicate_observations_get_distinct_occurrences():
    events = [_ev(), _ev(), _ev()]
    final = assign_event_ids(events)
    assert len({e["event_id"] for e in final}) == 3
    assert [e["occurrence"] for e in final] == [0, 1, 2]


def test_reordering_stream_does_not_change_ids():
    events = [
        _ev(etype="state.observed", data={"path": "/a"}),
        _ev(role="editor", etype="state.observed", data={"path": "/b"}),
        _ev(etype="state.observed", data={"path": "/a"}),
        _ev(etype="nonce.observed", data={"name": "n"}, fp="f"),
    ]
    want = sorted(e["event_id"] for e in assign_event_ids(events))
    for seed in range(5):
        shuffled = list(events)
        random.Random(seed).shuffle(shuffled)
        got = sorted(e["event_id"] for e in assign_event_ids(shuffled))
        assert got == want


def test_restart_recovery_via_prior_events(tmp_path):
    first = assign_event_ids([_ev(), _ev()])
    # Simulate restart: new process only knows the prior stream file.
    second = assign_event_ids([_ev()], prior_events=first)
    all_ids = [e["event_id"] for e in first] + [e["event_id"] for e in second]
    assert len(set(all_ids)) == 3
    assert second[0]["occurrence"] == 2
    assert verify_event_ids(second, prior_events=first) == []


def test_sequence_state_persists_across_restart(tmp_path):
    events = assign_event_ids([_ev(), _ev()])
    state_path = tmp_path / "seq.json"
    save_sequence_state(sequence_state_from_events(events), state_path)
    loaded = load_sequence_state(state_path)
    assert all(v == 2 for v in loaded.values()) and len(loaded) == 1
    # Next emission after restart continues at occurrence 2.
    nxt = assign_event_ids([_ev()], prior_events=events)
    assert nxt[0]["occurrence"] == 2


def test_parallel_emission_is_deterministic():
    # Events minted by parallel workers, then finalized after sorting the
    # completed stream, get the same ids regardless of completion order.
    def build(i):
        return _ev(data={"path": f"/p{i % 3}/"}, role="subscriber" if i % 2 else "editor")

    with ThreadPoolExecutor(max_workers=8) as pool:
        parallel = list(pool.map(build, range(30)))
    sequential = [build(i) for i in range(30)]
    a = sorted(e["event_id"] for e in assign_event_ids(parallel))
    b = sorted(e["event_id"] for e in assign_event_ids(sequential))
    assert a == b
    assert len(set(a)) == 30


def test_verify_detects_tampered_id():
    final = assign_event_ids([_ev()])
    final[0]["event_id"] = "f" * 24
    assert verify_event_ids(final)
