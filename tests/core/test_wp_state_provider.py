import copy
from pathlib import Path
import pytest
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from wp_audit_harness.echograph.wp_state_provider import (
    SQLiteStateBackend, WPCLIDumpBackend, WordPressDBSnapshotProvider,
    SnapshotUnavailable, make_wp_state_provider, make_state_triple, provider_ready,
    verify_round_trip)
from wp_audit_harness.echograph.state import run_state_differential
import cog7_seven.echospider_pipeline as pipeline

# reuse phase7 fixtures
from test_echograph_phase7 import FakeStateSession, authz_hypothesis

def test_sqlite_round_trip_and_observe(tmp_path):
    state={"options":{"notice":"base","x":1}}
    b=SQLiteStateBackend(tmp_path/"s.sqlite3", read_state=lambda: copy.deepcopy(state),
                         write_state=lambda s:(state.clear(),state.update(s)))
    p=WordPressDBSnapshotProvider(b, sandbox_url="http://127.0.0.1:8080")
    snap=p.snapshot_state()
    assert snap["snapshot_id"] and snap["state_hash"]
    state["options"]["notice"]="changed"
    assert p.observe_state("options")["options"]["notice"]=="changed"
    rec=p.restore_state(snap)
    assert rec["restored"] is True and rec["snapshot_id"]==snap["snapshot_id"] and rec["state_hash"]==snap["state_hash"]
    assert state["options"]["notice"]=="base"
    rp=p.reset_provider()
    assert rp.before_attempt()["restored"] is True
    assert rp.after_attempt()["restored"] is True

def test_sqlite_hash_mismatch_not_restored(tmp_path):
    state={"options":{"notice":"base"}}
    b=SQLiteStateBackend(tmp_path/"s.sqlite3", read_state=lambda: copy.deepcopy(state),
                         write_state=lambda s:(state.clear(),state.update(s)))
    p=WordPressDBSnapshotProvider(b)
    snap=p.snapshot_state()
    state["options"]["notice"]="evil"
    bad=dict(snap)
    bad["state_hash"]="sha256:"+"0"*64
    rec=p.restore_state(bad)
    assert rec["restored"] is False

def test_sqlite_internal_store(tmp_path):
    # no external read/write: backend's own current row is the state
    b=SQLiteStateBackend(tmp_path/"s.sqlite3", initial_state={"option:msg":"hi","plain":1})
    p=WordPressDBSnapshotProvider(b)
    snap=p.snapshot_state()
    b.set_current({"option:msg":"changed"})
    assert p.observe_state("option:msg")=={"option:msg":"changed"}
    rec=p.restore_state(snap)
    assert rec["restored"] is True
    assert p.observe_state("option:msg")=={"option:msg":"hi"}

def make_fake_wp_cli(store):
    def runner(argv,cwd):
        if argv==["wp","--version"]:
            return 0,"WP-CLI 2.10"
        if argv[:3]==["wp","db","export"]:
            Path(argv[3]).write_text(store.get("sql","-- baseline\n"),encoding="utf-8")
            return 0,"exported"
        if argv[:3]==["wp","db","import"]:
            store["sql"]=Path(argv[3]).read_text(encoding="utf-8")
            return 0,"imported"
        return 1,"unknown"
    return runner

def test_wpcli_round_trip(tmp_path):
    store={"sql":"-- baseline\nCREATE TABLE t;\n"}
    backend=WPCLIDumpBackend(runner=make_fake_wp_cli(store), work_dir=tmp_path/"w")
    p=WordPressDBSnapshotProvider(backend)
    assert provider_ready(p)["ready"] is True
    snap=p.snapshot_state()
    store["sql"]="-- mutated\n"
    rec=p.restore_state(snap)
    assert rec["restored"] is True and rec["state_hash"]==snap["state_hash"]
    assert store["sql"].startswith("-- baseline")

def test_wpcli_nonzero_fails_closed(tmp_path):
    def bad(argv,cwd): return 1,"Error: wp not installed"
    backend=WPCLIDumpBackend(runner=bad, work_dir=tmp_path/"w")
    p=WordPressDBSnapshotProvider(backend)
    d=p.doctor()
    assert d["available"] is False and d["reason"]
    assert provider_ready(p)["ready"] is False
    assert provider_ready(None)["ready"] is False
    with pytest.raises(SnapshotUnavailable):
        p.snapshot_state()
    with pytest.raises(SnapshotUnavailable):
        p.restore_state({"snapshot_id":"x","state_hash":"y"})

def test_factory_triple_and_file_backend(tmp_path):
    p=make_wp_state_provider("file", db_path=str(tmp_path/"fb"), initial_state={"k":1})
    ready=provider_ready(p)
    assert ready["ready"] is True
    snap,rest,obs = make_state_triple(p)
    s=snap()
    assert obs("k")=={"k":1}
    assert rest(s)["restored"] is True
    p2=make_wp_state_provider(SQLiteStateBackend(tmp_path/"x.sqlite3", initial_state={"a":2}))
    assert provider_ready(p2)["ready"] is True

def _state_run(tmp_path, triple=None, safe=False, slug="eg-fixture-authz-vuln"):
    events=tmp_path/"events.jsonl"
    events.write_text("",encoding="utf-8")
    shared={}
    kwargs=dict(session_factory=lambda: FakeStateSession(events,slug,safe,shared),
        guarded_negative_control={"guarded":True,"actor":"subscriber","state_key":"option:eg_fixture_guarded_control",
            "request":{"method":"POST","path":"/wp-admin/admin-ajax.php","params":{"action":"eg_guarded_control"}},"nonce_mode":"absent"})
    if triple is None:
        return run_state_differential(authz_hypothesis(slug),"http://127.0.0.1:8080",events,**kwargs)
    snap,rest,obs=triple
    return run_state_differential(authz_hypothesis(slug),"http://127.0.0.1:8080",events,
        state_snapshot=snap,state_restore=rest,state_observe=obs,**kwargs)

def test_state_differential_inconclusive_without_provider(tmp_path):
    r=_state_run(tmp_path,None)
    assert r["verdict"]=="inconclusive" and r["attempts"]==[]

def test_state_differential_with_sqlite_provider(tmp_path):
    # Provider state mirrors FakeStateSession shared dict via read/write; observe maps keys.
    shared={}
    def read_state():
        return {
            "notice": shared.get("notice"),
            "guarded_control": shared.get("guarded_control"),
            "state": dict(shared),
        }
    def write_state(s):
        shared.clear()
        # restore shared keys from snapshot state representation
        st=s.get("state") if isinstance(s,dict) else {}
        if isinstance(st,dict):
            shared.update(st)
        shared["notice"]=s.get("notice")
        shared["guarded_control"]=s.get("guarded_control")
        if shared["notice"] is None:
            shared.pop("notice",None)
        if shared["guarded_control"] is None:
            shared.pop("guarded_control",None)
    backend=SQLiteStateBackend(tmp_path/"s.sqlite3", read_state=read_state, write_state=write_state)
    def observe(key):
        vals={"option:eg_fixture_notice_message":shared.get("notice"),"option:eg_fixture_guarded_control":shared.get("guarded_control")}
        return {key: vals.get(key)}
    p=WordPressDBSnapshotProvider(backend, reader=observe)
    triple=make_state_triple(p)
    assert verify_round_trip(triple[0],triple[1])["verified"] is True
    ev2=tmp_path/"events.jsonl"
    ev2.write_text("",encoding="utf-8")
    r=run_state_differential(authz_hypothesis("eg-fixture-authz-vuln"),"http://127.0.0.1:8080",ev2,
        session_factory=lambda: FakeStateSession(ev2,"eg-fixture-authz-vuln",False,shared),
        state_snapshot=triple[0],state_restore=triple[1],state_observe=triple[2],
        guarded_negative_control={"guarded":True,"actor":"subscriber","state_key":"option:eg_fixture_guarded_control",
            "request":{"method":"POST","path":"/wp-admin/admin-ajax.php","params":{"action":"eg_guarded_control"}},"nonce_mode":"absent"})
    assert r["verdict"]=="confirmed_candidate", r
    assert r["cleanup"]["verified"] is True

def _mock(monkeypatch):
    calls=[]
    def run(command,timeout=300):
        calls.append(command)
        out=Path(command[command.index("--out")+1])
        out.parent.mkdir(parents=True,exist_ok=True)
        out.write_text("",encoding="utf-8")
        return 0,"completed",""
    monkeypatch.setattr(pipeline,"_run",run)
    return calls

def test_echospider_interact_blocked_without_provider(monkeypatch,tmp_path):
    calls=_mock(monkeypatch)
    cfg=pipeline.EchoSpiderConfig(base_url="http://localhost:8091",plugin_slug="fixture-plugin",plugin_version="1.0.0",
        out_dir=tmp_path/"out",daemon_path=Path("daemon"),worker_path=Path("worker.js"),interact=True)
    res=pipeline.run_echospider_pipeline(cfg)
    assert res.summary["status"]=="blocked_setup" and calls==[]
    assert "reset provider" in res.summary["provider_error"]

def test_echospider_interact_blocked_when_probe_fails(monkeypatch,tmp_path):
    calls=_mock(monkeypatch)
    cfg=pipeline.EchoSpiderConfig(base_url="http://localhost:8091",plugin_slug="fixture-plugin",plugin_version="1.0.0",
        out_dir=tmp_path/"out",daemon_path=Path("daemon"),worker_path=Path("worker.js"),interact=True,
        state_snapshot=lambda:{"snapshot_id":"b","state_hash":"h"},
        state_restore=lambda v:{"restored":True,"snapshot_id":v["snapshot_id"],"state_hash":"different"})
    res=pipeline.run_echospider_pipeline(cfg)
    assert res.summary["status"]=="blocked_setup" and calls==[]

def test_echospider_interact_allowed_with_verified_provider(monkeypatch,tmp_path):
    calls=_mock(monkeypatch)
    state={"options":{"notice":"base"}}
    backend=SQLiteStateBackend(tmp_path/"s.sqlite3", read_state=lambda:copy.deepcopy(state),
                               write_state=lambda s:(state.clear(),state.update(s)))
    prov=WordPressDBSnapshotProvider(backend)
    snap,rest,obs=make_state_triple(prov)
    cfg=pipeline.EchoSpiderConfig(base_url="http://localhost:8091",plugin_slug="fixture-plugin",plugin_version="1.0.0",
        out_dir=tmp_path/"out",daemon_path=Path("daemon"),worker_path=Path("worker.js"),interact=True,
        state_snapshot=snap,state_restore=rest,state_observe=obs, roles=("subscriber",), discover_roles=False)
    res=pipeline.run_echospider_pipeline(cfg)
    assert res.summary["status"]!="blocked_setup", res.summary
    assert calls, "explore should run with verified provider"
    assert res.summary.get("interact_probe",{}).get("verified") is True
