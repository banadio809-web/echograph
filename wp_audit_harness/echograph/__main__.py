"""EchoGraph CLI entry point.

Use: python -m wp_audit_harness.echograph compile ...
     python -m wp_audit_harness.echograph doctor
"""
from __future__ import annotations

import json
import sys


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print("usage: python -m wp_audit_harness.echograph "
              "{compile,doctor,manifest,events,run,replay,queue,worker,corpus-worker,corpus,wp-state-doctor} [args]")
        return 0 if argv else 2
    command, rest = argv[0], argv[1:]
    if command == "compile":
        from .compiler import main as compile_main
        return compile_main(rest)
    if command == "queue":
        from .review_queue import main as queue_main
        return queue_main(rest)
    if command == "manifest":
        import argparse
        from pathlib import Path
        from .sandbox import extract_manifest
        parser = argparse.ArgumentParser(prog="echograph-manifest")
        parser.add_argument("hypotheses")
        parser.add_argument("--slug", default=None)
        parser.add_argument("--hypothesis-id", default=None)
        parser.add_argument("--out", required=True)
        args = parser.parse_args(rest)
        payload = json.loads(
            Path(args.hypotheses).read_text(encoding="utf-8"))
        manifest = extract_manifest(payload, plugin_slug=args.slug,
                                    hypothesis_id=args.hypothesis_id)
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(manifest, indent=2, sort_keys=True)
                       + "\n", encoding="utf-8")
        print(json.dumps({"manifest_id": manifest["manifest_id"],
                          "hypothesis_id": manifest["hypothesis_id"],
                          "out": str(out)}, indent=2, sort_keys=True))
        return 0
    if command == "events":
        from .events import load_events, summarize_events
        if not rest:
            print("usage: echograph events <events.jsonl>",
                  file=sys.stderr)
            return 2
        summary = summarize_events(load_events(rest[0]))
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    if command == "run":
        import argparse
        from pathlib import Path
        from .runner import run_differential, select_hypothesis
        parser = argparse.ArgumentParser(prog="echograph-run")
        parser.add_argument("hypotheses")
        parser.add_argument("--slug", default=None)
        parser.add_argument("--hypothesis-id", default=None)
        parser.add_argument("--base-url",
                            default="http://127.0.0.1:8080")
        parser.add_argument("--events", required=True)
        parser.add_argument("--variants", default=None,
                            help="comma list, e.g. benign,boolean")
        parser.add_argument("--ledger", default=None)
        parser.add_argument("--out", default=None)
        parser.add_argument("--stored", action="store_true",
                            help="cross-request writer/reader mode")
        parser.add_argument("--state", action="store_true",
                            help="actor/nonce state differential")
        parser.add_argument("--wp-state-backend", default=None,
                            choices=("sqlite", "wpcli", "file"),
                            help="bundled WP DB snapshot backend for --state")
        parser.add_argument("--wp-state-db", default=None,
                            help="sqlite db path / file backend dir for --wp-state-backend")
        parser.add_argument("--form-path",
                            default="/?pagename=eg-notice")
        parser.add_argument("--reader-path",
                            default="/?pagename=eg-bio")
        parser.add_argument("--username", default="eg_subscriber")
        parser.add_argument("--password",
                            default="eg-sandbox-only")
        args = parser.parse_args(rest)
        payload = json.loads(
            Path(args.hypotheses).read_text(encoding="utf-8"))
        hypothesis = select_hypothesis(
            payload, plugin_slug=args.slug,
            hypothesis_id=args.hypothesis_id)
        if args.state:
            from .state import run_state_differential
            _snap=_rest=_obs=None
            if getattr(args, "wp_state_backend", None):
                try:
                    from .wp_state_provider import make_wp_state_provider, provider_ready, make_state_triple
                    _db = args.wp_state_db or (".echograph_wp_state.sqlite3" if args.wp_state_backend=="sqlite" else ".echograph_wp_state")
                    _prov = make_wp_state_provider(args.wp_state_backend, sandbox_url=args.base_url, db_path=_db)
                    _ready = provider_ready(_prov)
                    print(json.dumps({"wp_state_provider": _ready}, sort_keys=True), file=sys.stderr)
                    if _ready.get("ready"):
                        _snap, _rest, _obs = make_state_triple(_prov)
                    else:
                        print(f"wp-state provider not ready: {_ready.get('reason')}", file=sys.stderr)
                except Exception as _exc:
                    print(f"wp-state provider unavailable: {type(_exc).__name__}: {_exc}", file=sys.stderr)
            else:
                print("wp-state provider not supplied (--wp-state-backend omitted): state differential will be inconclusive; no requests sent", file=sys.stderr)
            result = run_state_differential(
                hypothesis, args.base_url, args.events,
                form_path=args.form_path,
                password=args.password,
                ledger_path=args.ledger,
                state_snapshot=_snap, state_restore=_rest, state_observe=_obs)
        elif args.stored:
            from .stored import run_stored_differential
            result = run_stored_differential(
                hypothesis, args.base_url, args.events,
                reader_path=args.reader_path,
                username=args.username, password=args.password,
                ledger_path=args.ledger)
        else:
            variants = (args.variants.split(",")
                        if args.variants else None)
            result = run_differential(
                hypothesis, args.base_url, args.events,
                variants=variants, ledger_path=args.ledger)
        if getattr(args, "state", False):
            from .state_replay import apply_contradiction_invariant
            result = apply_contradiction_invariant(result)
        text = json.dumps(result, indent=2, sort_keys=True)
        if args.out:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(text)
        return 0
    if command == "replay":
        import argparse
        from pathlib import Path
        from .replay import replay_minimized
        from .runner import select_hypothesis
        parser = argparse.ArgumentParser(prog="echograph-replay")
        parser.add_argument("hypotheses")
        parser.add_argument("--slug", default=None)
        parser.add_argument("--hypothesis-id", default=None)
        parser.add_argument("--run", required=True)
        parser.add_argument("--state", action="store_true",
                            help="authz state minimized replay (O6)")
        parser.add_argument("--base-url",
                            default="http://127.0.0.1:8080")
        parser.add_argument("--events", required=True)
        parser.add_argument("--ledger", default=None)
        parser.add_argument("--out", default=None)
        parser.add_argument("--stored", action="store_true",
                            help="stored cross-request replay")
        parser.add_argument("--reader-path",
                            default="/?pagename=eg-bio")
        parser.add_argument("--username", default="eg_subscriber")
        parser.add_argument("--password",
                            default="eg-sandbox-only")
        args = parser.parse_args(rest)
        payload = json.loads(
            Path(args.hypotheses).read_text(encoding="utf-8"))
        hypothesis = select_hypothesis(
            payload, plugin_slug=args.slug,
            hypothesis_id=args.hypothesis_id)
        run_result = json.loads(
            Path(args.run).read_text(encoding="utf-8"))
        if getattr(args, "state", False):
            from .state_replay import replay_state_minimized
            result = replay_state_minimized(
                hypothesis, run_result, args.base_url, args.events,
                ledger_path=args.ledger)
            text = json.dumps(result, indent=2, sort_keys=True)
            if args.out:
                Path(args.out).write_text(text + "\n",
                                          encoding="utf-8")
            print(text)
            return 0
        if args.stored:
            from .stored import replay_stored_minimized
            result = replay_stored_minimized(
                hypothesis, run_result, args.base_url,
                args.events, reader_path=args.reader_path,
                username=args.username, password=args.password,
                ledger_path=args.ledger)
        else:
            result = replay_minimized(
                hypothesis, run_result, args.base_url, args.events,
                ledger_path=args.ledger)
        text = json.dumps(result, indent=2, sort_keys=True)
        if args.out:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(text)
        return 0
    if command in ("worker", "corpus-worker"):
        import argparse
        from pathlib import Path
        from .store import LifecycleStore, connect
        from .corpus_worker import run_worker, default_handler
        parser = argparse.ArgumentParser(prog="echograph-worker")
        parser.add_argument("--db", required=True)
        parser.add_argument("--once", action="store_true")
        parser.add_argument("--max", type=int, default=None, dest="max_items")
        parser.add_argument("--types", default=None)
        parser.add_argument("--worker-id", default="worker-1")
        parser.add_argument("--lease-seconds", type=int, default=300)
        args = parser.parse_args(rest)
        types = [t.strip() for t in args.types.split(",") if t.strip()] if args.types else None
        max_items = 1 if args.once else args.max_items
        conn = connect(args.db)
        try:
            store = LifecycleStore(conn)
            summary = run_worker(store, default_handler, worker_id=args.worker_id, max_items=max_items, types=types, lease_seconds=args.lease_seconds)
        finally:
            conn.close()
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    if command == "corpus":
        from .corpus import main as corpus_main
        return corpus_main(rest)
    # --- outcome_feedback CLI (gap 9; thin dispatch, logic in outcome_feedback.py) ---
    if command in ("outcomes", "calibration"):
        from .outcome_feedback import main as outcome_feedback_main
        return outcome_feedback_main([command, *rest])
    # --- /outcome_feedback CLI ---
    if command == "wp-state-doctor":
        import argparse
        parser = argparse.ArgumentParser(prog="echograph-wp-state-doctor")
        parser.add_argument("--wp-state-backend", default="sqlite", choices=("sqlite","wpcli","file"))
        parser.add_argument("--wp-state-db", default=None)
        parser.add_argument("--base-url", default="http://127.0.0.1:8080")
        args = parser.parse_args(rest)
        try:
            from .wp_state_provider import make_wp_state_provider, provider_ready
            prov = make_wp_state_provider(args.wp_state_backend, sandbox_url=args.base_url, db_path=args.wp_state_db or (".echograph_wp_state.sqlite3" if args.wp_state_backend=="sqlite" else ".echograph_wp_state"))
            report = provider_ready(prov)
            report["doctor"] = prov.doctor()
        except Exception as exc:
            report = {"ready": False, "available": False, "reason": f"{type(exc).__name__}: {exc}"}
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report.get("ready") else 2
    if command == "doctor":
        from .sandbox import doctor
        report = doctor()
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["status"] == "ok" else 2
    print(f"unknown command: {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
