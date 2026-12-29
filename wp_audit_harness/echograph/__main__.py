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
              "{compile,doctor,manifest,events,run,replay,queue} [args]")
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
            result = run_state_differential(
                hypothesis, args.base_url, args.events,
                form_path=args.form_path,
                password=args.password,
                ledger_path=args.ledger)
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
    if command == "doctor":
        from .sandbox import doctor
        report = doctor()
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["status"] == "ok" else 2
    print(f"unknown command: {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
