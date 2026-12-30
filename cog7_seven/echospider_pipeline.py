"""EchoSpider end-to-end streamline orchestrator (Cog 7).

activate (Go daemon) -> introspect + role crawl (Go daemon + TS Playwright)
-> validate events -> exposure labels -> join static scanner candidates
-> obligations -> claim graph + artifacts.

Python is the EchoGraph brain; closure/proof remains a separate step.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from .contract import Edge, Node, build_graph, canonical_json, seal
from .echospider import (
    attribute_events_to_baseline, label_events, load_events,
    summarize_events, validate_events)
from .obligations import ObligationSpec, obligation_candidate
from .resolver import resolve_container, resolve_daemon, resolve_worker
from wp_audit_harness.echograph.safety import SafetyGovernor


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _id(*parts: Any) -> str:
    return _sha256(canonical_json(list(parts)))[:32]


@dataclass
class EchoSpiderConfig:
    base_url: str = "http://localhost:8089"
    baseline_url: str | None = None
    plugin_slug: str = "unknown"
    plugin_version: str = "0.0.0"
    out_dir: Path = Path("echospider_out")
    daemon_path: Path | None = None  # resolved via cog7_seven.resolver if None
    worker_path: Path | None = None
    roles: tuple[str, ...] = (
        "anonymous", "subscriber", "contributor", "author", "editor",
        "customer", "shop_manager", "administrator")
    accounts_path: Path | None = None
    path: str = "/"
    budget_ms: int = 60000
    interact: bool = False
    discover_roles: bool = True
    state_snapshot: Callable[[], dict[str, Any]] | None = None
    state_restore: Callable[[dict[str, Any]], dict[str, Any]] | None = None
    container: str | None = None  # resolved via cog7_seven.resolver if None
    plugin_zip: Path | None = None
    findings_path: Path | None = None
    # Optional isolated-lab results (JSON list or {"results": [...]}) used for
    # closure. When supplied, obligations are passed through
    # close_from_lab_results and closure.json is written; promotion to
    # verified still requires a receipt + explicit subject match.
    lab_results_path: Path | None = None
    lab_bindings: tuple[Mapping[str, str], ...] = ()
    # Trusted lab receipt keyring {key_id: material}; None -> ECHOLAB_KEY_* env.
    # Without trusted keys, closure fails closed (no verified promotions).
    lab_trusted_keys: Mapping[str, str] | None = None
    lab_max_receipt_age_seconds: int | None = None
    node_bin: str = "node"


@dataclass
class EchoSpiderResult:
    summary: dict[str, Any]
    artifacts: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"summary": self.summary, "artifacts": self.artifacts}


def _run(cmd: Sequence[str], timeout: int = 300) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            list(cmd), capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode(errors="replace") if isinstance(
            exc.stdout, bytes) else str(exc.stdout or "")
        stderr = exc.stderr.decode(errors="replace") if isinstance(
            exc.stderr, bytes) else str(exc.stderr or "")
        return 124, stdout, stderr + "\nprocess timeout"
    except OSError as exc:
        return 127, "", "%s: %s" % (type(exc).__name__, exc)


def classify_lab_failure(stage: str, output: str) -> dict[str, Any]:
    text = output.lower()
    rules = (
        ("missing_dependency", ("dependency missing", "requires plugin",
                                "plugin dependency", "missing required plugin")),
        ("license_gate", ("license required", "license key", "premium license",
                           "subscription required")),
        ("php_extension_missing", ("undefined function", "extension missing",
                                    "required php extension", "class not found")),
        ("setup_gate", ("setup required", "setup wizard", "finish setup",
                         "configuration required")),
        ("resource_limit", ("timed out", "timeout", "out of memory",
                             "resource limit")),
        ("activation_fatal", ("fatal error", "parse error", "activation failed")),
    )
    failure_code = next((code for code, needles in rules
                         if any(needle in text for needle in needles)),
                        "worker_failed" if stage == "explore" else
                        "activation_failed" if stage == "activate" else
                        "baseline_failed")
    return {
        "failure_code": failure_code,
        "stage": stage,
        "quarantine_recommended": failure_code in {
            "activation_fatal", "resource_limit"},
        "details": output[-500:],
    }


def candidate_matches_label(candidate: Mapping[str, Any], label: Mapping[str, Any]) -> bool:
    """Exact-token handler match between a static candidate and a label.

    The candidate's entrypoint id/callback must equal the label's ajax
    action (optionally wp_ajax_-prefixed) as a whole token. The previous
    substring test ("save" in any id) joined unrelated candidates.
    """
    entry = candidate.get("entrypoint") or {}
    action = str(label.get("ajax_action") or "").strip()
    handler = str(label.get("handler") or "").strip()
    targets = {action} if action else set()
    if handler:
        targets.add(handler)
        if handler.startswith("wp_ajax_nopriv_"):
            targets.add(handler[len("wp_ajax_nopriv_"):])
            targets.add("wp_ajax_" + handler[len("wp_ajax_nopriv_"):])
        elif handler.startswith("wp_ajax_"):
            targets.add(handler[len("wp_ajax_"):])
    if not targets:
        return False
    tokens = {
        str(entry.get("id") or "").strip(),
        str(entry.get("callback") or "").strip(),
    }
    tokens.discard("")
    for token in tokens:
        if token in targets:
            return True
        # id may itself be the full hook name or a bare action
        bare = token
        for prefix in ("wp_ajax_nopriv_", "wp_ajax_"):
            if bare.startswith(prefix):
                bare = bare[len(prefix):]
                break
        if bare in targets:
            return True
    return False


def _load_static_candidates(findings_path: Path | None) -> tuple[list[dict[str, Any]], list[str]]:
    if findings_path is None or not Path(findings_path).is_file():
        return [], []
    from .scanner_bridge import findings_to_candidates, load_findings

    findings = load_findings(findings_path)
    return findings_to_candidates(findings)


def _obligation_for_label(plugin: str, version: str, label: Mapping[str, Any],
                          static_candidate: Mapping[str, Any] | None) -> ObligationSpec:
    entry = {"kind": "ajax", "id": str(label.get("ajax_action") or "")}
    source = {"path": str(label.get("state_url") or "")}
    sink = {"target": str(label.get("handler") or "")}
    subject = (
        plugin,
        version,
        json.dumps(entry, sort_keys=True),
        json.dumps(source, sort_keys=True),
        json.dumps(sink, sort_keys=True),
    )
    refs = [f"echospider:{label.get('label')}:{label.get('role')}:{label.get('ajax_action')}"]
    if static_candidate is not None:
        for ref in static_candidate.get("evidence_refs") or []:
            refs.append(str(ref))
    return ObligationSpec(
        obligation_id=_id("obligation", *subject),
        kind="authorization",
        subject_refs=subject,
        requirement=(
            f"role {label.get('role')} obtained a nonce for admin handler "
            f"{label.get('handler')}"
        ),
        signal="echospider_exposure",
        evidence_refs=tuple(refs),
    )


def join_labels_with_static(
    labels: Iterable[Mapping[str, Any]],
    static_candidates: Sequence[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    joined: list[dict[str, Any]] = []
    obligations: list[dict[str, Any]] = []
    for label in labels:
        matches = []
        for cand in static_candidates:
            if candidate_matches_label(cand, label):
                matches.append(cand)
        static_id = ""
        if matches:
            static_id = str(matches[0].get("candidate_id") or "")
        record = {
            "schema_version": "1.0.0",
            "record_type": "echospider_join",
            "plugin_slug": label.get("plugin_slug", ""),
            "plugin_version": label.get("plugin_version", ""),
            "label": label.get("label", ""),
            "role": label.get("role", ""),
            "handler": label.get("handler", ""),
            "ajax_action": label.get("ajax_action", ""),
            "static_candidate_id": static_id,
            "static_candidate_count": len(matches),
            "signal_level": "candidate",
            "label_record": dict(label),
        }
        joined.append(seal(record))
        plugin = str(label.get("plugin_slug") or "")
        version = str(label.get("plugin_version") or "")
        match = matches[0] if matches else None
        spec = _obligation_for_label(plugin, version, label, match)
        obligations.append(obligation_candidate(spec))
    return joined, obligations


def _build_claim_graph(labels: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    nodes: list[Node] = []
    edges: list[Edge] = []
    for label in labels:
        role = str(label.get("role") or "unknown")
        action = str(label.get("ajax_action") or "")
        principal_id = _id("principal", role)
        resource_id = _id("resource", "ajax", action)
        observation_id = _id("observation", "echospider", label.get("label"), role, action)
        nodes.append(Node(principal_id, "principal", role, {"role": role}))
        nodes.append(Node(resource_id, "resource", action, {"resource_kind": "ajax_action"}))
        nodes.append(Node(observation_id, "observation", str(label.get("label")),
                          {"signal_level": "candidate", "handler": label.get("handler", "")}))
        edges.append(Edge(_id("edge", "observes", observation_id, resource_id),
                          "observes", observation_id, resource_id,
                          {"plugin_slug": label.get("plugin_slug", "")}))
        edges.append(Edge(_id("edge", "observes", observation_id, principal_id),
                          "observes", observation_id, principal_id,
                          {"plugin_slug": label.get("plugin_slug", "")}))
        edges.append(Edge(_id("edge", "exposes", principal_id, resource_id),
                          "exposes", principal_id, resource_id,
                          {"plugin_slug": label.get("plugin_slug", "")}))
    return build_graph(nodes, edges)


def _write_jsonl(path: Path, records: Iterable[Mapping[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for record in records:
            fh.write(json.dumps(record, sort_keys=True) + "\n")


def _specs_for_labels(labels, static_candidates) -> list[ObligationSpec]:
    """Rebuild the ObligationSpecs join_labels_with_static would emit."""
    specs: list[ObligationSpec] = []
    for label in labels:
        matches = [c for c in static_candidates
                   if candidate_matches_label(c, label)]
        specs.append(_obligation_for_label(
            str(label.get("plugin_slug") or ""),
            str(label.get("plugin_version") or ""),
            label, matches[0] if matches else None))
    return specs


def _bindings_for_lab(lab_results, specs, explicit_bindings=()):
    """Explicit bindings win; otherwise bind by subject fingerprint match."""
    from .closure import _lab_subject_fingerprint, _spec_fingerprint
    bindings = [dict(b) for b in explicit_bindings]
    bound = {str(b.get("lab_id") or "") for b in bindings}
    spec_by_fp = {}
    for spec in specs:
        spec_by_fp.setdefault(_spec_fingerprint(spec), spec)
    for index, result in enumerate(lab_results):
        lab_id = str(result.get("lab_id") or f"result[{index}]")
        if lab_id in bound:
            continue
        spec = spec_by_fp.get(_lab_subject_fingerprint(result))
        if spec is not None:
            bindings.append({"lab_id": lab_id,
                             "obligation_id": spec.obligation_id})
            bound.add(lab_id)
    return bindings


def run_echospider_pipeline(config: EchoSpiderConfig) -> EchoSpiderResult:
    out_dir = Path(config.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    _resolved = resolve_daemon(config.daemon_path)
    if _resolved is None:
        _s: dict[str, Any] = {"plugin_slug": config.plugin_slug, "plugin_version": config.plugin_version,
            "status": "unavailable", "echospider": "unavailable",
            "reason": "echospider daemon not found: set WP_AUDIT_ECHOSPIDER_BIN, put echospider on PATH, or build tools/echospider/daemon from source (see tools/echospider/README.md)", "steps": []}
        _path = out_dir / "summary.json"
        _path.write_text(json.dumps(_s, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return EchoSpiderResult(summary=_s, artifacts={"summary": str(_path), "out_dir": str(out_dir)})
    config.daemon_path = _resolved
    if config.worker_path is None:
        config.worker_path = resolve_worker()
    config.container = resolve_container(config.container)
    governor = SafetyGovernor()
    governor.check_target(config.base_url)
    if config.baseline_url:
        governor.check_target(config.baseline_url)
        if config.baseline_url.rstrip("/") == config.base_url.rstrip("/"):
            raise ValueError("baseline_url must be a separate plugin-free sandbox")
    summary: dict[str, Any] = {
        "plugin_slug": config.plugin_slug,
        "plugin_version": config.plugin_version,
        "steps": [],
    }
    artifacts: dict[str, str] = {}
    isolation_required = config.plugin_zip is not None or config.interact
    snapshot = None

    def blocked_result(reason: str) -> EchoSpiderResult:
        summary["status"] = "blocked_setup"
        summary["steps"].append({
            "step": "state_isolation", "success": False,
            "failure_code": "snapshot_restore_provider_missing",
            "reason": reason,
        })
        path = out_dir / "summary.json"
        path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
        artifacts["summary"] = str(path)
        artifacts["out_dir"] = str(out_dir)
        return EchoSpiderResult(summary=summary, artifacts=artifacts)

    if config.interact:
        return blocked_result(
            "interactive form canaries require a per-attempt reset provider; mode is disabled")
    if isolation_required and (not callable(config.state_snapshot)
                               or not callable(config.state_restore)):
        return blocked_result(
            "plugin activation/canary interaction requires local snapshot and restore callbacks")
    if isolation_required:
        try:
            snapshot = config.state_snapshot()
        except Exception as exc:
            return blocked_result(
                "local baseline snapshot failed: %s: %s" % (
                    type(exc).__name__, exc))
        if (not isinstance(snapshot, dict) or not snapshot.get("snapshot_id")
                or not snapshot.get("state_hash")):
            return blocked_result(
                "snapshot callback must bind snapshot_id and state_hash")

    def restore_isolation() -> bool:
        if not isolation_required:
            return True
        try:
            receipt = config.state_restore(snapshot)
        except Exception as exc:
            receipt = {"error": "%s: %s" % (type(exc).__name__, exc)}
        verified = bool(
            isinstance(receipt, dict)
            and receipt.get("restored") is True
            and receipt.get("snapshot_id") == snapshot["snapshot_id"]
            and receipt.get("state_hash") == snapshot["state_hash"])
        summary["isolation"] = {"verified": verified, "receipt": receipt}
        return verified

    baseline_events: list[dict[str, Any]] | None = None
    baseline_path = out_dir / "baseline_events.jsonl"
    if config.baseline_url:
        baseline_role_dir = out_dir / "baseline_roles"
        baseline_role_dir.mkdir(exist_ok=True)
        baseline_roles = tuple(
            role for role in config.roles
            if not role.startswith("custom:"))
        baseline_cmd = [
            str(config.daemon_path), "explore",
            "--base-url", config.baseline_url,
            "--plugin", "echospider-baseline",
            "--version", "baseline",
            "--roles", ",".join(baseline_roles),
            "--worker", str(config.worker_path),
            "--out", str(baseline_path),
            "--outdir", str(baseline_role_dir),
            "--path", config.path,
            "--budget-ms", str(config.budget_ms),
        ]
        if config.accounts_path is not None:
            baseline_cmd += ["--accounts", str(config.accounts_path)]
        rc, stdout, stderr = _run(baseline_cmd, timeout=600)
        baseline_ok = rc == 0 and baseline_path.is_file()
        summary["steps"].append({
            "step": "baseline_explore", "success": baseline_ok,
            "stdout": stdout.strip()[-300:], "stderr": stderr.strip()[:300],
            **({} if baseline_ok else classify_lab_failure(
                "baseline", stdout + "\n" + stderr)),
        })
        if baseline_ok:
            baseline_events = load_events(baseline_path)
            artifacts["baseline_events"] = str(baseline_path)
            summary["baseline_validation"] = validate_events(baseline_events)
        else:
            summary["baseline_validation"] = {
                "valid": False, "count": 0,
                "errors": ["baseline unavailable; target observations unresolved"],
            }
    else:
        summary["steps"].append({
            "step": "baseline_explore", "success": False,
            "status": "not_configured",
        })

    activation_events: list[dict[str, Any]] = []
    if config.plugin_zip is not None:
        act_out = out_dir / "activation.jsonl"
        cmd = [
            str(config.daemon_path), "activate",
            "--container", config.container,
            "--plugin-zip", str(config.plugin_zip),
            "--slug", config.plugin_slug,
            "--version", config.plugin_version,
            "--out", str(act_out),
        ]
        rc, out, err = _run(cmd)
        summary["steps"].append({
            "step": "activate", "success": rc == 0,
            "stdout": out.strip()[:300], "stderr": err.strip()[:300],
            **({} if rc == 0 else classify_lab_failure(
                "activate", out + "\n" + err)),
        })
        if act_out.is_file():
            activation_events = load_events(act_out)
            artifacts["activation"] = str(act_out)
        if rc != 0:
            isolation_ok = restore_isolation()
            summary["status"] = "failed" if isolation_ok else "isolation_failed"
            return EchoSpiderResult(summary=summary, artifacts=artifacts)

    events_path = out_dir / "events.jsonl"
    role_out_dir = out_dir / "roles"
    role_out_dir.mkdir(exist_ok=True)
    cmd = [
        str(config.daemon_path), "explore",
        "--base-url", config.base_url,
        "--plugin", config.plugin_slug,
        "--version", config.plugin_version,
        "--roles", ",".join(config.roles),
        "--worker", str(config.worker_path),
        "--out", str(events_path),
        "--outdir", str(role_out_dir),
        "--path", config.path,
        "--budget-ms", str(config.budget_ms),
    ]
    if config.accounts_path is not None:
        cmd += ["--accounts", str(config.accounts_path)]
    if config.interact:
        cmd += ["--interact"]
    if config.discover_roles:
        cmd += ["--discover-roles"]
    rc, out, err = _run(cmd, timeout=600)
    summary["steps"].append({
        "step": "explore", "success": rc == 0,
        "stdout": out.strip()[-400:], "stderr": err.strip()[:400],
        **({} if rc == 0 else classify_lab_failure(
            "explore", out + "\n" + err)),
    })
    if rc != 0 or not events_path.is_file():
        isolation_ok = restore_isolation()
        summary["status"] = "failed"
        if not isolation_ok:
            summary["status"] = "isolation_failed"
        return EchoSpiderResult(summary=summary, artifacts=artifacts)

    isolation_ok = restore_isolation()
    if not isolation_ok:
        baseline_events = None

    target_events, attribution = attribute_events_to_baseline(
        load_events(events_path), baseline_events)
    events = activation_events + target_events
    attributed_path = out_dir / "attributed_events.jsonl"
    _write_jsonl(attributed_path, events)
    artifacts["raw_events"] = str(events_path)
    artifacts["events"] = str(attributed_path)
    summary["baseline_attribution"] = attribution
    validation = validate_events(events)
    summary["validation"] = validation
    summary["event_summary"] = summarize_events(events)
    labels = (label_events(events, plugin_slug=config.plugin_slug)
              if isolation_ok else [])

    labels_path = out_dir / "labels.jsonl"
    _write_jsonl(labels_path, labels)
    artifacts["labels"] = str(labels_path)

    static_candidates, unknown = _load_static_candidates(config.findings_path)
    joined, obligations = join_labels_with_static(labels, static_candidates)
    # Optional closure: bind supplied isolated-lab results to the obligations
    # above. Only runs when lab results are explicitly provided; obligations
    # written WITHOUT closure remain candidate signals.
    closure_summary: dict[str, Any] | None = None
    if config.lab_results_path is not None and Path(config.lab_results_path).is_file():
        try:
            from .closure import close_from_lab_results
            raw_lab = json.loads(Path(config.lab_results_path).read_text(encoding="utf-8"))
            lab_list = raw_lab.get("results") if isinstance(raw_lab, dict) else raw_lab
            if isinstance(lab_list, list) and lab_list:
                specs = _specs_for_labels(labels, static_candidates)
                bindings = _bindings_for_lab(lab_list, specs, config.lab_bindings)
                _graph, _records, closure = close_from_lab_results(
                    lab_list, specs, bindings,
                    trusted_keys=config.lab_trusted_keys,
                    max_receipt_age_seconds=config.lab_max_receipt_age_seconds)
                closure_summary = dict(closure.summary)
                closure_path = out_dir / "closure.json"
                closure_path.write_text(
                    json.dumps(closure.to_dict(), indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")
                artifacts["closure"] = str(closure_path)
        except Exception as exc:  # closure failure must not lose artifacts
            closure_summary = {"error": "%s: %s" % (type(exc).__name__, exc)}
    joined_path = out_dir / "joined_candidates.jsonl"
    obligations_path = out_dir / "obligations.jsonl"
    _write_jsonl(joined_path, joined)
    _write_jsonl(obligations_path, obligations)
    artifacts["joined_candidates"] = str(joined_path)
    artifacts["obligations"] = str(obligations_path)

    graph = _build_claim_graph(labels)
    graph_path = out_dir / "claim_graph.json"
    graph_path.write_text(json.dumps(graph, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    artifacts["claim_graph"] = str(graph_path)

    summary.update({
        "status": ("isolation_failed" if not isolation_ok else
                   "ok" if attribution["available"] else "incomplete_baseline"),
        "events": len(events),
        "labels": len(labels),
        "static_candidates": len(static_candidates),
        "static_join_matches": sum(1 for j in joined if j.get("static_candidate_id")),
        "obligations": len(obligations),
        "closure_verified": (closure_summary or {}).get("verified", 0),
        "closure_refuted": (closure_summary or {}).get("refuted", 0),
        "unknown_static": unknown[:10],
        "echospider": "ran", "daemon_path": str(config.daemon_path), "container": config.container,
    })
    summary_path = out_dir / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    artifacts["summary"] = str(summary_path)
    artifacts["out_dir"] = str(out_dir)
    return EchoSpiderResult(summary=summary, artifacts=artifacts)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="echospider-pipeline")
    p.add_argument("--base-url", default="http://localhost:8089")
    p.add_argument("--baseline-url", default=None,
                   help="separate plugin-free local WordPress/WooCommerce lab")
    p.add_argument("--plugin", required=True)
    p.add_argument("--version", default="0.0.0")
    p.add_argument("--out", required=True)
    p.add_argument("--daemon", default=None)
    p.add_argument("--worker", default=None)
    p.add_argument("--roles", default=(
        "anonymous,subscriber,contributor,author,editor,customer,"
        "shop_manager,administrator"))
    p.add_argument("--discover-roles", dest="discover_roles",
                   action="store_true", default=True)
    p.add_argument("--no-discover-roles", dest="discover_roles",
                   action="store_false")
    p.add_argument("--accounts", default=None)
    p.add_argument("--path", default="/")
    p.add_argument("--budget-ms", type=int, default=60000)
    p.add_argument("--interact", action="store_true", default=False,
                   help="allow bounded canary form interactions in the disposable lab")
    p.add_argument("--container", default=None, help="lab container (default: WP_AUDIT_ECHOSPIDER_CONTAINER or resolver default)")
    p.add_argument("--plugin-zip", default=None)
    p.add_argument("--findings", default=None)
    p.add_argument("--lab-results", default=None,
                   help="isolated-lab results JSON for closure (optional)")
    p.add_argument("--lab-max-age-seconds", type=int, default=None,
                   help="max lab receipt age in seconds (default 30 days)")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    cfg = EchoSpiderConfig(
        base_url=args.base_url,
        baseline_url=args.baseline_url,
        plugin_slug=args.plugin,
        plugin_version=args.version,
        out_dir=Path(args.out),
        roles=tuple(r.strip() for r in args.roles.split(",") if r.strip()),
        path=args.path,
        budget_ms=args.budget_ms,
        interact=args.interact,
        discover_roles=args.discover_roles,
        container=args.container,
        plugin_zip=Path(args.plugin_zip) if args.plugin_zip else None,
        findings_path=Path(args.findings) if args.findings else None,
        lab_results_path=Path(args.lab_results) if args.lab_results else None,
        lab_max_receipt_age_seconds=args.lab_max_age_seconds,
        accounts_path=Path(args.accounts) if args.accounts else None,
    )
    if args.daemon:
        cfg.daemon_path = Path(args.daemon)
    if args.worker:
        cfg.worker_path = Path(args.worker)
    result = run_echospider_pipeline(cfg)
    print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    return 0 if result.summary.get("status") == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
