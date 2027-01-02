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
import re
import sqlite3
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
    state_observe: Callable[[str], dict[str, Any]] | None = None
    state_provider: Any = None
    wp_root: Path | None = None
    plugin_zip: Path | None = None
    findings_path: Path | None = None
    # Cog4 OPEN candidates (audit P0-2): SQLite gates.db path and/or
    # already-loaded candidate_paths rows (id/class_id/canonical_file/
    # line/source_node/sink_node/hook/metadata_json) to join alongside
    # Go scanner findings. Candidate-signal only until receipt closure.
    cog4_db_path: Path | None = None
    cog4_candidates: Sequence[Mapping[str, Any]] | None = None
    exclude_candidate_ids: frozenset[str] = frozenset()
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


def _persist_summary(out_dir: Path, summary: dict[str, Any],
                     artifacts: dict[str, Any]) -> Path:
    """Write summary.json on every exit path (incl. failures).

    Previously failed runs returned without summary.json, leaving only
    activation.jsonl to diagnose from -- 10 spider failures looked like
    'failed, no reason'.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "summary.json"
    try:
        path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        artifacts["summary"] = str(path)
    except OSError:
        pass
    return path


def required_plugins_for_zip(plugin_zip: Any) -> list[str]:
    """Parse the `Requires Plugins:` header from a plugin ZIP (fail-soft).

    WordPress stores required companion plugins in the main file header.
    EchoSpider previously discovered missing prerequisites (woocommerce,
    elementor, ultimate-member) only as silent activation failures.
    """
    import zipfile as _zipfile
    try:
        with _zipfile.ZipFile(str(plugin_zip)) as zf:
            names = [n for n in zf.namelist() if n.lower().endswith('.php')]
            # Main file is shallowest first; take the first header found.
            names.sort(key=lambda n: (n.count('/'), n))
            for name in names[:40]:
                try:
                    head = zf.read(name)[:32768].decode('utf-8', 'ignore')
                except Exception:
                    continue
                m = re.search(r'Requires Plugins:\s*([^\r\n\*]+)', head, re.IGNORECASE)
                if m:
                    slugs = re.findall(r'[a-z0-9]+(?:-[a-z0-9]+)*', m.group(1).lower())
                    return [s for s in slugs if s not in ('requires', 'plugins')]
    except Exception:
        return []
    return []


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



def _norm_action(raw: str) -> str:
    s = str(raw or "").strip()
    for prefix in ("wp_ajax_nopriv_", "wp_ajax_"):
        if s.startswith(prefix):
            return s[len(prefix):]
    return s


def _norm_kind(raw: str) -> str:
    k = str(raw or "").strip().lower()
    mapping = {
        "ajax_priv": "ajax", "ajax_nopriv": "ajax", "admin_post_priv": "admin_post",
        "admin_post_nopriv": "admin_post", "rest_explicit": "rest",
        "block_render": "block",
    }
    return mapping.get(k, k)


def _route_template(raw: str) -> str:
    import re as _re
    s = str(raw or "").strip()
    # Normalize WP REST placeholders: (?P<x>...) and <...>/[...]/ {x} -> {}
    s = _re.sub(r"\(\?P<[^>]+>[^)]*\)", "{}", s)
    s = _re.sub(r"\{[^}]+\}", "{}", s)
    s = _re.sub(r"\[[^\]]+\]", "{}", s)
    return s.rstrip("/")


def match_quality(candidate: Mapping[str, Any], label: Mapping[str, Any]) -> float:
    """Exact-id match quality in {0, 0.3 substring, 0.6 callback, 0.9 route, 1.0 exact}.

    Replaces the old substring-only matcher which matched action 'save'
    against 'save_all_settings' (false joins).
    """
    entry = candidate.get("entrypoint") or {}
    ckind = _norm_kind(str(entry.get("kind") or ""))
    label_ep = label.get("entrypoint") or {}
    lkind = _norm_kind(str(label_ep.get("kind") or ("ajax" if label.get("ajax_action") else "")))
    cid = str(entry.get("id") or "")
    # ajax_action is canonical for ajax labels; entrypoint.id may be stale.
    lid = str(label.get("ajax_action") or label_ep.get("ajax_action") or label_ep.get("id") or label.get("handler") or "")
    # Kind must agree when both sides specify one (ajax family collapses).
    if ckind and lkind and not ({"ajax", "ajax_priv", "ajax_nopriv"} >= {ckind, lkind}):
        if ckind != lkind:
            return 0.0
    if ckind in {"ajax", "admin_post", ""} or lkind in {"ajax", "admin_post", ""}:
        if _norm_action(cid) and _norm_action(cid) == _norm_action(lid):
            return 1.0
    if ckind == "rest" or lkind == "rest":
        croutes = [str(entry.get("route") or cid)]
        lroute = str(label_ep.get("route") or lid)
        if _route_template(lroute) and any(_route_template(r) == _route_template(lroute) for r in croutes):
            return 0.9
    # Callback equality (weaker).
    callback = str(entry.get("callback") or "")
    handler = str(label.get("handler") or label_ep.get("handler") or "")
    if callback and handler and (callback == handler or callback == _norm_action(handler) or handler.endswith(callback)):
        return 0.6
    # Last-resort substring (explicitly weak; never sole strong evidence).
    if lid and cid and (lid in cid or cid in lid):
        return 0.3
    return 0.0


def candidate_matches_label(candidate: Mapping[str, Any], label: Mapping[str, Any]) -> bool:
    # Exact-only join predicate: the 0.3 substring tier is recorded by
    # join_labels_with_static as a weak_match but must never count as a
    # match (save vs save_all_settings false joins).
    return match_quality(candidate, label) >= 0.6


_ROLE_SCORE = {
    "anonymous": 1.0, "subscriber": 0.85, "customer": 0.85,
    "contributor": 0.7, "author": 0.7, "editor": 0.55, "shop_manager": 0.55,
    "administrator": 0.0, "admin": 0.0,
}


def _guard_score(candidate: Mapping[str, Any]) -> tuple[float, str]:
    guards = candidate.get("guards_observed") or []
    dominating = [g for g in guards if isinstance(g, Mapping) and g.get("dominates")]
    traps_or_missing = [g for g in guards if isinstance(g, Mapping) and not g.get("dominates")]
    if dominating:
        return 0.2, "guarded"
    if traps_or_missing:
        return 0.7, "unguarded_or_trap_only"
    return 0.5, "unknown"


def _join_strength(candidate: Mapping[str, Any], label: Mapping[str, Any], quality: float) -> tuple[float, str, str]:
    dyn = float(label.get("confidence") or 0.5)
    role = str(label.get("role") or "unknown").lower()
    role_score = _ROLE_SCORE.get(role, 0.5)
    guard_score, verdict = _guard_score(candidate)
    strength = quality * (0.35 * guard_score + 0.4 * dyn + 0.25 * role_score)
    if quality <= 0:
        level = "no_match"
    elif strength >= 0.75:
        level = "corroborated"
    elif strength >= 0.5:
        level = "candidate"
    else:
        level = "weak_match"
    return round(float(strength), 3), level, verdict
def _load_static_candidates(findings_path: Path | None) -> tuple[list[dict[str, Any]], list[str]]:
    if findings_path is None or not Path(findings_path).is_file():
        return [], []
    from .scanner_bridge import findings_to_candidates, load_findings

    findings = load_findings(findings_path)
    return findings_to_candidates(findings)

def _cog4_canonical_fingerprint(canonical_file: Any, line: Any, sink_symbol: Any, vuln_class: Any) -> str:
    """Mirror wp_audit_harness.pipeline._canonical_fingerprint (read-only
    reference): sha256(canonical_file|line|normalized_sink|class)[:24]."""
    sink = re.sub(r"\s+", " ", str(sink_symbol or "").strip().lower()).split("(")[0].strip()
    cleaned = str(canonical_file or "").replace("\\", "/").lstrip("./")
    canon_file = "/".join(p for p in cleaned.split("/") if p not in ("", "."))
    return hashlib.sha256(
        f"{canon_file}|{int(line or 0)}|{sink}|{str(vuln_class or '').lower()}".encode("utf-8")
    ).hexdigest()[:24]


def _candidate_fingerprint(candidate: Mapping[str, Any]) -> str:
    ann = candidate.get("annotations") if isinstance(candidate.get("annotations"), Mapping) else {}
    fp = candidate.get("_canonical_fingerprint") or ann.get("_canonical_fingerprint")
    if fp:
        return str(fp)
    sink = candidate.get("sink") if isinstance(candidate.get("sink"), Mapping) else {}
    source = candidate.get("source") if isinstance(candidate.get("source"), Mapping) else {}
    entry = candidate.get("entrypoint") if isinstance(candidate.get("entrypoint"), Mapping) else {}
    file = sink.get("site") or sink.get("file") or source.get("path") or ""
    line = sink.get("line") or entry.get("line") or 1
    cls = str(candidate.get("vuln_class_hint") or candidate.get("class_id")
              or candidate.get("vuln_class") or "").lower().replace(" ", "_")
    return _cog4_canonical_fingerprint(str(file), int(line or 1),
                                       str(sink.get("target") or sink.get("name") or "sink"), cls)


def _cog4_guards(metadata: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Dominating guards stay dominating; observed non-dominating guards
    are preserved as traps (never upgraded). Permission callbacks alone
    do not dominate."""
    guards: list[dict[str, Any]] = []

    def walk(obj: Any, path: str) -> None:
        if isinstance(obj, Mapping):
            if obj.get("dominates") is True or obj.get("dominates_sink") is True:
                guards.append({"dominates": True, "source": path,
                               "type": str(obj.get("type") or obj.get("kind")
                                           or obj.get("guard") or "dominating_guard")})
            for key, value in obj.items():
                walk(value, f"{path}.{key}")
        elif isinstance(obj, (list, tuple)):
            for idx, value in enumerate(obj):
                walk(value, f"{path}[{idx}]")

    meta = metadata if isinstance(metadata, Mapping) else {}
    walk(meta, "metadata")
    for guard in meta.get("guards_observed") or []:
        if isinstance(guard, Mapping):
            entry = {"dominates": bool(guard.get("dominates") or guard.get("dominates_sink")),
                     "type": str(guard.get("type") or "guard")}
            if entry not in guards:
                guards.append(entry)
    if meta.get("guarded") is True and not guards:
        guards.append({"dominates": True, "type": "guarded_flag"})
    return guards


def _cog4_entrypoint(hook_text: Any, metadata: Mapping[str, Any]) -> dict[str, Any]:
    hook = str(hook_text or "").strip()
    meta_ep = metadata.get("entrypoint") if isinstance(metadata.get("entrypoint"), Mapping) else {}
    route = str(metadata.get("route") or meta_ep.get("route") or "")
    callback = str(metadata.get("entry_callback") or metadata.get("callback")
                   or meta_ep.get("callback") or "")
    nopriv = bool(metadata.get("nopriv") or meta_ep.get("nopriv")) or "nopriv" in hook.lower()
    base: dict[str, Any] = {"hook": hook, "callback": callback}
    if hook.startswith("wp_ajax_nopriv_"):
        return {**base, "kind": "ajax_nopriv", "id": hook[len("wp_ajax_nopriv_"):], "nopriv": True}
    if hook.startswith("wp_ajax_"):
        return {**base, "kind": "ajax_priv", "id": hook[len("wp_ajax_"):], "nopriv": False}
    if hook.startswith("admin_post_nopriv_"):
        return {**base, "kind": "admin_post_nopriv", "id": hook[len("admin_post_nopriv_"):], "nopriv": True}
    if hook.startswith("admin_post_"):
        return {**base, "kind": "admin_post_priv", "id": hook[len("admin_post_"):], "nopriv": False}
    if route or "register_rest_route" in hook or hook.startswith("/wp-json"):
        rid = route or hook
        return {**base, "kind": "rest", "id": rid, "route": rid, "nopriv": nopriv}
    if meta_ep.get("id") or meta_ep.get("kind"):
        return {**base, "kind": str(meta_ep.get("kind") or ""), "id": str(meta_ep.get("id") or hook),
                "nopriv": nopriv, **({"route": route} if route else {})}
    if hook and re.fullmatch(r"[A-Za-z0-9_\-/]+", hook):
        if "/" in hook:
            return {**base, "kind": "rest", "id": hook, "route": hook, "nopriv": nopriv}
        return {**base, "kind": "ajax_nopriv" if nopriv else "ajax_priv", "id": hook, "nopriv": nopriv}
    return {**base, "kind": "", "id": hook, "nopriv": nopriv}


def cog4_rows_to_candidates(rows: Iterable[Any], plugin_slug: str = "",
                            plugin_version: str = "") -> list[dict[str, Any]]:
    """Adapt Cog4 candidate_paths rows (or Cog5-shaped rows) to the
    static-candidate shape join_labels_with_static already consumes.
    Rows are OPEN candidates only; callers filter by status."""
    candidates: list[dict[str, Any]] = []
    for raw in rows or []:
        if isinstance(raw, Mapping):
            row = dict(raw)
        else:
            try:
                row = dict(raw)
            except (TypeError, ValueError):
                continue
        try:
            metadata = json.loads(row.get("metadata_json") or "{}")
        except (json.JSONDecodeError, TypeError):
            metadata = row.get("metadata") if isinstance(row.get("metadata"), Mapping) else {}
        if not isinstance(metadata, Mapping):
            metadata = {}
        file = str(row.get("canonical_file") or row.get("sink_file") or row.get("file") or "")
        line = int(row.get("line") or row.get("sink_line") or 1)
        sink_symbol = str(row.get("sink_node") or row.get("sink_symbol") or row.get("sink") or "sink")
        class_id = str(row.get("class_id") or row.get("vuln_class") or row.get("class") or "unknown")
        hook_text = str(row.get("hook") or row.get("entry_point") or row.get("entrypoint") or "")
        if isinstance(row.get("entrypoint"), Mapping):
            hook_text = hook_text or str((row.get("entrypoint") or {}).get("id") or "")
        orig_id = str(row.get("id") or row.get("path_id") or "")
        entrypoint = _cog4_entrypoint(hook_text, metadata)
        guards = _cog4_guards(metadata)
        fp = _cog4_canonical_fingerprint(file, line, sink_symbol, class_id)
        auth_context = str(metadata.get("auth_context") or row.get("auth_context") or "")
        if entrypoint.get("nopriv") or auth_context.lower() in {"unauthenticated", "anonymous", "nopriv"}:
            auth_context = "unauthenticated"
        refs = [f"cog4:{orig_id}"] if orig_id else []
        for ref in metadata.get("evidence_refs") or row.get("evidence_refs") or []:
            if str(ref) not in refs:
                refs.append(str(ref))
        candidates.append({
            "candidate_id": f"cog4:{orig_id}" if orig_id else f"cog4:{fp}",
            "origin": "cog4_open",
            "cog4_candidate_id": orig_id,
            "plugin_slug": str(row.get("plugin_slug") or plugin_slug),
            "plugin_version": str(row.get("plugin_version") or plugin_version),
            "vuln_class_hint": class_id,
            "actor": "anonymous" if auth_context == "unauthenticated" else str(
                metadata.get("actor") or row.get("actor") or "unknown"),
            "entrypoint": entrypoint,
            "source": {"path": file, "kind": "request"},
            "sink": {"target": sink_symbol, "site": file, "kind": class_id, "line": line},
            "guards_observed": guards,
            "evidence_refs": refs,
            "static_confidence": float(metadata.get("static_confidence") or 0.5),
            "annotations": {
                "origin": "cog4_open",
                "origins": ["cog4_open"],
                "cog4_candidate_id": orig_id,
                "_canonical_fingerprint": fp,
                "canonical_file": file,
                "line": line,
                "normalized_sink": sink_symbol,
                "vuln_class": class_id,
                "hook": hook_text,
                "auth_context": auth_context,
                "permission_callback": str(metadata.get("permission_callback") or ""),
            },
        })
    return candidates


def load_cog4_open_candidates(db_path: Path | None) -> tuple[list[dict[str, Any]], list[str]]:
    """Load OPEN rows from a Cog4 gates.db candidate_paths table (read-only)."""
    if db_path is None or not Path(db_path).is_file():
        return [], []
    conn = sqlite3.connect(f"file:{Path(db_path)}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        try:
            rows = conn.execute(
                """
                SELECT id, class_id, canonical_file, line, source_node,
                       sink_node, hook, metadata_json
                FROM candidate_paths WHERE status = 'OPEN'
                ORDER BY class_id, canonical_file, line
                """
            ).fetchall()
        except sqlite3.Error:
            rows = conn.execute(
                """
                SELECT id, class_id, canonical_file, line, source_node,
                       sink_node, hook, '{}' AS metadata_json
                FROM candidate_paths WHERE status = 'OPEN'
                ORDER BY class_id, canonical_file, line
                """
            ).fetchall()
    except sqlite3.Error as exc:
        return [], [f"cog4_db unreadable: {exc}"]
    finally:
        conn.close()
    return [dict(r) for r in rows], []


def merge_join_candidates(*sources: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Dedupe join sources by canonical fingerprint
    (canonical_file,line,normalized_sink,class); merged rows keep every
    contributing candidate id under annotations.merged_candidate_ids."""
    merged: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for source in sources:
        for cand in source or []:
            if not isinstance(cand, Mapping):
                continue
            fp = _candidate_fingerprint(cand)
            record = dict(cand)
            ann = dict(record.get("annotations") or {}) if isinstance(record.get("annotations"), Mapping) else {}
            ann.setdefault("_canonical_fingerprint", fp)
            record["annotations"] = ann
            if fp in merged:
                existing = merged[fp]
                eann = existing["annotations"]
                ids = list(eann.get("merged_candidate_ids") or [existing.get("candidate_id")])
                if record.get("candidate_id") and record["candidate_id"] not in ids:
                    ids.append(str(record["candidate_id"]))
                eann["merged_candidate_ids"] = ids
                origins = list(eann.get("origins") or [existing.get("origin")])
                origin = str(record.get("origin") or ann.get("origin") or "")
                if origin and origin not in origins:
                    origins.append(origin)
                eann["origins"] = origins
                refs = list(existing.get("evidence_refs") or [])
                for ref in record.get("evidence_refs") or []:
                    if str(ref) not in refs:
                        refs.append(str(ref))
                existing["evidence_refs"] = refs
                continue
            ann.setdefault("merged_candidate_ids", [str(record.get("candidate_id") or "")])
            ann.setdefault("origins", [str(record.get("origin") or "unknown")])
            merged[fp] = record
            order.append(fp)
    return [merged[fp] for fp in order]


def _subject_for_label(plugin: str, version: str, label: Mapping[str, Any]) -> tuple[str, tuple[str, ...]]:
    ep = label.get("entrypoint") or {}
    kind = _norm_kind(str(ep.get("kind") or ("ajax" if label.get("ajax_action") else "direct")))
    entry_id = str(ep.get("id") or label.get("ajax_action") or label.get("handler") or "")
    entry = {"kind": kind, "id": entry_id}
    source = {"path": str(label.get("state_url") or ep.get("route") or "")}
    sink = {"target": str(label.get("handler") or ep.get("handler") or entry_id)}
    subject = (
        plugin,
        version,
        json.dumps(entry, sort_keys=True),
        json.dumps(source, sort_keys=True),
        json.dumps(sink, sort_keys=True),
    )
    return entry_id, subject


def _obligation_for_label(plugin: str, version: str, label: Mapping[str, Any],
                          static_candidate: Mapping[str, Any] | None) -> ObligationSpec:
    entry_id, subject = _subject_for_label(plugin, version, label)
    # Keep closure identity stable: obligation subject must equal a scanner
    # candidate's subject when joined, so closure fingerprints can match.
    if static_candidate is not None:
        cand_entry = static_candidate.get("entrypoint") or {}
        cand_sink = static_candidate.get("sink") or {}
        cand_subject = (
            plugin,
            version,
            json.dumps({"kind": cand_entry.get("kind"), "id": cand_entry.get("id")}, sort_keys=True),
            json.dumps({"path": (static_candidate.get("source") or {}).get("path", "")}, sort_keys=True),
            json.dumps({"target": cand_sink.get("target", "")}, sort_keys=True),
        )
        # Only reuse candidate subject if it semantically matches the label
        # entrypoint (same normalized id); else keep label subject (P1-6:
        # state_url is evidence, not identity).
        if _norm_action(str(cand_entry.get("id") or "")) == _norm_action(entry_id) or entry_id == "":
            subject = cand_subject
    refs = [f"echospider:{label.get('label')}:{label.get('role')}:{label.get('ajax_action') or entry_id}"]
    if static_candidate is not None:
        for ref in static_candidate.get("evidence_refs") or []:
            refs.append(str(ref))
    for eid in label.get("evidence_event_ids") or []:
        refs.append(f"event:{eid}")
    lbl = str(label.get("label") or "")
    if lbl in {"canary_reflected", "canary_executed"}:
        kind, requirement = "authorization", f"role {label.get('role')} can reach {label.get('handler') or entry_id} with reflected canary input"
    elif lbl == "sensitive_data_returned_to_low_role":
        kind, requirement = "confidentiality", f"role {label.get('role')} received sensitive data at {label.get('handler') or entry_id}"
    elif lbl == "setting_toggled_by_low_role":
        kind, requirement = "authorization", f"role {label.get('role')} toggled a setting at {label.get('handler') or entry_id}"
    elif lbl == "handler_unreachable_by_low_role":
        kind, requirement = "authorization", f"role {label.get('role')} must not reach {label.get('handler') or entry_id} (negative evidence)"
    elif lbl:
        kind, requirement = "authorization", f"role {label.get('role')} dynamically observed at {label.get('handler') or entry_id} ({lbl})"
    else:
        kind, requirement = "authorization", f"role {label.get('role')} obtained a nonce for admin handler {label.get('handler')}"
    return ObligationSpec(
        obligation_id=_id("obligation", *subject),
        kind=kind,
        subject_refs=subject,
        requirement=requirement,
        signal="echospider_exposure",
        evidence_refs=tuple(dict.fromkeys(refs)),
    )


_DYNAMIC_PROOF_LABELS = frozenset({
    "low_role_reached_handler", "anon_reachable_ajax_nopriv",
    "canary_reflected", "canary_executed",
    "sensitive_data_returned_to_low_role", "setting_toggled_by_low_role",
})


def lab_results_for_joins(
    joined: Iterable[Mapping[str, Any]],
    obligations: Iterable[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Closure-ready lab records for dynamically-reached joins (P0-5).

    Only strong dynamic labels corroborating an *unguarded* static candidate
    become lab results; closure still requires receipt + subject match, so
    this cannot fabricate verified violations from weak matches.
    """
    joined_list = list(joined or [])
    results: list[dict[str, Any]] = []
    bindings: list[dict[str, str]] = []
    for record in joined_list:
        if str(record.get("label") or "") not in _DYNAMIC_PROOF_LABELS:
            continue
        if str(record.get("signal_level") or "") not in {"corroborated", "candidate"}:
            continue
        if record.get("guard_verdict") == "guarded":
            continue
        cand_ids = record.get("matched_candidate_ids") or ([record.get("static_candidate_id")] if record.get("static_candidate_id") else [])
        if not cand_ids:
            continue
        subject = record.get("obligation_subject") or []
        if len(subject) != 5:
            continue
        lab_id = str(record.get("join_id") or _id("lab", record.get("plugin_slug"), record.get("handler"), record.get("role")))
        entry = json.loads(subject[2]) if subject[2] else {}
        source = json.loads(subject[3]) if subject[3] else {}
        sink = json.loads(subject[4]) if subject[4] else {}
        result: dict[str, Any] = {
            "lab_id": lab_id,
            "plugin_slug": str(record.get("plugin_slug") or ""),
            "plugin_version": str(record.get("plugin_version") or ""),
            "entrypoint": entry,
            "source": source,
            "sink": sink,
            "verdict": "confirmed",
            "source_kind": "echospider_dynamic",
            "label": record.get("label"),
            "role": record.get("role"),
            "join_strength": record.get("join_strength"),
            "annotations": {
                "join_label": {
                    "label": record.get("label"),
                    "role": record.get("role"),
                    "handler": record.get("handler"),
                    "signal_level": record.get("signal_level"),
                    "match_quality": record.get("match_quality"),
                    "guard_verdict": record.get("guard_verdict"),
                },
                "matched_candidate_ids": list(record.get("matched_candidate_ids") or []),
                "matched_candidate_origins": list(
                    (record.get("annotations") or {}).get("matched_origins") or []),
                "canonical_fingerprint": (record.get("annotations") or {}).get(
                    "canonical_fingerprint", ""),
            },
        }
        sealed = seal({k: v for k, v in result.items()})
        result["receipt"] = sealed.get("receipt", "")
        results.append(result)
        bindings.append({"lab_id": lab_id, "obligation_id": str(record.get("obligation_id") or "")})
    return results, bindings


def join_labels_with_static(
    labels: Iterable[Mapping[str, Any]],
    static_candidates: Sequence[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    joined: list[dict[str, Any]] = []
    obligations: list[dict[str, Any]] = []
    for label in labels:
        scored: list[tuple[float, float, str, dict[str, Any]]] = []  # strength, quality, level, cand
        for cand in static_candidates:
            quality = match_quality(cand, label)
            if quality <= 0:
                continue
            strength, level, verdict = _join_strength(cand, label, quality)
            scored.append((strength, quality, level, cand, verdict))
        scored.sort(key=lambda t: (-t[0], t[1], str(t[3].get("candidate_id") or "")))
        matches = [t[3] for t in scored]
        best_level = scored[0][2] if scored else "candidate"
        best_strength = scored[0][0] if scored else 0.0
        best_quality = scored[0][1] if scored else 0.0
        guard_verdict = scored[0][4] if scored else "unknown"
        static_id = str(matches[0].get("candidate_id") or "") if matches else ""
        plugin = str(label.get("plugin_slug") or "")
        version = str(label.get("plugin_version") or "")
        match = matches[0] if matches else None
        spec = _obligation_for_label(plugin, version, label, match)
        record = {
            "schema_version": "1.0.0",
            "record_type": "echospider_join",
            "join_id": _id("join", plugin, version, label.get("label"), label.get("role"),
                           label.get("ajax_action") or (label.get("entrypoint") or {}).get("id") or label.get("handler")),
            "plugin_slug": plugin,
            "plugin_version": version,
            "label": label.get("label", ""),
            "role": label.get("role", ""),
            "handler": label.get("handler", ""),
            "ajax_action": label.get("ajax_action", ""),
            "entrypoint": dict(label.get("entrypoint") or {}),
            "static_candidate_id": static_id,
            "matched_candidate_ids": [str(m.get("candidate_id") or "") for m in matches],
            "static_candidate_count": len(matches),
            "join_strength": best_strength,
            "match_quality": best_quality,
            "guard_verdict": guard_verdict,
            "signal_level": best_level,
            "obligation_id": spec.obligation_id,
            "obligation_subject": list(spec.subject_refs),
            "label_record": dict(label),
            "annotations": {
                "join_label": {
                    "label": label.get("label", ""),
                    "role": label.get("role", ""),
                    "handler": label.get("handler", ""),
                    "signal_level": best_level,
                    "match_quality": best_quality,
                    "guard_verdict": guard_verdict,
                },
                "matched_candidate_ids": [str(m.get("candidate_id") or "") for m in matches],
                "matched_origins": [str(m.get("origin") or "unknown") for m in matches],
                "canonical_fingerprint": (
                    ((match.get("annotations") or {}).get("_canonical_fingerprint")
                     if isinstance(match, Mapping) else None)
                    or (_candidate_fingerprint(match) if match is not None else "")),
            },
        }
        joined.append(seal(record))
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
        summary["blocked"] = True
        summary["retryable"] = True
        summary["provider_error"] = reason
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
        # Gap 8: allow only with a verified per-attempt reset provider.
        # Provider (if any) can supply the callbacks; otherwise use config callbacks.
        _prov = getattr(config, "state_provider", None)
        _snap_cb = config.state_snapshot
        _rest_cb = config.state_restore
        if _snap_cb is None and _prov is not None:
            _snap_cb = getattr(_prov, "snapshot_state", None)
        if _rest_cb is None and _prov is not None:
            _rest_cb = getattr(_prov, "restore_state", None)
        _obs_cb = getattr(config, "state_observe", None)
        if _obs_cb is None and _prov is not None:
            _obs_cb = getattr(_prov, "observe_state", None)
        if not callable(_snap_cb) or not callable(_rest_cb) or not callable(_obs_cb):
            return blocked_result(
                "interactive form canaries require a per-attempt reset provider; "
                "no verified state_snapshot/state_restore/state_observe provider supplied")
        # Probe round-trip must verify before allowing interact.
        try:
            from wp_audit_harness.echograph.wp_state_provider import verify_round_trip as _vrt
            _probe = _vrt(_snap_cb, _rest_cb)
        except Exception as _exc:
            return blocked_result(f"interact reset probe failed: {type(_exc).__name__}: {_exc}")
        if not _probe.get("verified"):
            return blocked_result(
                "interactive form canaries require a verified per-attempt reset provider; "
                + str(_probe.get("reason") or "probe snapshot/restore did not verify"))
        config.state_snapshot = _snap_cb
        config.state_restore = _rest_cb
        summary["interact_probe"] = _probe
        isolation_required = True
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
    if config.plugin_zip is not None and config.wp_root is not None:
        # Local (non-Docker) lab: extract + activate via PHP bootstrap.
        from .local_lab import LocalWordPressLab
        act_out = out_dir / "activation.jsonl"
        _required = required_plugins_for_zip(config.plugin_zip)
        if _required:
            summary["required_plugins"] = _required
        try:
            lab = LocalWordPressLab(Path(config.wp_root))
            res = lab.activate(config.plugin_zip, config.plugin_slug, config.plugin_version)
            rc = 0 if res.get("success") else 1
            act_text = str(res.get("output_excerpt", ""))
            summary["steps"].append({
                "step": "activate", "success": rc == 0,
                "stdout": act_text[:300], "stderr": "",
                "mode": "local_lab",
            })
        except Exception as exc:
            rc = 1
            act_text = f"{type(exc).__name__}: {exc}"
            summary["steps"].append({
                "step": "activate", "success": False,
                "stdout": "", "stderr": act_text[:300],
                **classify_lab_failure("activate", act_text),
            })
        from datetime import datetime, timezone
        _act_event = {
            "schema_version": "1.0.0",
            "event_id": _id("plugin.activated", config.plugin_slug,
                            config.plugin_version, act_text),
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "event_type": "plugin.activated",
            "plugin_slug": config.plugin_slug,
            "plugin_version": config.plugin_version,
            "role": "administrator",
            "provenance": {"source": "local_lab"},
            "data": {"success": rc == 0, "output_excerpt": act_text[:600]},
        }
        act_out.write_text(json.dumps(_act_event, sort_keys=True) + "\n", encoding="utf-8")
        artifacts["activation"] = str(act_out)
        try:
            activation_events = load_events(act_out)
        except Exception:
            activation_events = []
        if rc != 0:
            isolation_ok = restore_isolation()
            summary["status"] = "failed" if isolation_ok else "isolation_failed"
            _persist_summary(out_dir, summary, artifacts)
            return EchoSpiderResult(summary=summary, artifacts=artifacts)
    elif config.plugin_zip is not None:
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
            _persist_summary(out_dir, summary, artifacts)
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
        _persist_summary(out_dir, summary, artifacts)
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
    cog4_rows, cog4_unknown = load_cog4_open_candidates(config.cog4_db_path)
    unknown.extend(cog4_unknown)
    if config.cog4_candidates:
        cog4_rows.extend(
            row for row in config.cog4_candidates
            if not isinstance(row, Mapping) or str(row.get("status") or "OPEN") == "OPEN")
    cog4_candidates = cog4_rows_to_candidates(
        cog4_rows, plugin_slug=config.plugin_slug,
        plugin_version=config.plugin_version)
    _excl = {str(x) for x in (config.exclude_candidate_ids or frozenset()) if str(x)}
    if _excl:
        def _is_excluded(c):
            ids = {str(c.get("candidate_id") or ""), str(c.get("cog4_candidate_id") or "")}
            ann = c.get("annotations") or {}
            if isinstance(ann, Mapping):
                ids.add(str(ann.get("cog4_candidate_id") or ""))
                ids.update(str(v) for v in (ann.get("merged_candidate_ids") or []))
            stripped = {i[5:] if i.startswith("cog4:") else i for i in ids}
            return bool(ids & _excl) or bool(stripped & _excl)
        _before = len(cog4_candidates)
        static_candidates = [c for c in (static_candidates or []) if not _is_excluded(c)]
        cog4_candidates = [c for c in cog4_candidates if not _is_excluded(c)]
        summary["excluded_dupe_candidates"] = _before - len(cog4_candidates)
    # Audit P0-2: Cog4 OPEN candidates join alongside Go scanner
    # findings (deduped by canonical fingerprint), so dynamic proof can
    # corroborate Cog4's best candidates, not only scanner findings.
    static_candidates = merge_join_candidates(static_candidates, cog4_candidates)
    joined, obligations = join_labels_with_static(labels, static_candidates)
    # Annotations/metadata only (Cog5 schema untouched): echo the join
    # label evidence back onto each matched Cog4 candidate record.
    cog4_annotations = {
        str(c.get("candidate_id")): {
            "echospider_join": {
                "join_id": j.get("join_id"),
                "label": j.get("label"),
                "role": j.get("role"),
                "signal_level": j.get("signal_level"),
                "match_quality": j.get("match_quality"),
                "guard_verdict": j.get("guard_verdict"),
                "lab_emitted": j.get("signal_level") in {"corroborated", "candidate"},
            }
        }
        for j in joined if j.get("static_candidate_id")
        for c in [next((m for m in static_candidates
                        if str(m.get("candidate_id")) == str(j.get("static_candidate_id"))), None)]
        if c is not None
    }
    summary["cog4_join_annotations"] = cog4_annotations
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
    # Closure-ready dynamic proof (P0-5): feed joins into cog7 closure.
    lab_results, lab_bindings = lab_results_for_joins(joined, obligations)
    lab_path = out_dir / "lab_results.jsonl"
    bindings_path = out_dir / "lab_bindings.jsonl"
    _write_jsonl(lab_path, lab_results)
    _write_jsonl(bindings_path, lab_bindings)
    artifacts["lab_results"] = str(lab_path)
    artifacts["lab_bindings"] = str(bindings_path)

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
        "cog4_candidates": len(cog4_candidates),
        "cog4_open_rows": len(cog4_rows),
        "excluded_dupe_candidates": int(summary.get("excluded_dupe_candidates") or 0),
        "static_join_matches": sum(1 for j in joined if j.get("static_candidate_id")),
        "corroborated_joins": sum(1 for j in joined if j.get("signal_level") == "corroborated"),
        "lab_results": len(lab_results),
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
    p.add_argument("--wp-root", default=None,
                   help="local WordPress root (non-Docker lab): enables filesystem snapshot/restore + local activation")
    p.add_argument("--snapshot-dir", default=None,
                   help="reserved; use --wp-root for the local lab provider")
    p.add_argument("--restore-dir", default=None,
                   help="reserved; use --wp-root for the local lab provider")
    p.add_argument("--findings", default=None)
    p.add_argument("--cog4-db", default=None,
                   help="Cog4 gates.db; OPEN candidate_paths join alongside Go findings (P0-2)")
    p.add_argument("--lab-results", default=None,
                   help="isolated-lab results JSON for closure (optional)")
    p.add_argument("--lab-max-age-seconds", type=int, default=None,
                   help="max lab receipt age in seconds (default 30 days)")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.plugin_zip and not args.wp_root and not (args.snapshot_dir and args.restore_dir):
        # No real WP snapshot/restore provider is wired in this CLI, so a
        # plugin ZIP would only yield blocked_setup. Fail loudly before
        # touching any state instead of silently blocking.
        print(json.dumps({
            "status": "blocked_setup",
            "failure_code": "snapshot_restore_provider_missing",
            "error": (
                "BLOCKED_SETUP: --plugin-zip requires snapshot/restore "
                "providers (--snapshot-dir/--restore-dir not configured); "
                "no plugin was activated and no processed state was written."
            ),
        }, indent=2, sort_keys=True), flush=True)
        return 2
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
        cog4_db_path=Path(args.cog4_db) if args.cog4_db else None,
        lab_results_path=Path(args.lab_results) if args.lab_results else None,
        lab_max_receipt_age_seconds=args.lab_max_age_seconds,
        accounts_path=Path(args.accounts) if args.accounts else None,
        wp_root=Path(args.wp_root) if args.wp_root else None,
    )
    if args.wp_root:
        from .local_lab import LocalWordPressLab
        _lab = LocalWordPressLab(Path(args.wp_root))
        cfg.state_snapshot = _lab.snapshot
        cfg.state_restore = _lab.restore
    if args.daemon:
        cfg.daemon_path = Path(args.daemon)
    if args.worker:
        cfg.worker_path = Path(args.worker)
    result = run_echospider_pipeline(cfg)
    print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    return 0 if result.summary.get("status") == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
