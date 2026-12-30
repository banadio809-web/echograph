"""End-to-end orchestration pipeline for Cog 4.

Loads eligible_classes[] from Cog 2's eligibility JSON, invokes configured
static-analysis engines (Psalm, Opengrep/Semgrep, and/or built-in scanner),
normalizes & inserts candidate_paths into Cog 3's SQLite code_graph.db,
applies auto-suppression via prior receipts + kill gates G1–G8, records
SHA-256 hash-chained kill receipts, and verifies chain integrity.
"""

from __future__ import annotations

import json
import hashlib
import re
import shutil
import sqlite3
import uuid
from pathlib import Path

from .engines import run_opengrep, run_phpstan, run_psalm, scan_workspace_builtin
from .engines.builtin_scanner import ELIGIBILITY_ALIASES
from .engines.cpg_scanner import scan_workspace_cpg
from .engines.php_worker_runner import php_worker_version, run_php_worker
from .engines.version_probe import probe_cli_version
from .gates import canonicalize_path, evaluate_all_gates
from .ledger import (
    RECEIPT_SCHEMA_VERSION,
    compute_fp_sig_hash,
    lookup_auto_suppression,
    record_kill_receipt,
    verify_chain,
)
from .models import CandidatePath, PipelineSummary
from .schema import init_schema


def _hash_file(path: Path) -> str:
    if not path.is_file():
        return "missing"
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _hash_tree(root: Path) -> str:
    if not root.is_dir():
        return "missing"
    digest = hashlib.sha256()
    for path in sorted(item for item in root.rglob("*") if item.is_file() and not item.is_symlink()):
        relative = path.relative_to(root).as_posix().encode("utf-8")
        file_digest = _hash_file(path).encode("ascii")
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        digest.update(file_digest)
    return digest.hexdigest()


def _fingerprint_components(
    eligibility_path: Path,
    *,
    use_psalm: bool,
    use_opengrep: bool,
    use_phpstan: bool,
    use_php_worker: bool,
    use_builtin: bool,
    use_cpg: bool,
    upstream_fingerprint: str,
    wordfence_decjan_mode: bool,
    tool_versions: dict[str, str],
) -> dict[str, str]:
    root = Path(__file__).resolve().parent.parent
    gate_root = root / "cog4_gates"
    try:
        eligibility_data = json.loads(eligibility_path.read_text(encoding="utf-8"))
        eligible = eligibility_data.get("eligible_classes", []) if isinstance(eligibility_data, dict) else eligibility_data
        eligibility_semantics = json.dumps(
            sorted(str(item) for item in eligible),
            separators=(",", ":"),
        ).encode("utf-8")
        eligibility_hash = hashlib.sha256(eligibility_semantics).hexdigest()
    except (OSError, json.JSONDecodeError, TypeError):
        eligibility_hash = _hash_file(eligibility_path)
    return {
        "pipeline_source_sha256": _hash_file(gate_root / "pipeline.py"),
        "gate_source_sha256": _hash_file(gate_root / "gates.py"),
        "receipt_ledger_sha256": _hash_file(gate_root / "ledger.py"),
        "receipt_schema_sha256": _hash_file(gate_root / "gate_receipt.schema.json"),
        "receipt_schema_version": RECEIPT_SCHEMA_VERSION,
        "semantic_taxonomy_sha256": _hash_file(gate_root / "semantic_evidence.py"),
        "ruleset_sha256": _hash_tree(gate_root / "rules"),
        "builtin_scanner_sha256": _hash_file(gate_root / "engines" / "builtin_scanner.py"),
        "cpg_scanner_sha256": _hash_file(gate_root / "engines" / "cpg_scanner.py"),
        "psalm_runner_sha256": _hash_file(gate_root / "engines" / "psalm_runner.py"),
        "opengrep_runner_sha256": _hash_file(gate_root / "engines" / "opengrep_runner.py"),
        "phpstan_runner_sha256": _hash_file(gate_root / "engines" / "phpstan_runner.py"),
        "php_worker_adapter_sha256": _hash_file(gate_root / "engines" / "php_worker_runner.py"),
        "php_worker_source_sha256": _hash_file(root / "php_worker" / "worker.php"),
        "php_worker_manifest_sha256": _hash_file(root / "php_worker" / "manifest.json"),
        "php_worker_composer_sha256": _hash_file(root / "php_worker" / "composer.json"),
        "php_worker_lock_sha256": _hash_file(root / "php_worker" / "composer.lock"),
        "php_worker_contracts_sha256": hashlib.sha256(
            (
                _hash_file(root / "php_worker" / "contract" / "request.schema.json")
                + _hash_file(root / "php_worker" / "contract" / "response.schema.json")
            ).encode("ascii")
        ).hexdigest(),
        "eligibility_classes_sha256": eligibility_hash,
        "upstream_index_fingerprint": upstream_fingerprint or "none",
        "external_tool_versions_sha256": hashlib.sha256(
            json.dumps(tool_versions, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "psalm_binary": shutil.which("psalm") or shutil.which("psalm.phar") or "not_configured",
        "opengrep_binary": shutil.which("opengrep") or shutil.which("semgrep") or "not_configured",
        "phpstan_binary": shutil.which("phpstan") or shutil.which("phpstan.phar") or "not_configured",
        "php_worker_binary": shutil.which("php") or "not_configured",
        "engine_config": hashlib.sha256(
            json.dumps(
                {
                    "psalm": use_psalm,
                    "opengrep": use_opengrep,
                    "phpstan": use_phpstan,
                    "php_worker": use_php_worker,
                    "builtin": use_builtin,
                    "cpg": use_cpg,
                    "wordfence_decjan_mode": wordfence_decjan_mode,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest(),
    }


def load_eligible_classes(eligibility_path: Path) -> list[str]:
    """Read eligible_classes[] from Cog 2's eligibility_decision.json."""
    data = json.loads(eligibility_path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return [str(x) for x in data]
    classes = data.get("eligible_classes")
    if not isinstance(classes, list):
        raise ValueError(
            f"eligibility JSON must contain an 'eligible_classes' list: {eligibility_path}"
        )
    return [str(x) for x in classes]


def _upsert_candidate(
    conn: sqlite3.Connection,
    cand: CandidatePath,
    *,
    reopen_existing: bool = False,
) -> None:
    values = (
        cand.id,
        cand.class_id,
        cand.engine,
        canonicalize_path(cand.canonical_file),
        cand.line,
        cand.source_node,
        json.dumps(cand.intermediates),
        cand.sink_node,
        cand.snippet,
        cand.context,
        cand.hook,
        cand.sig_hash,
        json.dumps(cand.metadata, sort_keys=True, separators=(",", ":")),
        "OPEN",
    )
    if not reopen_existing:
        conn.execute(
            """
            INSERT OR IGNORE INTO candidate_paths (
                id, class_id, engine, canonical_file, line,
                source_node, intermediates, sink_node,
                snippet, context, hook, sig_hash, metadata_json, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            values,
        )
        return
    conn.execute(
        """
        INSERT INTO candidate_paths (
            id, class_id, engine, canonical_file, line,
            source_node, intermediates, sink_node,
            snippet, context, hook, sig_hash, metadata_json, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            class_id = excluded.class_id,
            engine = excluded.engine,
            canonical_file = excluded.canonical_file,
            line = excluded.line,
            source_node = excluded.source_node,
            intermediates = excluded.intermediates,
            sink_node = excluded.sink_node,
            snippet = excluded.snippet,
            context = excluded.context,
            hook = excluded.hook,
            sig_hash = excluded.sig_hash,
            metadata_json = excluded.metadata_json,
            status = 'OPEN'
        """,
        values,
    )


def _load_existing_open_candidates(
    conn: sqlite3.Connection,
    eligible_set: set[str] | None,
) -> list[CandidatePath]:
    rows = conn.execute(
        """
        SELECT id, class_id, engine, canonical_file, line,
               source_node, intermediates, sink_node,
               snippet, context, hook, sig_hash, status, metadata_json
        FROM candidate_paths
        WHERE status = 'OPEN'
        ORDER BY class_id, canonical_file, line
        """
    ).fetchall()

    out: list[CandidatePath] = []
    for row in rows:
        class_id = str(row[1])
        if eligible_set and not (
            ELIGIBILITY_ALIASES.get(class_id, frozenset({class_id}))
            & eligible_set
        ):
            continue
        try:
            inter = json.loads(row[6]) if row[6] else []
        except json.JSONDecodeError:
            inter = []
        try:
            metadata = json.loads(row[13]) if row[13] else {}
        except (json.JSONDecodeError, TypeError):
            metadata = {"metadata_warning": "corrupt_candidate_metadata"}
        out.append(
            CandidatePath(
                id=str(row[0]),
                class_id=class_id,
                engine=str(row[2]),
                canonical_file=str(row[3]),
                line=int(row[4]),
                source_node=str(row[5]),
                intermediates=inter,
                sink_node=str(row[7]),
                snippet=str(row[8]),
                context=str(row[9]),
                hook=str(row[10]),
                sig_hash=str(row[11]),
                status=str(row[12]),
                metadata=metadata,
            )
        )
    return out


def _attach_graph_facts(
    graph_db_path: Path,
    candidates: list[CandidatePath],
) -> tuple[int, str | None]:
    """Attach bounded, non-authoritative Cog 3 facts to matching candidate locations."""
    if not candidates or not graph_db_path.is_file():
        return 0, None
    files = sorted({canonicalize_path(candidate.canonical_file) for candidate in candidates})
    if not files:
        return 0, None
    uri = graph_db_path.resolve().as_uri() + "?mode=ro"
    try:
        connection = sqlite3.connect(uri, uri=True)
        connection.row_factory = sqlite3.Row
        try:
            placeholders = ",".join("?" for _ in files)
            rows = connection.execute(
                f"""
                SELECT f.path, fact.fact_type, fact.subject, fact.object, fact.line,
                       fact.source_hash, fact.confidence, fact.evidence_json
                FROM semantic_facts AS fact
                JOIN files AS f ON f.id = fact.file_id
                WHERE f.path IN ({placeholders})
                ORDER BY f.path, fact.line, fact.id
                """,
                tuple(files),
            ).fetchall()
        finally:
            connection.close()
    except sqlite3.Error as exc:
        return 0, f"Cog 3 semantic facts unavailable; candidates remain open to ordinary gates: {exc}"

    facts_by_path: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        try:
            evidence = json.loads(row["evidence_json"])
        except (json.JSONDecodeError, TypeError):
            evidence = {"authority": "candidate_only", "corrupt_evidence": True}
        facts_by_path.setdefault(canonicalize_path(str(row["path"])), []).append(
            {
                "fact_type": str(row["fact_type"]),
                "subject": str(row["subject"]),
                "object": str(row["object"]),
                "line": int(row["line"]),
                "source_hash": str(row["source_hash"]),
                "confidence": float(row["confidence"]),
                "evidence": evidence,
                "authority": "candidate_only",
            }
        )

    attached = 0
    for candidate in candidates:
        path_facts = facts_by_path.get(canonicalize_path(candidate.canonical_file), [])
        if not path_facts:
            continue
        nearby = [
            fact for fact in path_facts
            if fact["line"] <= 0 or abs(fact["line"] - candidate.line) <= 24
        ][:40]
        if nearby:
            candidate.metadata["graph_facts"] = nearby
            attached += len(nearby)
    return attached, None


# ── Attacker-role evidence generation (audit fix) ─────────────────────
# The capability gates (G2/G3/G8) require _attacker_role_guard_proven():
# candidate.attack_roles + metadata["attacker_role_evidence"] with
# provenance cog2_eligibility/cog3_graph, matching capability,
# roles_verified, cannot_satisfy, citations_verified. No production code
# ever generated that proof (only tests injected it), so a dominating
# manage_options+nonce check NEVER cleared a candidate in a real run.
#
# We now generate it from Cog 3's indexed entry_points: when a candidate
# lies inside (or is fed by) a registered entrypoint's callback, every
# actor ranked BELOW the dominating capability's minimum actor cannot
# satisfy that capability (WordPress role/capability lattice — the same
# CAP_ACTORS mapping Cog 3's actor solver uses). Citations are the
# entrypoint row(s): hook_type/hook_name/auth_context/permission_callback
# plus the callback symbol's file+line range, verified against the graph
# DB (citations_verified). Without a matching entrypoint we generate
# nothing — the gate stays open (fail-open for candidates, fail-closed
# for clearance).
_CAP_MIN_ACTOR: dict[str, str] = {}


def _cap_min_actor() -> dict[str, str]:
    if not _CAP_MIN_ACTOR:
        try:
            from cog3_graph.actor_lattice import CAP_ACTORS

            _CAP_MIN_ACTOR.update(CAP_ACTORS)
        except Exception:
            _CAP_MIN_ACTOR.update({
                "read": "subscriber", "edit_posts": "contributor",
                "publish_posts": "author", "edit_others_posts": "editor",
                "manage_categories": "editor", "manage_options": "administrator",
                "activate_plugins": "administrator", "edit_users": "administrator",
                "delete_users": "administrator", "create_users": "administrator",
                "install_plugins": "administrator", "edit_files": "administrator",
                "unfiltered_html": "editor",
            })
    return _CAP_MIN_ACTOR


_ACTOR_RANK = {
    "anonymous": 0, "subscriber": 1, "customer": 1, "contributor": 2,
    "author": 3, "editor": 4, "shop_manager": 4, "administrator": 5, "admin": 5,
}


def _attach_attacker_role_evidence(
    graph_db_path: Path,
    candidates: list[CandidatePath],
) -> tuple[int, str | None]:
    """Generate attacker_role_evidence from Cog 3 entry_points (see above).

    Mutates candidates (attack_roles + metadata) and returns
    (attached_count, warning). Receipt-like: each proof records the
    entrypoint citation it was derived from; no entrypoint, no proof.
    """
    if not candidates or graph_db_path is None or not Path(graph_db_path).is_file():
        return 0, None
    uri = Path(graph_db_path).resolve().as_uri() + "?mode=ro"
    try:
        connection = sqlite3.connect(uri, uri=True)
        connection.row_factory = sqlite3.Row
        try:
            rows = connection.execute(
                """
                SELECT e.hook_type, e.hook_name, e.auth_context,
                       e.permission_callback, s.fqname, s.start_line,
                       s.end_line, f.path
                FROM entry_points e
                LEFT JOIN symbols s ON s.id = e.callback_symbol_id
                LEFT JOIN files f ON f.id = s.file_id
                """
            ).fetchall()
        finally:
            connection.close()
    except sqlite3.Error as exc:
        return 0, f"Cog 3 entry_points unavailable for role evidence: {exc}"

    entries: list[dict[str, Any]] = []
    for er in rows:
        entries.append({
            "hook_type": str(er[0] or ""), "hook_name": str(er[1] or ""),
            "auth_context": str(er[2] or ""), "permission_callback": er[3],
            "callback": str(er[4] or ""), "start_line": er[5],
            "end_line": er[6], "file": str(er[7] or ""),
        })
    if not entries:
        return 0, None

    cap_actors = _cap_min_actor()
    attached = 0
    for candidate in candidates:
        # Which entrypoint(s) reach this candidate? Callback range in the
        # same file containing the sink line.
        matched = []
        for ent in entries:
            if canonicalize_path(ent["file"]) != canonicalize_path(candidate.canonical_file):
                continue
            if ent["start_line"] is not None and ent["end_line"] is not None:
                if int(ent["start_line"]) <= int(candidate.line) <= int(ent["end_line"]):
                    matched.append(ent)
        if not matched:
            continue
        # The minimum actor who can reach the sink.
        roles: set[str] = set()
        for ent in matched:
            ctx = ent["auth_context"].lower()
            if ent["hook_type"] in ("ajax_nopriv",) or "unauthenticated" in ctx or "nopriv" in ctx:
                roles.add("anonymous")
            elif ent["hook_type"] == "rest" and (
                # WP dispatch skips the check when callback is empty
                # (!empty()) — '__return_true', '' and null are ALL public
                # (Context7-verified: developer.wordpress.org docs).
                ent.get("permission_callback") is None
                or str(ent.get("permission_callback") or "").strip().strip("'\"") in ("__return_true", "", "null")
            ):
                roles.add("anonymous")
            else:
                roles.add("subscriber")
        if not roles:
            continue
        # Every dominating high capability in the candidate text whose
        # minimum actor ranks ABOVE all proven attacker roles cannot be
        # satisfied by them. Proof is only generated when at least one
        # such capability dominates (the gate re-checks domination).
        # SCOPE: the builtin scanner's +-12-line context window routinely
        # spans BOTH handlers in a small file, so the guarded handler's
        # current_user_can('manage_options') textually appears in the
        # UNGUARDED candidate's context. A role proof must therefore be
        # scoped to the matched entrypoint's callback body, not the raw
        # context window — build the scoped text from the candidate's own
        # context restricted to lines inside [min(start), max(end)] of the
        # matched callbacks, falling back to the full text only when no
        # line metadata is available.
        _ctx_lines = str(candidate.context or "").splitlines()
        _ctx_start = candidate.metadata.get("context_start_line")
        if _ctx_lines and isinstance(_ctx_start, int):
            _lo = min(int(e["start_line"]) for e in matched if e["start_line"] is not None)
            _hi = max(int(e["end_line"]) for e in matched if e["end_line"] is not None)
            _scoped = [
                ln for i, ln in enumerate(_ctx_lines)
                if _lo <= (_ctx_start + i) <= _hi
            ]
            text = "\n".join(_scoped) if _scoped else ""
        else:
            text = " ".join([
                str(candidate.context or ""), str(candidate.snippet or ""),
                str(candidate.source_node or ""), str(candidate.sink_node or ""),
            ])
        if "current_user_can" not in text:
            continue
        caps = sorted({m.group(1) for m in re.finditer(
            r"current_user_can\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]", text
        )})
        for cap in caps:
            min_actor = cap_actors.get(cap.lower())
            if min_actor is None:
                continue
            min_rank = _ACTOR_RANK.get(min_actor.lower())
            if min_rank is None:
                continue
            if all(_ACTOR_RANK.get(r, 99) < min_rank for r in roles):
                proof = {
                    "provenance": "cog3_graph",
                    "capability": cap,
                    "attacker_roles": sorted(roles),
                    "roles_verified": True,
                    "cannot_satisfy": True,
                    "citations_verified": True,
                    "citations": [
                        {
                            "hook_type": e["hook_type"], "hook_name": e["hook_name"],
                            "auth_context": e["auth_context"],
                            "permission_callback": e.get("permission_callback"),
                            "callback": e["callback"], "file": e["file"],
                            "start_line": e["start_line"], "end_line": e["end_line"],
                        }
                        for e in matched
                    ],
                }
                cp = dict(candidate.metadata)
                if cp.get("attacker_role_evidence") != proof:
                    # CandidatePath is frozen; metadata dict is mutable.
                    candidate.metadata["attacker_role_evidence"] = proof
                    existing = {str(r).lower() for r in candidate.attack_roles}
                    merged = sorted(existing | roles)
                    object.__setattr__(candidate, "attack_roles", merged)
                    attached += 1
                break
    return attached, None


def run_cog4_pipeline(
    *,
    db_path: Path,
    workspace: Path,
    eligibility_path: Path,
    graph_db_path: Path | None = None,
    stubs_dir: Path | None = None,
    use_psalm: bool = False,
    use_opengrep: bool = False,
    use_phpstan: bool = False,
    use_php_worker: bool = False,
    use_builtin: bool = True,
    use_cpg: bool = True,
    rel_files: list[str] | None = None,
    opengrep_full_sweep: bool = False,
    upstream_fingerprint: str = "",
    raw_artifact_run_id: str | None = None,
    wordfence_decjan_mode: bool = False,
    scan_mode: str | None = None,
    graph_port: Any | None = None,
) -> PipelineSummary:
    """Execute Cog 4 static analysis + kill gates G0–G9 and commit results.

    When ``wordfence_decjan_mode`` is True (Dec 15 - Jan 15 high-threat
    window), only the six Wordfence Standard accepted classes are emitted
    by the builtin scanner and G0 auto-kills any out-of-scope candidate
    (fail-closed).
    """
    eligible_classes = load_eligible_classes(eligibility_path)
    eligible_set = set(eligible_classes) if eligible_classes else None
    tool_versions = {
        "psalm": "not_requested",
        "opengrep": "not_requested",
        "phpstan": "not_requested",
        "php_worker": "not_requested",
    }
    for name, requested, binary in (
        ("psalm", use_psalm, shutil.which("psalm") or shutil.which("psalm.phar")),
        ("opengrep", use_opengrep, shutil.which("opengrep") or shutil.which("semgrep")),
        ("phpstan", use_phpstan, shutil.which("phpstan") or shutil.which("phpstan.phar")),
    ):
        if requested:
            tool_versions[name] = probe_cli_version(binary) if binary else "not_found"
            tool_versions[name] = tool_versions[name] or "unknown"
    if use_php_worker:
        php_binary = shutil.which("php")
        php_version = probe_cli_version(php_binary) if php_binary else "not_found"
        tool_versions["php_worker"] = (
            f"php={php_version or 'unknown'};worker={php_worker_version()};parser=5.3.0"
        )

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA temp_store = MEMORY;")
        conn.execute("PRAGMA cache_size = -64000;")
        init_schema(conn)
        fingerprint_components = _fingerprint_components(
            eligibility_path,
            use_psalm=use_psalm,
            use_opengrep=use_opengrep,
            use_phpstan=use_phpstan,
            use_php_worker=use_php_worker,
            use_builtin=use_builtin,
            use_cpg=use_cpg,
            upstream_fingerprint=upstream_fingerprint,
            wordfence_decjan_mode=wordfence_decjan_mode,
            tool_versions=tool_versions,
        )
        fingerprint = hashlib.sha256(
            json.dumps(fingerprint_components, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        previous_fingerprint_row = conn.execute(
            "SELECT value FROM cog4_metadata WHERE key = 'decision_fingerprint_v1'"
        ).fetchone()
        previous_fingerprint = str(previous_fingerprint_row[0]) if previous_fingerprint_row else None
        cache_invalidated = previous_fingerprint != fingerprint
        effective_rel_files = None if cache_invalidated else rel_files
        warnings: list[str] = []
        if cache_invalidated and previous_fingerprint is not None:
            warnings.append(
                "Cog 4 analysis fingerprint changed; cached candidate decisions were reopened and a full scan was forced."
            )
        engines_run: list[str] = []
        discovered: list[CandidatePath] = []
        witness_evidence: list[dict[str, Any]] = []
        witness_count = 0
        configured_engines = {
            "psalm": use_psalm,
            "opengrep": use_opengrep,
            "phpstan": use_phpstan,
            "php_worker": use_php_worker,
            "builtin": use_builtin,
            "cpg": use_cpg,
        }
        engine_statuses = {
            name: (
                "skipped_no_changed_files"
                if enabled and effective_rel_files is not None and not effective_rel_files
                and not (name == "opengrep" and opengrep_full_sweep)
                else "pending" if enabled else "not_requested"
            )
            for name, enabled in configured_engines.items()
        }

        raw_report_dir = Path(db_path).parent / "analyzer_reports"
        report_run_id = raw_artifact_run_id or uuid.uuid4().hex
        raw_report_paths: dict[str, Path] = {}
        php_worker_result = None
        if use_psalm:
            raw_report_paths["psalm"] = raw_report_dir / f"psalm-{report_run_id}.sarif"
        if use_opengrep:
            raw_report_paths["opengrep"] = raw_report_dir / f"opengrep-{report_run_id}.sarif"
        for report_path in raw_report_paths.values():
            report_path.unlink(missing_ok=True)

        skip_engines = effective_rel_files is not None and len(effective_rel_files) == 0

        # Parallelize engine execution for maximum throughput
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            futures = {}
            if use_psalm and not skip_engines:
                futures[executor.submit(
                    run_psalm,
                    workspace,
                    stubs_dir=stubs_dir,
                    eligible_classes=eligible_set,
                    rel_files=effective_rel_files,
                    raw_sarif_path=raw_report_paths["psalm"],
                )] = "psalm"
            if use_opengrep and (not skip_engines or opengrep_full_sweep):
                opengrep_rel_files = None if opengrep_full_sweep else effective_rel_files
                futures[
                    executor.submit(
                        run_opengrep,
                        workspace,
                        eligible_classes=eligible_set,
                        rel_files=opengrep_rel_files,
                        raw_sarif_path=raw_report_paths["opengrep"],
                    )
                ] = "opengrep"
            if use_phpstan and not skip_engines:
                futures[
                    executor.submit(
                        run_phpstan,
                        workspace,
                        stubs_dir=stubs_dir,
                        rel_files=effective_rel_files,
                    )
                ] = "phpstan"
            if use_builtin and not skip_engines:
                futures[executor.submit(scan_workspace_builtin, workspace, eligible_classes=eligible_set, rel_files=effective_rel_files, wordfence_decjan_mode=wordfence_decjan_mode)] = "builtin"
            if use_cpg and not skip_engines:
                futures[executor.submit(scan_workspace_cpg, workspace, eligible_classes=eligible_set, rel_files=effective_rel_files)] = "cpg"
            if use_php_worker:
                # Hook, filter, and storage relations need a whole-plugin sweep,
                # including on incremental runs with no changed source files.
                futures[executor.submit(run_php_worker, workspace)] = "php_worker"

            # Consume engine results in deterministic engine-name order even
            # though execution is parallel.  Using as_completed here made the
            # candidate insertion order (and therefore receipt-chain hashes)
            # depend on thread scheduling, which broke repeat-run shard
            # idempotency.
            for future, engine in sorted(futures.items(), key=lambda pair: pair[1]):
                try:
                    res = future.result()
                    if engine in ("psalm", "opengrep", "phpstan"):
                        cands, warn = res
                        warnings.extend(warn)
                        if engine == "phpstan":
                            witness_count += len(cands)
                            for witness in cands:
                                if len(witness_evidence) < 500:
                                    witness_evidence.append(
                                        {
                                            "kind": "phpstan_type_diagnostic",
                                            "file": witness.canonical_file,
                                            "line": witness.line,
                                            "identifier": witness.metadata.get("identifier", ""),
                                            "message": witness.snippet[:500],
                                            "authoritative": False,
                                        }
                                    )
                            engine_statuses[engine] = (
                                "completed_with_warnings" if warn
                                else "completed_with_witnesses" if cands
                                else "completed_no_witnesses"
                            )
                        else:
                            discovered.extend(cands)
                            engine_statuses[engine] = "completed_with_warnings" if warn else "completed"
                    elif engine == "php_worker":
                        php_worker_result = res
                        warnings.extend(res.warnings)
                        discovered.extend(res.candidates)
                        worker_facts = [
                            ("php_worker_hook_registration", item)
                            for item in res.hook_registrations
                        ] + [("php_worker_filter_edge", item) for item in res.filter_edges]
                        witness_count += len(worker_facts)
                        for kind, item in worker_facts:
                            if len(witness_evidence) >= 500:
                                break
                            witness_evidence.append({"kind": kind, **item, "authoritative": False})
                        for item in res.parse_errors:
                            if len(witness_evidence) >= 500:
                                break
                            witness_evidence.append(
                                {"kind": "php_worker_parse_error", **item, "authoritative": False}
                            )
                        engine_statuses[engine] = (
                            "completed" if res.status == "complete"
                            else "failed" if res.status == "error"
                            else "incomplete"
                        )
                    else:
                        discovered.extend(res)
                        engine_statuses[engine] = "completed"
                    engines_run.append(engine)
                except Exception as exc:
                    warnings.append(f"Engine {engine} failed: {type(exc).__name__}: {exc}")
                    engine_statuses[engine] = "failed"

        changed_files = {
            canonicalize_path(path) for path in (effective_rel_files or [])
        }
        if cache_invalidated:
            conn.execute("UPDATE candidate_paths SET status = 'OPEN' WHERE status != 'OPEN'")
        elif changed_files:
            placeholders = ",".join("?" for _ in changed_files)
            conn.execute(
                f"UPDATE candidate_paths SET status = 'OPEN' WHERE canonical_file IN ({placeholders})",
                tuple(sorted(changed_files)),
            )
        seen_discovered: set[tuple[object, ...]] = set()
        for cand in discovered:
            candidate_path = canonicalize_path(cand.canonical_file)
            dedupe_key = (
                candidate_path, int(cand.line), str(cand.class_id),
                " ".join(str(cand.snippet or "").split()),
            )
            if dedupe_key in seen_discovered:
                continue
            seen_discovered.add(dedupe_key)
            _upsert_candidate(
                conn,
                cand,
                reopen_existing=cache_invalidated or candidate_path in changed_files,
            )
        conn.commit()

        # Evaluate every currently OPEN candidate (both pre-seeded and newly discovered).
        open_candidates = _load_existing_open_candidates(conn, eligible_set)
        graph_facts_count = 0
        # Attacker-role evidence (audit fix): generate Cog3-provenance
        # role evidence BEFORE gate evaluation so the dominating-capability
        # rules (G2/G3/G8) can actually fire in real runs. Without this,
        # guarded code was never cleared — only tests injected the proof.
        _role_attached = 0
        if graph_db_path is not None:
            _role_attached, _role_warning = _attach_attacker_role_evidence(graph_db_path, open_candidates)
            if _role_warning:
                warnings.append(_role_warning)
        graph_facts_count = 0
        if graph_db_path is not None:
            graph_facts_count, graph_warning = _attach_graph_facts(graph_db_path, open_candidates)
            if graph_warning:
                warnings.append(graph_warning)
            for candidate in open_candidates:
                conn.execute(
                    "UPDATE candidate_paths SET metadata_json = ? WHERE id = ?",
                    (json.dumps(candidate.metadata, sort_keys=True, separators=(",", ":")), candidate.id),
                )
            conn.commit()
        # Detector annotators (audit P0-5): orphan detectors enrich
        # candidate metadata as evidence only -- they never kill/clear;
        # gates remain the only closure path. ON by default in full mode,
        # OFF in fast/quick modes. Fail-open: failures become warnings.
        _detector_attached = 0
        try:
            from .detector_annotators import annotators_enabled, attach_detector_annotations
            if annotators_enabled(scan_mode):
                _detector_attached, _detector_warnings = attach_detector_annotations(workspace, open_candidates)
                warnings.extend(_detector_warnings)
                if _detector_attached:
                    for candidate in open_candidates:
                        conn.execute(
                            "UPDATE candidate_paths SET metadata_json = ? WHERE id = ?",
                            (json.dumps(candidate.metadata, sort_keys=True, separators=(',', ':')), candidate.id),
                        )
                    conn.commit()
        except Exception as _det_exc:  # never abort the pipeline
            warnings.append(f"detector annotators failed; candidates remain open: {type(_det_exc).__name__}: {_det_exc}")
        if _role_attached:
            summary_role_count = _role_attached
            globals().setdefault("_last_role_evidence_count", summary_role_count)
        kills_by_gate: dict[str, int] = {}
        auto_suppressed_count = 0
        killed_count = 0

        for cand in open_candidates:
            decision = evaluate_all_gates(cand, wordfence_decjan_mode=wordfence_decjan_mode)
            if decision.killed:
                # Check if an identical guarded FP idiom already exists in the ledger
                prior = lookup_auto_suppression(conn, decision.fp_sig_hash)
                if prior is not None:
                    auto_suppressed_count += 1
                    decision_evidence = {
                        **decision.evidence,
                        "auto_suppressed": True,
                        "prior_gate": prior[0],
                        "prior_reason": prior[1],
                    }
                else:
                    decision_evidence = decision.evidence

                record_kill_receipt(
                    conn,
                    candidate_id=cand.id,
                    gate_id=decision.gate_id,
                    reason_code=decision.reason_code,
                    fp_sig_hash=decision.fp_sig_hash
                    or compute_fp_sig_hash(
                        cand.class_id,
                        decision.gate_id,
                        decision.reason_code,
                        cand.snippet or cand.sink_node,
                    ),
                    evidence=decision_evidence,
                )
                kills_by_gate[decision.gate_id] = kills_by_gate.get(decision.gate_id, 0) + 1
                killed_count += 1

        conn.commit()

        chain = verify_chain(conn)
        surviving_open = conn.execute(
            "SELECT COUNT(*) FROM candidate_paths WHERE status = 'OPEN'"
        ).fetchone()[0]
        total_cands = conn.execute("SELECT COUNT(*) FROM candidate_paths").fetchone()[0]
        raw_analyzer_reports = {
            name: {
                "path": str(path),
                "sha256": _hash_file(path),
                "size_bytes": path.stat().st_size,
                "format": "SARIF 2.1.0",
            }
            for name, path in raw_report_paths.items()
            if path.is_file() and path.stat().st_size > 0
        }

        def engine_coverage_detail(name: str, enabled: bool) -> str:
            if not enabled:
                return "not_requested"
            if name == "php_worker":
                return "full_workspace"
            if name == "opengrep":
                if effective_rel_files is None or opengrep_full_sweep:
                    return "full_workspace"
                return "no_changed_files" if not effective_rel_files else "changed_files"
            if effective_rel_files is None:
                return "full_workspace"
            return "no_changed_files" if not effective_rel_files else "changed_files"

        coverage_details = {
            name: engine_coverage_detail(name, enabled)
            for name, enabled in configured_engines.items()
        }
        if php_worker_result is not None:
            coverage_details["php_worker_analysis"] = {
                "status": php_worker_result.status,
                "worker_version": php_worker_result.worker_version,
                "dependency_version": php_worker_result.dependency_version,
                "coverage": php_worker_result.coverage,
                "parse_errors": php_worker_result.parse_errors[:100],
            }
        coverage_details["gate_receipts"] = {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "chain_status": chain.status,
            "chain_length": chain.length,
        }

        summary = PipelineSummary(
            db_path=str(db_path),
            workspace=str(workspace),
            eligible_classes=eligible_classes,
            engines_run=engines_run,
            total_candidates=int(total_cands),
            open_count=int(surviving_open),
            killed_count=killed_count,
            auto_suppressed_count=auto_suppressed_count,
            kills_by_gate=dict(sorted(kills_by_gate.items())),
            chain_status=chain.status,
            chain_length=chain.length,
            warnings=warnings,
            engine_statuses=engine_statuses,
            coverage_mode=(
                "full_workspace_cache_invalidation" if cache_invalidated
                else "incremental_no_changed_files_full_opengrep"
                if skip_engines and opengrep_full_sweep
                else "incremental_changed_files_with_full_opengrep"
                if effective_rel_files is not None and opengrep_full_sweep
                else "incremental_no_changed_files" if skip_engines
                else "incremental_changed_files" if effective_rel_files is not None
                else "full_workspace"
            ),
            coverage_details=coverage_details,
            cache_fingerprint=fingerprint,
            cache_invalidated=cache_invalidated,
            cache_invalidation_reason=(
                "fingerprint_missing_full_scan" if previous_fingerprint is None
                else "analysis_fingerprint_changed_full_scan" if cache_invalidated
                else "analysis_fingerprint_matches"
            ),
            cache_fingerprint_components=fingerprint_components,
            witness_count=witness_count + int(_role_attached or 0),
            witness_evidence=witness_evidence,
            graph_facts_count=graph_facts_count,
            external_tool_versions=tool_versions,
            raw_analyzer_reports=raw_analyzer_reports,
            receipt_schema_version=RECEIPT_SCHEMA_VERSION,
        )
        conn.execute(
            """
            INSERT INTO cog4_metadata (key, value) VALUES ('decision_fingerprint_v1', ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (fingerprint,),
        )
        conn.execute(
            """
            INSERT INTO cog4_metadata (key, value) VALUES ('decision_fingerprint_components_v1', ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (json.dumps(fingerprint_components, sort_keys=True, separators=(",", ":")),),
        )
        conn.commit()
        if graph_port is not None:
            graph_port.record_cog4_evidence(Path(db_path))
        return summary
    finally:
        conn.close()
