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
import os
import re
import shutil
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from .degradation import get_degradations, record_degradation
from .engines import run_echograph, run_opengrep, run_phpstan, run_psalm, scan_workspace_builtin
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


def _guard_prover_on() -> bool:
    try:
        from .guard_prover import feature_enabled

        return bool(feature_enabled())
    except Exception as exc:  # noqa: BLE001
        record_degradation("guard_prover", exc)
        return False


def _taint_map_on() -> bool:
    try:
        from .taint_map import feature_enabled

        return bool(feature_enabled())
    except Exception as exc:  # noqa: BLE001
        record_degradation("taint_map", exc)
        return False


def _escaping_state_on() -> bool:
    try:
        from .escaping_state import feature_enabled

        return bool(feature_enabled())
    except Exception as exc:  # noqa: BLE001
        record_degradation("escaping_state", exc)
        return False


def _ssrf_gate_on() -> bool:
    try:
        from .ssrf_gate import feature_enabled

        return bool(feature_enabled())
    except Exception as exc:  # noqa: BLE001
        record_degradation("ssrf_gate", exc)
        return False


_FINGERPRINT_SCHEMA_VERSION = "cog4-fingerprint-v3"

# Canonical (module, flag_env) pairs for every flag-gated module whose
# toggle can change Cog4 decisions. Derived from the registry in
# wp_audit_harness/scan_modes.py:KNOWN_ENV_FLAGS (cog4 + cog3 groups)
# plus WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE, which is registered but
# consumed outside Cog4 (triage); it is included so no registered cog4
# or cog3-input toggle can flip without invalidating the fingerprint.
# NOTE: keep this list in sync by preferring feature_enabled() of the
# owning module over raw env reads -- modules disagree on polarity
# (default-on opt-outs vs default-off opt-ins), so env-derived values
# would lie for the default-on planes.
_FINGERPRINT_FLAG_MODULES: tuple[tuple[str, str], ...] = (
    (".guard_prover", "WP_AUDIT_GUARD_DOMINANCE_PROVER"),
    (".taint_map", "WP_AUDIT_TAINT_MAP_TRIE"),
    (".escaping_state", "WP_AUDIT_ESCAPING_STATE"),
    (".ssrf_gate", "WP_AUDIT_SSRF_GATE"),
    (".privilege_crossing", "WP_AUDIT_PRIVILEGE_CROSSING"),
    (".mass_assignment", "WP_AUDIT_MASS_ASSIGNMENT_KEY_CONTROL"),
    (".sql_context", "WP_AUDIT_SQL_QUERY_CONTEXT_SOLVER"),
    (".value_domain", "WP_AUDIT_SANITIZER_CONTEXT_VALUE_DOMAIN"),
    (".type_juggling", "WP_AUDIT_TYPE_JUGGLING_ORACLE"),
    (".template_engine", "WP_AUDIT_TEMPLATE_ENGINE"),
    (".artifact_ledger", "WP_AUDIT_ARTIFACT_LEDGER"),
    (".ecosystem_feed", "WP_AUDIT_ECOSYSTEM_FEED"),
    (".nonce_exposure", "WP_AUDIT_NONCE_EXPOSURE_GRAPH"),
    (".file_model", "WP_AUDIT_UPLOAD_EXECUTABILITY_PATH_MODEL"),
    (".duckdb_layer", "WP_AUDIT_DUCKDB"),
    (".duckdb_layer", "WP_AUDIT_MOTHERDUCK"),
    (".duckdb_layer", "WP_AUDIT_DUCKDB_PARQUET"),
    ("cog3_graph.actor_lattice", "WP_AUDIT_ACTOR_LATTICE_REGISTRATION_SOLVER"),
    ("cog3_graph.summaries", "WP_AUDIT_HOOK_MEDIATED_SUMMARIES"),
    ("cog3_graph.state_flow", "WP_AUDIT_SECOND_ORDER_STATE_FLOW"),
    ("wp_audit_harness.triage", "WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE"),
)


def _env_truthy(flag: str) -> str:
    """Canonical on/off for flags read directly from the environment."""
    return "1" if os.environ.get(flag, "").strip().lower() in {"1", "true", "yes", "on"} else "0"


def _feature_flag_components() -> dict[str, str]:
    """Fingerprint components for every Cog4/Cog3-input engine toggle.

    Each entry is '<FLAG_ENV>_enabled' -> '1'/'0', resolved through the
    owning module's feature_enabled() (correct default polarity per
    module), with a fallback to that module's extra helpers:
    duckdb_layer's motherduck/parquet accessors. Flags without a
    feature_enabled() (zip-stream AST cache, AST cache dir) are read
    from the environment / path directly. Toggling any of these thus
    changes the fingerprint and reopens cached decisions.
    """
    import importlib

    components: dict[str, str] = {"fingerprint_schema_version": _FINGERPRINT_SCHEMA_VERSION}
    for module_name, flag_env in _FINGERPRINT_FLAG_MODULES:
        try:
            module = importlib.import_module(module_name, package=__package__)
            getter = getattr(module, "feature_enabled", None)
            if callable(getter):
                if flag_env.endswith("MOTHERDUCK"):
                    value = "1" if module.motherduck_enabled() else "0"
                elif flag_env.endswith("PARQUET"):
                    value = "1" if module.parquet_enabled() else "0"
                else:
                    value = "1" if getter() else "0"
            else:
                value = _env_truthy(flag_env)
        except Exception as exc:  # noqa: BLE001 - a missing optional plane must not break fingerprinting
            record_degradation(f"fingerprint:{module_name}", exc)
            value = _env_truthy(flag_env)
        components[f"{flag_env}_enabled"] = value
    # Cog3 input flags without a feature_enabled() accessor.
    for _extra in (
        "WP_AUDIT_ZIP_STREAM_SIEVE_AST_CACHE",
        "WP_AUDIT_AST_CACHE_DIR",
        "WP_AUDIT_DYNAMIC_RESOLVER",
        "WP_AUDIT_GUARD_NARROWING",
        "WP_AUDIT_COLLECTION_SMOKE",
    ):
        components[_extra + "_enabled"] = _env_truthy(_extra)
    return components



def _candidates_fingerprint(root: Path) -> str:
    """Hash the echograph candidates implementation.

    During the S5 split this hashes the candidates/ package tree so a
    change to any module invalidates the cog4 cache; before the split it
    hashes the single candidates.py file.
    """
    pkg = root / "wp_audit_harness" / "echograph" / "candidates"
    if pkg.is_dir():
        return _hash_tree(pkg)
    return _hash_file(root / "wp_audit_harness" / "echograph" / "candidates.py")


def _fingerprint_components(
    eligibility_path: Path,
    *,
    use_psalm: bool,
    use_opengrep: bool,
    use_phpstan: bool,
    use_php_worker: bool,
    use_builtin: bool,
    use_cpg: bool,
    use_echograph: bool = False,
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
        "taint_map_sha256": _hash_file(gate_root / "taint_map.py"),
        "escaping_state_sha256": _hash_file(gate_root / "escaping_state.py"),
        "value_domain_sha256": _hash_file(gate_root / "value_domain.py"),
        "ssrf_gate_sha256": _hash_file(gate_root / "ssrf_gate.py"),
        "sql_context_sha256": _hash_file(gate_root / "sql_context.py"),
        "taint_lattice_sha256": _hash_file(gate_root / "taint_lattice.py"),
        "template_engine_sha256": _hash_file(gate_root / "template_engine.py"),
        "privilege_crossing_sha256": _hash_file(gate_root / "privilege_crossing.py"),
        "mass_assignment_sha256": _hash_file(gate_root / "mass_assignment.py"),
        "nonce_exposure_sha256": _hash_file(gate_root / "nonce_exposure.py"),
        "type_juggling_sha256": _hash_file(gate_root / "type_juggling.py"),
        "state_flow_sha256": _hash_file(gate_root / "state_flow.py"),
        "file_model_sha256": _hash_file(gate_root / "file_model.py"),
        "artifact_ledger_sha256": _hash_file(gate_root / "artifact_ledger.py"),
        "ecosystem_feed_sha256": _hash_file(gate_root / "ecosystem_feed.py"),
        "log_rules_sha256": _hash_file(gate_root / "log_rules.py"),
        "models_sha256": _hash_file(gate_root / "models.py"),
        "schema_sha256": _hash_file(gate_root / "schema.py"),
        "proof_producers_sha256": _hash_file(gate_root / "proof_producers.py"),
        "duckdb_layer_sha256": _hash_file(gate_root / "duckdb_layer.py"),
        "detector_runtime_sha256": _hash_file(root / "wp_audit_harness" / "detector_runtime.py"),
        "cog4_tree_sha256": _hash_tree(gate_root),
        "ruleset_sha256": _hash_tree(gate_root / "rules"),
        "builtin_scanner_sha256": _hash_file(gate_root / "engines" / "builtin_scanner.py"),
        "cpg_scanner_sha256": _hash_file(gate_root / "engines" / "cpg_scanner.py"),
        "psalm_runner_sha256": _hash_file(gate_root / "engines" / "psalm_runner.py"),
        "opengrep_runner_sha256": _hash_file(gate_root / "engines" / "opengrep_runner.py"),
        "phpstan_runner_sha256": _hash_file(gate_root / "engines" / "phpstan_runner.py"),
        "php_worker_adapter_sha256": _hash_file(gate_root / "engines" / "php_worker_runner.py"),
        "echograph_runner_sha256": _hash_file(gate_root / "engines" / "echograph_runner.py"),
        "echograph_candidates_sha256": _candidates_fingerprint(root),
        "echograph_frontier_sha256": _hash_file(root / "wp_audit_harness" / "echograph" / "frontier.py"),
        "echograph_scope_sha256": _hash_file(root / "wp_audit_harness" / "echograph" / "scope.py"),
        "guard_prover_tree_sha256": _hash_tree(gate_root / "guard_prover"),
        **_feature_flag_components(),
        "pattern_policies_sha256": _hash_file(root / "policies" / "echograph" / "pattern_policies.json"),
        "taint_lattice_policy_sha256": _hash_file(root / "policies" / "echograph" / "taint_lattice.json"),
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
                    "echograph": use_echograph,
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


_ENGINE_DEDUPE_PRIORITY = (
    "builtin", "cpg", "php_worker", "phpstan", "opengrep", "psalm", "echograph",
)


def _sink_target_key(sink_node: str) -> str:
    """Normalize a sink snippet (e.g. '$x = update_option(...)') to its call name."""
    text = str(sink_node or "").strip()
    match = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", text)
    if match:
        return match.group(1).lower()
    return text.split("::")[-1].split("->")[-1].strip().lower()


def _coalesce_duplicate_survivors(
    conn: sqlite3.Connection,
    survivors: list[CandidatePath],
) -> tuple[int, list[dict[str, Any]]]:
    """Collapse OPEN rows from different engines that describe the same site.

    Only candidates that survived every gate take part, so a killed row can
    never absorb a surviving one. The primary row is chosen by engine
    priority (the native scanners carry richer source context); the others
    are marked MERGED (no kill receipt, so the kills-only ledger chain stays
    intact) and their engine evidence is recorded on the primary under
    corroborating_engines.
    """
    groups: dict[tuple, list[CandidatePath]] = {}
    for cand in survivors:
        key = (
            cand.class_id,
            canonicalize_path(cand.canonical_file),
            int(cand.line),
            _sink_target_key(cand.sink_node or cand.snippet),
        )
        groups.setdefault(key, []).append(cand)

    rank = {name: idx for idx, name in enumerate(_ENGINE_DEDUPE_PRIORITY)}
    merged = 0
    records: list[dict[str, Any]] = []
    for (class_id, file_path, line, sink_target), group in groups.items():
        if len(group) < 2:
            continue
        if len({cand.engine for cand in group}) < 2:
            # Same-engine rows at one location are distinct snippets/calls.
            continue
        ordered = sorted(
            group,
            key=lambda c: (rank.get(c.engine, len(rank)), c.engine, c.id),
        )
        primary, secondaries = ordered[0], ordered[1:]
        corroboration = list(primary.metadata.get("corroborating_engines") or [])
        for secondary in secondaries:
            entry: dict[str, Any] = {
                "engine": secondary.engine,
                "candidate_id": secondary.id,
                "hook": secondary.hook,
                "source_node": secondary.source_node,
                "sink_node": secondary.sink_node,
            }
            if secondary.engine == "echograph":
                entry["echograph_scope"] = secondary.metadata.get("echograph_scope")
                entry["guards_observed"] = secondary.metadata.get("guards_observed")
                entry["actor"] = secondary.metadata.get("actor")
                duplicates = secondary.metadata.get("echograph_duplicate_entrypoints")
                if duplicates:
                    entry["duplicate_entrypoints"] = duplicates
            corroboration.append(entry)
        primary.metadata["corroborating_engines"] = corroboration
        conn.execute(
            "UPDATE candidate_paths SET metadata_json = ? WHERE id = ?",
            (
                json.dumps(primary.metadata, sort_keys=True, separators=(",", ":")),
                primary.id,
            ),
        )
        for secondary in secondaries:
            conn.execute(
                "UPDATE candidate_paths SET status = 'MERGED' WHERE id = ? AND status = 'OPEN'",
                (secondary.id,),
            )
        merged += len(secondaries)
        records.append(
            {
                "class_id": class_id,
                "file": file_path,
                "line": line,
                "sink_target": sink_target,
                "primary_engine": primary.engine,
                "primary_candidate_id": primary.id,
                "merged_engines": sorted({cand.engine for cand in secondaries}),
                "merged_candidate_ids": [cand.id for cand in secondaries],
            }
        )
    return merged, records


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

    # Derive attacker roles from Cog3 entry_points: an ajax (priv)
    # callback is reachable by any authenticated role (lowest is
    # subscriber); nopriv is unauthenticated. CandidatePath is frozen,
    # so rebuild with the same field values plus attack_roles.
    from dataclasses import replace as _dc_replace

    roles_by_hook: dict[str, set[str]] = {}
    roles_by_callback: dict[str, set[str]] = {}
    try:
        conn2 = sqlite3.connect(uri, uri=True)
        try:
            _cb_rows = {}
            try:
                conn2.row_factory = sqlite3.Row
                for _r in conn2.execute(
                    "SELECT ep.hook_name, s.fqname FROM entry_points ep "
                    "JOIN symbols s ON s.id = ep.callback_symbol_id"
                ).fetchall():
                    _cb_rows[str(_r["hook_name"])] = str(_r["fqname"])
            except sqlite3.Error:
                _cb_rows = {}
            for row2 in conn2.execute(
                "SELECT hook_name, auth_context FROM entry_points"
            ).fetchall():
                ctx = str(row2[1] or "")
                if ctx == "unauthenticated":
                    roles = {"unauthenticated"}
                elif ctx in ("authenticated_any", "rest_permission_checked"):
                    roles = {"subscriber"}
                elif ctx == "admin_only":
                    roles = {"administrator"}
                else:
                    roles = set()
                if roles:
                    _hn = str(row2[0] or "")
                    roles_by_hook.setdefault(_hn, set()).update(roles)
                    _cb = _cb_rows.get(_hn)
                    if _cb:
                        roles_by_callback.setdefault(_cb, set()).update(roles)
        finally:
            conn2.close()
    except sqlite3.Error:
        roles_by_hook = {}
        roles_by_callback = {}

    # Reverse call graph (BFS depth 3): wrapper->handler chains such as
    # ``function delete_gateway(){ Paymob_Delete_Gateway::delete_gateway(); }``
    # where the registered callback is a 1-line wrapper around the real
    # handler containing the sink. ``callees`` maps callee fqname -> caller
    # fqnames; we walk callees backwards from the enclosing symbol.
    reverse_calls: dict[str, set[str]] = {}
    try:
        conn3 = sqlite3.connect(uri, uri=True)
        try:
            conn3.row_factory = sqlite3.Row
            for _er in conn3.execute(
                "SELECT cs.fqname AS caller, ce.fqname AS callee FROM call_edges e "
                "JOIN symbols cs ON cs.id = e.caller_symbol_id "
                "JOIN symbols ce ON ce.id = e.callee_symbol_id"
            ).fetchall():
                reverse_calls.setdefault(str(_er["callee"]), set()).add(str(_er["caller"]))
        finally:
            conn3.close()
    except sqlite3.Error:
        reverse_calls = {}

    def _roles_via_callers(enclosing_fqname: str) -> set[str]:
        if not reverse_calls or not roles_by_callback:
            return set()
        visited = {enclosing_fqname}
        frontier = [enclosing_fqname]
        for _depth in range(3):
            nxt: list[str] = []
            for cur in frontier:
                for caller in reverse_calls.get(cur, ()):
                    if caller in visited:
                        continue
                    visited.add(caller)
                    if caller in roles_by_callback:
                        return set(roles_by_callback[caller])
                    nxt.append(caller)
            frontier = nxt
            if not frontier:
                break
        return set()

    attached = 0
    for idx, candidate in enumerate(candidates):
        path_facts = facts_by_path.get(canonicalize_path(candidate.canonical_file), [])
        nearby = [
            fact for fact in path_facts
            if fact["line"] <= 0 or abs(fact["line"] - candidate.line) <= 24
        ][:40] if path_facts else []
        hook_roles: set[str] = set()
        cand_hook = str(candidate.hook or "")
        if cand_hook and cand_hook in roles_by_hook:
            hook_roles = set(roles_by_hook[cand_hook])
        # Fallback: builtin candidates carry hook="". Match by Cog3
        # callback symbol name appearing as a function definition in
        # the candidate context (the handler definition enclosing the
        # sink). No callback mention -> no roles (fail-closed).
        if not hook_roles and not cand_hook:
            ctx_text = candidate.context or ""
            for cb_name, cb_roles in roles_by_callback.items():
                if cb_name and ("function " + cb_name) in ctx_text:
                    hook_roles = set(cb_roles)
                    break
        # Wrapper tracing: enclosing symbol -> reverse callers (depth 3)
        # covers ``wp_ajax_X -> wrapper() -> Real_Handler::method()`` chains
        # where the sink is inside the callee, not the registered callback.
        if not hook_roles:
            ctx_text = candidate.context or ""
            m_fn = re.search(r"function\s+([A-Za-z_]\w*)\s*\(", ctx_text)
            class_m = re.search(r"class\s+([A-Za-z_]\w*)", ctx_text)
            if m_fn:
                short = m_fn.group(1)
                enclosing = f"{class_m.group(1)}::{short}" if class_m else short
                hook_roles = _roles_via_callers(enclosing)
                if not hook_roles:
                    hook_roles = _roles_via_callers(short)
        if nearby:
            candidate.metadata["graph_facts"] = nearby
            attached += len(nearby)
        if hook_roles and not candidate.attack_roles:
            candidates[idx] = _dc_replace(candidate, attack_roles=sorted(hook_roles))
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
    use_echograph: bool = False,
    echograph_slug: str = "",
    echograph_version: str = "",
    echograph_installs: int | None = None,
    echograph_lab_base_url: str | None = None,
    echograph_lab_events_path: Path | str | None = None,
    echograph_lab_ledger_path: Path | str | None = None,
    php_texts: dict[str, str] | None = None,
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
    # Snapshot the process-wide degradation log so this run's summary
    # only reports degradations that happened during this run.
    _degradations_start = len(get_degradations())
    eligible_classes = load_eligible_classes(eligibility_path)
    eligible_set = set(eligible_classes) if eligible_classes else None
    tool_versions = {
        "psalm": "not_requested",
        "opengrep": "not_requested",
        "phpstan": "not_requested",
        "php_worker": "not_requested",
        "echograph": "not_requested",
    }
    if use_echograph:
        try:
            from wp_audit_harness.echograph.candidates import scan_plugin as _sp
            del _sp  # Availability probe; the adapter imports the scanner lazily later.
            tool_versions["echograph"] = "scan_plugin:available"
        except Exception as exc:
            record_degradation("echograph_scanner", exc)
            tool_versions["echograph"] = "unavailable"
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
            use_echograph=use_echograph,
            upstream_fingerprint=(str(upstream_fingerprint or "") + "|lab=" + str(bool(echograph_lab_base_url and echograph_lab_events_path))),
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
            "echograph": use_echograph,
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
        echograph_summary: dict[str, Any] = {"status": "not_requested" if not use_echograph else "pending", "candidates": 0}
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
                futures[executor.submit(scan_workspace_builtin, workspace, eligible_classes=eligible_set, rel_files=effective_rel_files, wordfence_decjan_mode=wordfence_decjan_mode, php_texts=php_texts)] = "builtin"
            if use_cpg and not skip_engines:
                futures[executor.submit(scan_workspace_cpg, workspace, eligible_classes=eligible_set, rel_files=effective_rel_files, php_texts=php_texts)] = "cpg"
            if use_echograph and not skip_engines:
                futures[executor.submit(
                    run_echograph,
                    workspace,
                    slug=echograph_slug,
                    version=echograph_version,
                    installs=echograph_installs,
                    eligible_classes=eligible_set,
                    rel_files=effective_rel_files,
                    out_dir=Path(db_path).parent,
                    lab_base_url=echograph_lab_base_url,
                    lab_events_path=echograph_lab_events_path,
                    lab_ledger_path=echograph_lab_ledger_path,
                    php_texts=php_texts,
                )] = "echograph"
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
                    elif engine == "echograph":
                        ecands, ewarn, esummary = res
                        warnings.extend(ewarn)
                        discovered.extend(ecands)
                        echograph_summary = esummary
                        if esummary.get("status") == "error":
                            engine_statuses[engine] = "failed"
                        elif esummary.get("status") == "skipped_ineligible_class":
                            engine_statuses[engine] = "completed_no_witnesses"
                        else:
                            engine_statuses[engine] = (
                                "completed_with_witnesses" if ecands
                                else "completed_no_witnesses"
                            )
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
                            # "incomplete" from the worker means partial
                            # dynamic coverage by design (unresolved
                            # callbacks), not a scan failure. Surface it
                            # distinctly so rollups don't stamp Cog4
                            # INCOMPLETE for partial coverage alone.
                            else "completed_partial"
                        )
                    else:
                        discovered.extend(res)
                        engine_statuses[engine] = "completed"
                    engines_run.append(engine)
                except Exception as exc:
                    record_degradation(f"engine:{engine}", exc)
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
                            (json.dumps(candidate.metadata, sort_keys=True, separators=(",", ":")), candidate.id),
                        )
                    conn.commit()
        except Exception as _det_exc:  # never abort the pipeline
            record_degradation("detector_annotators", _det_exc)
            warnings.append(f"detector annotators failed; candidates remain open: {type(_det_exc).__name__}: {_det_exc}")
        kills_by_gate: dict[str, int] = {}
        auto_suppressed_count = 0
        killed_count = 0
        surviving_candidates: list[CandidatePath] = []

        # Wire-or-quarantine (2026-12-29): guard_prover was writing proof
        # artifacts *after* Cog4 ran (evidence_wiring, post-hoc), while the
        # G2/G3 kill checks read candidate.metadata["guard_proof"] -- which
        # nothing in the kill path ever populated, so those checks were dead.
        # Attach proofs here, before evaluate_all_gates, behind the prover's
        # own feature flag (default off; fingerprint below includes the flag
        # so toggling reopens cached decisions).
        guard_proof_count = 0
        guard_proof_dominating = 0
        try:
            from .guard_prover import feature_enabled as _gp_enabled
            from .guard_prover import prove_guard_dominance as _prove_guard
        except Exception as exc:  # noqa: BLE001 - prover is optional evidence
            record_degradation("guard_prover", exc)
            def _gp_enabled() -> bool:
                return False
        if _gp_enabled():
            for cand in open_candidates:
                # candidate.context is the scanner window around the sink
                # (context_start_line metadata anchors it); candidate.line
                # is the sink line in file coordinates. Rebuild the source
                # the prover expects: context text + offset mapping.
                text = cand.context or cand.snippet or ""
                if not text:
                    continue
                start = cand.metadata.get("context_start_line")
                if isinstance(start, int) and start > 0:
                    local_line = cand.line - start + 1
                else:
                    local_line = text.count("\n") + 1
                if local_line < 1 or local_line > text.count("\n") + 1:
                    continue
                try:
                    proof = _prove_guard(
                        text,
                        candidate_id=cand.id,
                        sink_line=local_line,
                        source_file=cand.canonical_file,
                    )
                except Exception as exc:  # noqa: BLE001 - never break the kill path
                    record_degradation("guard_prover", exc)
                    continue
                cand.metadata["guard_proof"] = proof
                guard_proof_count += 1
                if proof.get("verdict") == "dominating_guard":
                    guard_proof_dominating += 1
            if guard_proof_count:
                for cand in open_candidates:
                    if "guard_proof" in cand.metadata:
                        conn.execute(
                            "UPDATE candidate_paths SET metadata_json = ? WHERE id = ?",
                            (json.dumps(cand.metadata, sort_keys=True, separators=(",", ":")), cand.id),
                        )
                conn.commit()

        # Gap 7: SSA guard narrowing (default OFF). Only when
        # WP_AUDIT_GUARD_NARROWING=1: attach metadata['guard_narrowing'];
        # gates consume it only in that same flag-on path (see _guard_prover_kill).
        try:
            if os.environ.get("WP_AUDIT_GUARD_NARROWING", "").strip().lower() in {"1", "true", "yes", "on"}:
                from .guard_narrowing import analyze_guards as _analyze_guards
                for cand in open_candidates:
                    _text = cand.context or cand.snippet or ""
                    if not _text:
                        continue
                    _start = cand.metadata.get("context_start_line")
                    _local = cand.line - _start + 1 if isinstance(_start, int) and _start > 0 else _text.count("\n") + 1
                    if _local < 1 or _local > _text.count("\n") + 1:
                        continue
                    try:
                        cand.metadata["guard_narrowing"] = _analyze_guards(_text, _local)
                    except Exception as exc:  # noqa: BLE001 - never break kill path
                        record_degradation("guard_narrowing", exc)
                        continue
                _gn_list = [c for c in open_candidates if "guard_narrowing" in c.metadata]
                if _gn_list:
                    for cand in _gn_list:
                        conn.execute(
                            "UPDATE candidate_paths SET metadata_json = ? WHERE id = ?",
                            (json.dumps(cand.metadata, sort_keys=True, separators=(",", ":")), cand.id),
                        )
                    conn.commit()
        except Exception as exc:  # noqa: BLE001
            record_degradation("guard_narrowing", exc)
            pass

        # Proof planes (2026-12-31 correctness fix): produce the six planes
        # G2/G3/G4/G5/G8/G9 consume before gates run. Sink-bound and
        # fail-closed; see proof_producers.py.
        proof_plane_attached = 0
        graph_db_for_proofs = None
        try:
            if graph_db_path is not None and Path(graph_db_path).is_file():
                from cog3_graph.db import CodeGraphDB as _CodeGraphDB
                graph_db_for_proofs = _CodeGraphDB.open_readonly(Path(graph_db_path))
        except Exception as exc:  # noqa: BLE001 - graph corroboration is optional
            record_degradation("graph_db", exc)
            graph_db_for_proofs = None
        try:
            from .proof_producers import attach_proof_planes as _attach_planes
            for cand in open_candidates:
                proof_plane_attached += len(_attach_planes(cand, workspace=workspace, graph_db=graph_db_for_proofs))
            if proof_plane_attached:
                for cand in open_candidates:
                    conn.execute(
                        "UPDATE candidate_paths SET metadata_json = ? WHERE id = ?",
                        (json.dumps(cand.metadata, sort_keys=True, separators=(",", ":")), cand.id),
                    )
                conn.commit()
        except Exception as exc:  # noqa: BLE001 - producers must never break the kill path
            record_degradation("proof_planes", exc)
            proof_plane_attached = 0
        finally:
            try:
                if graph_db_for_proofs is not None:
                    graph_db_for_proofs.close()
            except Exception as exc:
                record_degradation("graph_db", exc)
                pass

        # S3: taint-map trie + escaping-state kill path (item 2 policy plane).
        # Proofs are built by walking Cog3 graph facts (and the guard-prover
        # proof attached above) into a real TaintMap trie; the old regex-only
        # attachment is kept ONLY as a labelled fallback when no graph facts
        # are available, and G3T cannot kill on fallback provenance.
        # Escaping credit is granted context-specifically via value_domain
        # (sanitize_* / esc_* cover only their declared sink contexts) or by
        # a dominating guard proof -- never blanket credit.
        # Both planes are default-on (env vars are explicit opt-outs) except
        # the value-domain plane, which is opt-in (dormant otherwise).
        # Attach positive safe proofs to metadata BEFORE evaluate_all_gates;
        # G3T kills only on a proven-safe proof -- unknown state never clears
        # taint. Metadata is persisted so the kill is receipted/replayable.
        taint_attach_count = 0
        taint_regex_fallback_count = 0
        escaping_attach_count = 0
        try:
            from .taint_map import TaintMap as _TaintMap
            from .taint_map import detect_key_injection as _tm_detect
            from .taint_map import feature_enabled as _tm_enabled
        except Exception as exc:  # noqa: BLE001 - taint plane is optional evidence
            record_degradation("taint_map", exc)
            def _tm_enabled() -> bool:
                return False
            _tm_detect = None  # type: ignore[assignment]
            _TaintMap = None  # type: ignore[assignment]
        try:
            from .escaping_state import detect_wp_unslash_preservation as _es_detect
            from .escaping_state import feature_enabled as _es_enabled
        except Exception as exc:  # noqa: BLE001 - escaping plane is optional evidence
            record_degradation("escaping_state", exc)
            def _es_enabled() -> bool:
                return False
            _es_detect = None  # type: ignore[assignment]
        try:
            from .value_domain import feature_enabled as _vd_enabled
            from .value_domain import sanitizer_effect as _sanitizer_effect
        except Exception as exc:  # noqa: BLE001 - value-domain plane is optional evidence
            record_degradation("value_domain", exc)
            def _vd_enabled() -> bool:
                return False
            _sanitizer_effect = None  # type: ignore[assignment]
        _tm_on = bool(_tm_enabled()) if _tm_detect is not None else False
        _es_on = bool(_es_enabled()) if _es_detect is not None else False
        _vd_on = bool(_vd_enabled()) if _sanitizer_effect is not None else False
        if _tm_on or _es_on:
            import re as _re
            _OPT_SINK_RE = _re.compile(r"\b(update_(?:site_)?option|update_(?:post_|user_|term_)?meta|add_(?:site_)?option|set_(?:site_)?transient)\s*\(")
            _REQ_RE = _re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)|php://input")
            _UNSLASH_RE = _re.compile(r"\b(?:wp_unslash|stripslashes)\s*\(")
            _CALL_RE = _re.compile(r"\b(wp_unslash|stripslashes|esc_sql|absint|intval|sanitize_\w+)\s*\(")
            _ESC_CALL_RE = _re.compile(r"\b(esc_html|esc_attr|esc_js|esc_url|esc_sql|wp_kses(?:_post)?|sanitize_\w+)\s*\(")
            for cand in open_candidates:
                try:
                    _text = cand.context or cand.snippet or ""
                    _line = cand.snippet or cand.sink_node or ""
                    _graph_facts = cand.metadata.get("graph_facts") or []
                    _has_graph_facts = bool(_graph_facts)
                    if _tm_on and _TaintMap is not None:
                        _trie = _TaintMap()
                        for _fact in _graph_facts:
                            _ft = str(_fact.get("fact_type") or "")
                            _obj = str(_fact.get("object") or "")
                            _subj = str(_fact.get("subject") or "")
                            if _ft == "request_source":
                                _trie.set(_obj or _subj or "*", mask=0x400, source=_obj or _subj)
                        # Proof must concern THIS candidate's own sink line;
                        # searching the whole window attached an update_option
                        # proof to unrelated candidates and G3T killed them.
                        _m = _OPT_SINK_RE.search(_line)
                        if _m:
                            _args = _line[_m.end():]
                            _first = _args.split(",", 1)[0] if "," in _args else _args
                            _rest = _args.split(",", 1)[1] if "," in _args else ""
                            _req_line = bool(_REQ_RE.search(_line))
                            if _has_graph_facts:
                                # Walk window assignments into the trie: a var
                                # assigned from a request source (or from an
                                # already-tainted var, incl. concatenation)
                                # is tainted; query the trie per sink-arg token.
                                _tainted: set[str] = set()
                                for _fact in _graph_facts:
                                    if str(_fact.get("fact_type") or "") == "request_source":
                                        for _tok in _re.findall(r"\$\w+", str(_fact.get("object") or "") + " " + str(_fact.get("subject") or "")):
                                            _tainted.add(_tok)
                                for _assign in _re.finditer(r"(\$\w+)\s*=\s*([^;\n]+)", _text or ""):
                                    _rhs = _assign.group(2)
                                    if _REQ_RE.search(_rhs) or any(_t in _rhs for _t in _tainted):
                                        _tainted.add(_assign.group(1))
                                # foreach (tainted as $k => $v): loop vars are
                                # tainted when the iterated expression is.
                                for _fe in _re.finditer(r"foreach\s*\(\s*([^)]+?)\s+as\s+(?:(\$\w+)\s*=>\s*)?(\$\w+)", _text or ""):
                                    _src, _kvar, _vvar = _fe.group(1), _fe.group(2), _fe.group(3)
                                    if _REQ_RE.search(_src) or any(_t in _src for _t in _tainted):
                                        if _kvar:
                                            _tainted.add(_kvar)
                                        _tainted.add(_vvar)
                                for _tv in _tainted:
                                    _trie.set(_tv, mask=0x400, source=_tv)
                                def _trie_mask(_expr: str) -> int:
                                    _mask = 0
                                    if _REQ_RE.search(_expr):
                                        _mask |= 0x400
                                    for _tok in _re.findall(r"\$\w+", _expr):
                                        _hit = _trie.get(_tok)
                                        if _hit:
                                            _mask |= int(_hit.get("mask") or 0)
                                    return _mask
                                _key_mask = _trie_mask(_first)
                                _val_mask = _trie_mask(_rest)
                                _prov = "cog4_taint_map"
                            else:
                                _key_tainted = bool(_REQ_RE.search(_first)) or (_req_line and bool(_re.search(r"\$\w+", _first)))
                                _key_mask = 0x400 if _key_tainted else 0
                                _val_mask = 0x400 if _req_line else 0
                                _prov = "cog4_taint_map_regex_fallback"
                            _rec = _tm_detect(cand.id, _m.group(1), _key_mask, _val_mask)
                            if _rec.get("verdict") == "killed":
                                cand.metadata["taint_map_proof"] = {
                                    "candidate_id": cand.id,
                                    "option_sink": _m.group(1),
                                    "key_taint_mask": _key_mask,
                                    "value_taint_mask": _val_mask,
                                    "key_vulnerable": _key_mask > 0,
                                    "value_vulnerable": _val_mask > 0,
                                    "verdict": "proven_untainted",
                                    "provenance": _prov,
                                    "receipt": _rec.get("receipt", ""),
                                }
                                taint_attach_count += 1
                                if _prov.endswith("regex_fallback"):
                                    taint_regex_fallback_count += 1
                    if _es_on:
                        _window = (_text + "\n" + _line) if _text else _line
                        _credit_reason = ""
                        _credit_calls: list[str] = []
                        # Sink-argument-bound escaping credit (2026-12-31):
                        # a sanitizer counts only wrapped around the exact
                        # sink variable. A dominating guard proof grants NO
                        # escaping credit and no synthetic esc_sql (removed).
                        _sink_ctx = ""
                        _cls = (cand.class_id or "").lower()
                        _sink_l = (_line or "").lower() + " " + (cand.sink_node or "").lower() + " " + _cls
                        if "sql" in _sink_l or "query" in _sink_l or "wpdb" in _sink_l:
                            _sink_ctx = "sql_value"
                        elif "xss" in _cls or "echo" in _sink_l or "print" in _sink_l:
                            _sink_ctx = "html_body"
                        elif "upload" in _sink_l or "file" in _cls or "path" in _sink_l or "include" in _sink_l:
                            _sink_ctx = "path"
                        elif "option" in _sink_l or "meta" in _sink_l:
                            _sink_ctx = "option_key"
                        elif "header" in _sink_l:
                            _sink_ctx = "header"
                        _sink_var_m = _re.search(r"\$(\w+)", _line) or _re.search(r"\$(\w+)", cand.sink_node or "")
                        _sink_var = "$" + _sink_var_m.group(1) if _sink_var_m else ""
                        _bound_calls: list[str] = []
                        if _sink_var:
                            _esc_var = _re.escape(_sink_var)
                            for _cm in _re.finditer(r"\b(esc_html|esc_attr|esc_js|esc_url|esc_sql|wp_kses(?:_post)?|sanitize_\w+|absint|intval)\s*\(\s*" + _esc_var + r"\b", _line):
                                _bound_calls.append(_cm.group(1))
                            if not _bound_calls:
                                for _am in _re.finditer(_esc_var + r"\s*=\s*(?:wp_unslash\s*\(\s*)?\b(esc_html|esc_attr|esc_js|esc_url|esc_sql|wp_kses(?:_post)?|sanitize_\w+|absint|intval)\s*\(", _window):
                                    _bound_calls.append(_am.group(1))
                        if _vd_on and _sanitizer_effect is not None and _sink_ctx and _bound_calls:
                            for _fn in _bound_calls:
                                if _sanitizer_effect(_fn, _sink_ctx).get("effect") == "effective":
                                    _credit_reason = f"sanitizer_context:{_fn}->{_sink_ctx}"
                                    break
                        _unslash = bool(_sink_var and _re.search(r"\b(?:wp_unslash|stripslashes)\s*\(\s*" + _re.escape(_sink_var) + r"\b", _window))
                        if (_unslash or _credit_reason) and _es_detect is not None:
                            _calls = list(dict.fromkeys(_bound_calls))
                            if _unslash:
                                _calls = ["wp_unslash"] + _calls
                            _variable = _sink_var
                            _mask = 0xFFFF if _REQ_RE.search(_window) else 0
                            _erec = _es_detect(cand.id, _variable, _mask, _calls, sink=(_line.strip()[:120] or cand.sink_node))
                            if _erec.get("verdict") == "killed":
                                cand.metadata["escaping_state_proof"] = {
                                    "candidate_id": cand.id,
                                    "variable": _variable,
                                    "effective_mask": 0,
                                    "verdict": "proven_safe",
                                    "provenance": "cog4_escaping_state",
                                    "receipt": _erec.get("receipt", ""),
                                    "credit_reason": _credit_reason or "unslash_sanitizer",
                                    "sink_argument": _variable,
                                    "sanitizers_bound_to_sink_argument": list(_bound_calls),
                                }
                                escaping_attach_count += 1
                except Exception as exc:  # noqa: BLE001 - never break the kill path
                    record_degradation("policy_planes", exc)
                    continue
            if taint_attach_count or escaping_attach_count or taint_regex_fallback_count:
                for cand in open_candidates:
                    if "taint_map_proof" in cand.metadata or "escaping_state_proof" in cand.metadata:
                        conn.execute(
                            "UPDATE candidate_paths SET metadata_json = ? WHERE id = ?",
                            (json.dumps(cand.metadata, sort_keys=True, separators=(",", ":")), cand.id),
                        )
                conn.commit()

        # Gap5: template analysis attached (evidence only, never a verdict)
        try:
            if os.environ.get("WP_AUDIT_TEMPLATE_ENGINE","").strip().lower() in {"1","true","yes","on"}:
                from .template_engine import analyze_mixed_template as _amt
                for cand in open_candidates:
                    try:
                        _src = (cand.context or cand.snippet or "")
                        if "." in _src and "$" in _src:
                            cand.metadata["template_analysis"] = _amt(cand.id, _src)
                    except Exception as exc:
                        record_degradation("template_engine", exc)
                        continue
        except Exception as exc:
            record_degradation("template_engine", exc)
            pass
        for cand in open_candidates:
            decision = evaluate_all_gates(cand, wordfence_decjan_mode=wordfence_decjan_mode)
            if not decision.killed:
                surviving_candidates.append(cand)
                continue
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

        merged_duplicates, merged_records = _coalesce_duplicate_survivors(conn, surviving_candidates)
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
            if name == "echograph":
                return "changed_files" if effective_rel_files is not None else "full_workspace"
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
                "incomplete_reasons": list(php_worker_result.warnings)[:5],
                "stderr_excerpt": (php_worker_result.warnings[0][:500] if php_worker_result.warnings else ""),
            }
        coverage_details["ssrf_gate"] = "on" if _ssrf_gate_on() else "off(evidence-only)"
        coverage_details["taint_proofs"] = {"attached": taint_attach_count, "regex_fallback": taint_regex_fallback_count}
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
            merged_duplicate_count=merged_duplicates,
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
            witness_count=witness_count,
            witness_evidence=witness_evidence,
            merged_duplicates=merged_records,
            graph_facts_count=graph_facts_count,
            guard_proof_count=guard_proof_count,
            guard_proof_dominating_count=guard_proof_dominating,
            taint_proof_attach_count=taint_attach_count,
            taint_regex_fallback_count=taint_regex_fallback_count,
            escaping_proof_attach_count=escaping_attach_count,
            ssrf_gate=("on" if _ssrf_gate_on() else "off(evidence-only)"),
            external_tool_versions=tool_versions,
            raw_analyzer_reports=raw_analyzer_reports,
            receipt_schema_version=RECEIPT_SCHEMA_VERSION,
            echograph_summary=echograph_summary,
            degradations=get_degradations()[_degradations_start:],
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
