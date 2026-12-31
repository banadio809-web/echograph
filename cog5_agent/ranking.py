"""Deterministic multi-signal candidate ranking for Cog 5 (audit P0-7/P1-9).

Historically ``rank_score`` was effectively binary (0.8 unauthenticated /
0.5 everything else, assigned by the harness bridges). This module
replaces that with a documented weighted combination of the signals
already present on a candidate/path record (``candidate_paths`` row +
its ``annotations_json``). It only *consumes* those signals -- it never
computes EchoSpider joins or reachability itself.

Formula (weights renormalised over whichever signals are present)::

    rank = clamp01( sum(w_i * s_i) / sum(w_i present) )

    class severity weight   w=0.30  s in [0,1] from CLASS_SEVERITY_WEIGHTS
    privilege exposure      w=0.25  s = 1 - min_actor_rank/5
                                    (unauth 1.0, subscriber 0.8, admin 0.0)
    scanner CVSS/severity   w=0.20  s = cvss/10, or severity word
                                    (critical .95 high .80 medium .55
                                     low .30 info .10) when no CVSS
    EchoSpider join         w=0.15  s from annotations signal_level
                                    (corroborated 1.0, candidate 0.55) and/or
                                    match_quality in [0,1] (averaged if both)
    taint confidence        w=0.10  s = taint_confidence/static_confidence

Privilege evidence, most-exposed first: scanner_privilege_rank (int
0=anonymous .. 5=administrator, scanner_bridge._RANK_ACTOR),
attacker_role_evidence.attacker_roles (Cog4/Cog3 proof), then the
row's auth_context. The minimum (most exposed) evidenced actor wins.

Fallback: when *no* signal is present (unknown vuln class, no known
actor, no CVSS/join/taint signal), the legacy behaviour is preserved
byte-for-byte: the stored rank_score if one was supplied, else the old
binary 0.8 (unauthenticated) / 0.5.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Mapping

# Severity weight per (normalized) vuln class, in [0,1].
CLASS_SEVERITY_WEIGHTS: dict[str, float] = {
    "rce": 1.0, "cmdi": 1.0, "command_injection": 1.0,
    "exec": 1.0, "code_injection": 1.0, "remote_code_execution": 1.0,
    "sqli": 0.92, "sql_injection": 0.92,
    "obj_inj": 0.92, "object_injection": 0.92, "deserialization": 0.92,
    "php_object_injection": 0.92, "unserialize": 0.92,
    "priv_esc": 0.92, "privilege_escalation": 0.92,
    "auth_bypass": 0.92, "auth_session": 0.92,
    "file_upload": 0.92, "arbitrary_file_upload": 0.92,
    "file_write": 0.9, "arbitrary_file_write": 0.9,
    "file_read": 0.85, "arbitrary_file_read": 0.85,
    "file_delete": 0.85, "arbitrary_file_delete": 0.85,
    "lfi": 0.85, "local_file_inclusion": 0.85, "path_traversal": 0.85,
    "ssrf": 0.85,
    "missing_auth": 0.78, "authz": 0.78, "broken_access_control": 0.78,
    "idor": 0.78,
    "options_update": 0.75, "arbitrary_options_update": 0.75,
    "xss": 0.68, "stored_xss": 0.72, "reflected_xss": 0.62, "dom_xss": 0.6,
    "csrf": 0.5,
    "session_fixation": 0.45,
    "open_redirect": 0.42,
    "info_disclosure": 0.38, "information_disclosure": 0.38,
}

# Actor -> exposure rank 0 (anonymous) .. 5 (administrator); mirrors
# cog5_agent.reachability.ROLE_RANK and cog7 scanner_bridge._RANK_ACTOR.
ACTOR_RANK: dict[str, int] = {
    "anonymous": 0, "unauth": 0, "unauthenticated": 0, "nopriv": 0,
    "subscriber": 1, "customer": 1,
    "contributor": 2, "author": 3,
    "editor": 4, "shop_manager": 4,
    "administrator": 5, "admin": 5,
}

SEVERITY_WORD_WEIGHTS: dict[str, float] = {
    "critical": 0.95, "high": 0.8, "medium": 0.55,
    "low": 0.3, "info": 0.1, "informational": 0.1, "none": 0.0,
}

SIGNAL_LEVEL_WEIGHTS: dict[str, float] = {
    "corroborated": 1.0, "candidate": 0.55, "weak": 0.3,
}

_W_CLASS, _W_PRIV, _W_CVSS, _W_JOIN, _W_TAINT = 0.30, 0.25, 0.20, 0.15, 0.10


def _clamp01(v: float) -> float:
    return min(1.0, max(0.0, float(v)))


def _num(v: Any) -> float | None:
    if isinstance(v, bool) or v is None:
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if f == f else None  # NaN guard


def _annotations_of(record: Mapping[str, Any]) -> dict[str, Any]:
    ann = record.get("annotations")
    if isinstance(ann, Mapping):
        return dict(ann)
    raw = record.get("annotations_json")
    if isinstance(raw, Mapping):
        return dict(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            return dict(parsed) if isinstance(parsed, Mapping) else {}
        except (TypeError, ValueError):
            return {}
    meta = record.get("metadata")
    return dict(meta) if isinstance(meta, Mapping) else {}


def _pick(record: Mapping[str, Any], ann: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if record.get(key) is not None:
            return record[key]
        if ann.get(key) is not None:
            return ann[key]
        meta = ann.get("metadata")
        if isinstance(meta, Mapping) and meta.get(key) is not None:
            return meta[key]
    return None


def _actor_rank(record: Mapping[str, Any], ann: Mapping[str, Any]) -> int | None:
    ranks: list[int] = []
    priv_rank = _num(_pick(record, ann, "scanner_privilege_rank", "privilege_rank"))
    if priv_rank is not None:
        ranks.append(int(round(min(5.0, max(0.0, priv_rank)))))
    evidence = _pick(record, ann, "attacker_role_evidence")
    if isinstance(evidence, Mapping):
        roles = evidence.get("attacker_roles") or evidence.get("roles") or []
        if isinstance(roles, (list, tuple)):
            ranks.extend(ACTOR_RANK[str(r).strip().lower()] for r in roles
                         if str(r).strip().lower() in ACTOR_RANK)
        for key in ("min_role", "role", "actor"):
            r = ACTOR_RANK.get(str(evidence.get(key) or "").strip().lower())
            if r is not None:
                ranks.append(r)
    # Proven attacker-role evidence (scanner rank / Cog4 proof) beats the
    # bare auth_context hint; the hint is only used when neither exists.
    if ranks:
        return min(ranks)
    auth = str(_pick(record, ann, "auth_context", "actor") or "").strip().lower()
    if auth in ACTOR_RANK:
        return ACTOR_RANK[auth]
    if "nopriv" in auth or "unauth" in auth or auth == "anonymous":
        return 0
    return None


def _join_signal(record: Mapping[str, Any], ann: Mapping[str, Any]) -> float | None:
    parts: list[float] = []
    level = _pick(record, ann, "signal_level", "echospider_signal_level")
    if level is None:
        for nest in ("echospider_join", "echospider", "join"):
            sub = ann.get(nest)
            if isinstance(sub, Mapping) and sub.get("signal_level") is not None:
                level = sub["signal_level"]
                break
    if isinstance(level, str):
        w = SIGNAL_LEVEL_WEIGHTS.get(level.strip().lower())
        if w is not None:
            parts.append(w)
    mq = _num(_pick(record, ann, "match_quality", "echospider_match_quality"))
    if mq is None:
        for nest in ("echospider_join", "echospider", "join"):
            sub = ann.get(nest)
            if isinstance(sub, Mapping):
                mq = _num(sub.get("match_quality"))
                if mq is not None:
                    break
    if mq is not None:
        parts.append(_clamp01(mq))
    return sum(parts) / len(parts) if parts else None


def legacy_rank(record: Mapping[str, Any]) -> float:
    """Old binary fallback: stored rank if given, else 0.8 unauth / 0.5."""
    stored = _num(record.get("rank_score"))
    if stored is not None and 0.0 <= stored <= 1.0:
        return stored
    auth = str(record.get("auth_context") or "").strip().lower()
    if auth in ("unauthenticated", "unauth", "anonymous", "nopriv") or "nopriv" in auth:
        return 0.8
    return 0.5


def score_components(record: Mapping[str, Any]) -> dict[str, float]:
    """Return the present signal components (each in [0,1]) for a record."""
    ann = _annotations_of(record)
    out: dict[str, float] = {}
    cls = str(_pick(record, ann, "vuln_class", "class_id", "scanner_category") or "")
    cls = cls.strip().lower().replace("-", "_").replace(" ", "_")
    if cls in CLASS_SEVERITY_WEIGHTS:
        out["class"] = CLASS_SEVERITY_WEIGHTS[cls]
    rank = _actor_rank(record, ann)
    if rank is not None:
        out["privilege"] = _clamp01(1.0 - rank / 5.0)
    cvss = _num(_pick(record, ann, "scanner_cvss_score", "scanner_cvss", "cvss_score", "cvss"))
    if cvss is not None:
        out["cvss"] = _clamp01(cvss / 10.0)
    else:
        sev = str(_pick(record, ann, "scanner_severity", "severity") or "").strip().lower()
        if sev in SEVERITY_WORD_WEIGHTS:
            out["cvss"] = SEVERITY_WORD_WEIGHTS[sev]
    join = _join_signal(record, ann)
    if join is not None:
        out["join"] = _clamp01(join)
    taint = _num(_pick(record, ann, "taint_confidence", "static_confidence"))
    if taint is None:
        taint = _num(_pick(record, ann, "confidence"))
        if taint is None:
            worker = ann.get("php_worker_evidence")
            if isinstance(worker, Mapping):
                taint = _num(worker.get("confidence"))
    if taint is not None:
        out["taint"] = _clamp01(taint)
    return out


_WEIGHTS = {"class": _W_CLASS, "privilege": _W_PRIV, "cvss": _W_CVSS,
            "join": _W_JOIN, "taint": _W_TAINT}


def compute_rank(record: Mapping[str, Any]) -> float:
    """Score a candidate/path record into rank_score in [0,1] (see module doc)."""
    comps = score_components(record)
    # The bare auth_context hint alone was exactly the old binary basis;
    # preserve the legacy value when it is the ONLY signal present.
    if not comps or set(comps) == {"privilege"}:
        return legacy_rank(record)
    num = sum(_WEIGHTS[k] * v for k, v in comps.items())
    den = sum(_WEIGHTS[k] for k in comps)
    return round(_clamp01(num / den), 4) if den > 0 else legacy_rank(record)


def rescore_open_paths(conn: sqlite3.Connection) -> int:
    """Recompute rank_score for every OPEN candidate_path; return rows changed.

    Idempotent and deterministic; only rank_score is written (no schema
    or annotations mutation). Failures (e.g. read-only connection) return
    0 -- stored ranks stay as bridged rather than breaking the run.
    """
    try:
        rows = conn.execute(
            "SELECT path_id, vuln_class, auth_context, rank_score, annotations_json "
            "FROM candidate_paths WHERE status = 'OPEN'"
        ).fetchall()
    except sqlite3.Error:
        return 0
    changed = 0
    try:
        for row in rows:
            record = {
                "vuln_class": row["vuln_class"],
                "auth_context": row["auth_context"],
                "rank_score": row["rank_score"],
                "annotations_json": row["annotations_json"],
            }
            new_rank = compute_rank(record)
            if abs(new_rank - float(row["rank_score"] or 0.0)) > 1e-9:
                conn.execute(
                    "UPDATE candidate_paths SET rank_score = ? WHERE path_id = ? AND status = 'OPEN'",
                    (new_rank, row["path_id"]),
                )
                changed += 1
        if changed:
            conn.commit()
    except sqlite3.Error:
        return changed
    return changed


__all__ = ["ACTOR_RANK", "CLASS_SEVERITY_WEIGHTS", "compute_rank",
           "legacy_rank", "rescore_open_paths", "score_components"]
