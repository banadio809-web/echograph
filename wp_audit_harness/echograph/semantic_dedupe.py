"""Semantic (topic-level) deduplication across plugins/clones.

A semantic fingerprint hashes only bug-shaping traits -- vuln class, a
canonicalised sink kind, a guard-pattern bucket and the entrypoint kind.
Plugin slug, file path, line, handler name and actor are deliberately
excluded, so the same bug shipped in two plugins collides.

Similarity is a weighted Jaccard over per-category token sets (class / sink /
guard / context). Proposals only ever write *proposed* links; merging is a
separate human action (apply_human_merge).
"""
from __future__ import annotations

import hashlib
import json
import re

_TOKEN_RE = re.compile(r"[a-z0-9]+")
STOP_TOKENS = {"the", "a", "an", "of", "in", "on", "to", "via", "with", "and", "or", "unknown", "none", "na"}

SINK_ALIASES = {
    "sql_query": "sql_query", "sqlquery": "sql_query", "wpdb_query": "sql_query",
    "db_query": "sql_query", "query": "sql_query", "raw_query": "sql_query",
    "mysqli_query": "sql_query", "pdo_query": "sql_query",
    "select_query": "sql_query", "insert_query": "sql_query", "update_query": "sql_query",
    "echo": "output", "print": "output", "output": "output", "html_output": "output",
    "render": "output", "response_body": "output",
    "include": "file_include", "require": "file_include", "include_once": "file_include",
    "require_once": "file_include", "file_include": "file_include", "lfi": "file_include",
    "file_read": "file_read", "read_file": "file_read", "file_get_contents": "file_read",
    "download": "file_read",
    "update_option": "update_option", "updateoption": "update_option",
    "add_option": "update_option", "set_option": "update_option",
    "option_write": "update_option", "update_site_option": "update_option",
    "update_post_meta": "meta_write", "update_user_meta": "meta_write",
    "meta_write": "meta_write", "add_post_meta": "meta_write", "add_user_meta": "meta_write",
    "update_post": "post_write", "insert_post": "post_write", "post_write": "post_write",
    "unserialize": "unserialize", "maybe_unserialize": "unserialize", "deserialize": "unserialize",
    "eval": "code_exec", "exec": "code_exec", "shell_exec": "code_exec", "system": "code_exec",
    "passthru": "code_exec", "code_exec": "code_exec", "call_user_func": "code_exec",
    "curl_exec": "http_request", "wp_remote_get": "http_request", "wp_remote_post": "http_request",
    "http_request": "http_request", "ssrf_sink": "http_request",
    "wp_redirect": "redirect", "header_location": "redirect", "redirect": "redirect",
    "header": "header_write", "header_write": "header_write", "setcookie": "header_write",
    "fwrite": "file_write", "file_put_contents": "file_write", "file_write": "file_write",
    "unlink": "file_delete", "file_delete": "file_delete", "delete_file": "file_delete",
    "move_uploaded_file": "file_upload", "upload": "file_upload", "file_upload": "file_upload",
}

CLASS_ALIASES = {
    "sql_injection": "sqli", "sqlinjection": "sqli", "sqli": "sqli",
    "cross_site_scripting": "xss", "xss": "xss", "stored_xss": "xss", "reflected_xss": "xss",
    "dom_xss": "xss", "cross_site_request_forgery": "csrf", "csrf": "csrf",
    "server_side_request_forgery": "ssrf", "ssrf": "ssrf",
    "rce": "command_injection", "remote_code_execution": "command_injection",
    "command_injection": "command_injection", "os_command_injection": "command_injection",
    "lfi": "file_inclusion", "rfi": "file_inclusion", "file_inclusion": "file_inclusion",
    "path_traversal": "path_traversal", "directory_traversal": "path_traversal",
    "deserialization": "unsafe_deserialization", "unsafe_deserialization": "unsafe_deserialization",
    "unserialize": "unsafe_deserialization",
    "open_redirect": "open_redirect", "redirect": "open_redirect",
    "header_injection": "header_injection", "response_splitting": "header_injection",
    "unauthorized_state_write": "unauthorized_state_write", "state_write": "unauthorized_state_write",
    "auth_bypass": "unauthorized_state_write", "broken_access_control": "unauthorized_state_write",
    "privilege_escalation": "unauthorized_state_write", "missing_authorization": "unauthorized_state_write",
}


def tokenize(value):
    """Lowercase alphanumeric tokens (camelCase split, underscores split)."""
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        out = []
        for item in value:
            out.extend(tokenize(item))
        return out
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(value))
    return [t for t in _TOKEN_RE.findall(text.lower()) if t and t not in STOP_TOKENS]


def _slugify(value):
    return "_".join(tokenize(value)) if value is not None else ""


def normalize_sink_kind(value):
    raw = _slugify(value)
    if not raw:
        return "unknown"
    if raw in SINK_ALIASES:
        return SINK_ALIASES[raw]
    compact = raw.replace("_", "")
    return SINK_ALIASES.get(compact, raw)


def normalize_vuln_class(value):
    raw = _slugify(value)
    if not raw:
        return "unknown"
    if raw in CLASS_ALIASES:
        return CLASS_ALIASES[raw]
    compact = raw.replace("_", "")
    return CLASS_ALIASES.get(compact, raw)


def _sink_of(candidate):
    sink = candidate.get("sink") if isinstance(candidate.get("sink"), dict) else {}
    return normalize_sink_kind(
        candidate.get("sink_kind") or sink.get("kind") or sink.get("type")
        or sink.get("target") or candidate.get("sink_target") or "")


def _class_of(candidate):
    return normalize_vuln_class(candidate.get("vuln_class") or candidate.get("class")
                                or candidate.get("vulnerability_type") or candidate.get("type") or "")


def guard_pattern_bucket(candidate):
    """Collapse the many guard spellings in corpus data to one bucket."""
    texts = []
    for key in ("guard_pattern", "guard_expectation", "missing_guard", "guard_bucket"):
        if candidate.get(key) is not None:
            texts.append(str(candidate[key]))
    guards = candidate.get("guards_observed") or candidate.get("guards") or []
    if isinstance(guards, (list, tuple, set)):
        texts.extend(str(g) for g in guards)
    elif guards:
        texts.append(str(guards))
    joined = " ".join(texts).lower().replace("-", "_")
    if not joined.strip():
        return "unknown"
    has_cap = any(t in joined for t in ("capability", "current_user_can", "permission_callback", "manage_options", "edit_posts"))
    has_nonce = "nonce" in joined
    has_token = any(t in joined for t in ("token", "signature", "hmac", "hash_equals"))
    no_guard = any(t in joined for t in ("none_observed", "no_guard", "missing", "unguarded", "none observed"))
    if "permission_callback" in joined:
        return "permission_callback"
    if "capability_and_nonce" in joined or (has_cap and has_nonce):
        return "capability_and_nonce"
    if has_token:
        return "token"
    if has_cap:
        return "capability"
    if has_nonce:
        return "nonce_only"
    if no_guard or joined.strip() in ("none", "[]"):
        return "none_observed"
    if "unknown" in joined:
        return "unknown"
    return _slugify(joined) or "unknown"


def _entrypoint_kind(candidate):
    entry = candidate.get("entrypoint") if isinstance(candidate.get("entrypoint"), dict) else {}
    raw = (candidate.get("entrypoint_kind") or entry.get("kind") or entry.get("type")
           or candidate.get("entry_kind") or candidate.get("entry_type") or "")
    return _slugify(raw) or "unknown"


def _context_of(candidate):
    parts = [candidate.get("context"), candidate.get("title"), candidate.get("summary")]
    sink = candidate.get("sink") if isinstance(candidate.get("sink"), dict) else {}
    parts.append(sink.get("context"))
    return " ".join(str(p) for p in parts if p)


def semantic_components(candidate):
    """Bug-shaping components; slug/path/line/actor/handler are excluded."""
    if not isinstance(candidate, dict):
        raise ValueError("candidate must be a dict")
    return {
        "vuln_class": _class_of(candidate),
        "sink_kind": _sink_of(candidate),
        "guard_bucket": guard_pattern_bucket(candidate),
        "entrypoint_kind": _entrypoint_kind(candidate),
    }


def semantic_fingerprint(candidate):
    """Hash of the bug-shaping components only (see module docstring)."""
    c = semantic_components(candidate)
    key = "|".join((c["vuln_class"], c["sink_kind"], c["guard_bucket"], c["entrypoint_kind"]))
    return "SEM-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]


def token_sets(candidate):
    c = semantic_components(candidate)
    return {
        "class": set(tokenize(c["vuln_class"])),
        "sink": set(tokenize(c["sink_kind"])),
        "guard": set(tokenize(c["guard_bucket"])),
        "context": set(tokenize(_entrypoint_kind(candidate))) | set(tokenize(_context_of(candidate))),
    }


_WEIGHTS = {"class": 3.0, "sink": 3.0, "guard": 2.0, "context": 1.0}


def similarity(a, b):
    """Weighted mean of per-category Jaccard similarity, in [0, 1]."""
    ta, tb = token_sets(a), token_sets(b)
    total_w = 0.0
    score = 0.0
    for cat, weight in _WEIGHTS.items():
        union = ta[cat] | tb[cat]
        if not union:
            continue
        total_w += weight
        score += weight * (len(ta[cat] & tb[cat]) / len(union))
    if total_w == 0:
        return 0.0
    return round(max(0.0, min(1.0, score / total_w)), 6)


def _occurrences(store):
    rows = store.conn.execute(
        "SELECT occurrence_id, root_cause_id, candidate_json, first_seen_at "
        "FROM eg_candidate_occurrence ORDER BY occurrence_id").fetchall()
    out = []
    for row in rows:
        try:
            candidate = json.loads(row[2])
        except (TypeError, ValueError):
            continue
        if not isinstance(candidate, dict):
            continue
        out.append({"occurrence_id": row[0], "root_cause_id": row[1],
                    "candidate": candidate, "first_seen_at": row[3]})
    return out


def _norm_slug(candidate):
    return str(candidate.get("plugin_slug") or candidate.get("slug") or "").strip().lower()


def propose_semantic_links(store, threshold=0.6):
    """Write *proposed* semantic_similar links across different slugs. Deterministic ordering."""
    if not (0.0 <= float(threshold) <= 1.0):
        raise ValueError("threshold must be within [0, 1]")
    occurrences = _occurrences(store)
    best = {}
    for i, left in enumerate(occurrences):
        left_fp = semantic_fingerprint(left["candidate"])
        for right in occurrences[i + 1:]:
            if left["root_cause_id"] == right["root_cause_id"]:
                continue
            left_slug = _norm_slug(left["candidate"])
            right_slug = _norm_slug(right["candidate"])
            if left_slug and right_slug and left_slug == right_slug:
                continue
            score = similarity(left["candidate"], right["candidate"])
            if score < threshold:
                continue
            pair = tuple(sorted((left["root_cause_id"], right["root_cause_id"])))
            occ_pair = tuple(sorted((left["occurrence_id"], right["occurrence_id"])))
            current = best.get(pair)
            if current is None:
                current = {
                    "similarity": score, "occurrence_pair": occ_pair,
                    "members": {pair[0]: [], pair[1]: []},
                    "fingerprints": set(),
                    "plugin_slugs": set(),
                    "components": semantic_components(left["candidate"]),
                    "components_right": semantic_components(right["candidate"]),
                }
                best[pair] = current
            if score > current["similarity"] or (score == current["similarity"] and occ_pair < current["occurrence_pair"]):
                current["similarity"] = score
                current["occurrence_pair"] = occ_pair
                current["components"] = semantic_components(left["candidate"])
                current["components_right"] = semantic_components(right["candidate"])
            current["fingerprints"].update({left_fp, semantic_fingerprint(right["candidate"])})
            current["plugin_slugs"].update({s for s in (left_slug, right_slug) if s})
            current["members"][left["root_cause_id"]].append(left["occurrence_id"])
            current["members"][right["root_cause_id"]].append(right["occurrence_id"])
    links = 0
    for (left_root, right_root), info in sorted(best.items()):
        evidence = {
            "relation": "semantic_similar",
            "semantic_fingerprints": sorted(info["fingerprints"]),
            "fingerprint_match": len(info["fingerprints"]) == 1,
            "similarity": info["similarity"],
            "threshold": float(threshold),
            "members": {k: sorted(set(v)) for k, v in info["members"].items()},
            "plugin_slugs": sorted(info["plugin_slugs"]),
            "components": info["components"],
            "components_other": info["components_right"],
            "heuristic": True,
            "review_required": True,
            "automatic_merge": False,
            "merged": False,
        }
        store.record_root_cause_link(left_root, right_root, "semantic_similar", evidence, status="proposed")
        links += 1
    return links


def _root_installs(store, root_cause_id, occurrences):
    best = 0.0
    for occ in occurrences:
        if occ["root_cause_id"] != root_cause_id:
            continue
        cand = occ["candidate"]
        for key in ("active_installs", "installs", "install_count"):
            val = cand.get(key)
            if isinstance(val, (int, float)):
                best = max(best, float(val))
    rows = store.conn.execute(
        "SELECT sv.metadata_json FROM eg_candidate_occurrence o "
        "JOIN eg_source_version sv ON sv.source_version_id = o.source_version_id "
        "WHERE o.root_cause_id = ?", (root_cause_id,)).fetchall()
    for row in rows:
        try:
            meta = json.loads(row[0]) if row[0] else {}
        except (TypeError, ValueError):
            continue
        val = meta.get("active_installs") if isinstance(meta, dict) else None
        if isinstance(val, (int, float)):
            best = max(best, float(val))
    return best


def _canonical_root(store, left, right, occurrences):
    def rank(root):
        earliest = min((o["first_seen_at"] or "" for o in occurrences if o["root_cause_id"] == root), default="")
        return (-_root_installs(store, root, occurrences), earliest, root)
    ordered = sorted((left, right), key=rank)
    return ordered[0], ordered[1]


def apply_human_merge(store, link_id, actor, reason):
    """Merge one *proposed* link after explicit human review. Fail-closed. No rows deleted."""
    if not str(actor or "").strip() or not str(reason or "").strip():
        raise ValueError("human merge requires an actor and a reason")
    row = store.conn.execute(
        "SELECT left_root_cause_id, right_root_cause_id, relation, status, evidence_json "
        "FROM eg_root_cause_link WHERE link_id = ?", (link_id,)).fetchone()
    if not row:
        raise ValueError("unknown root-cause link")
    left_root, right_root, relation, status, evidence_json = row[0], row[1], row[2], row[3], row[4]
    if status == "rejected":
        raise ValueError("a rejected link cannot be merged")
    try:
        evidence = json.loads(evidence_json) if evidence_json else {}
    except (TypeError, ValueError):
        evidence = {}
    occurrences = _occurrences(store)
    canonical, loser = _canonical_root(store, left_root, right_root, occurrences)
    already_merged = bool(evidence.get("merged")) and status == "accepted" and evidence.get("canonical_root_cause_id") == canonical
    merge_evidence = {
        "canonical_root_cause_id": canonical,
        "loser_root_cause_id": loser,
        "merged": True,
        "merged_by": actor, "merge_reason": reason,
        "identities_preserved": True,
    }
    store.review_root_cause_link(link_id, "accepted", reason, actor, merged=True, merge_evidence=merge_evidence)
    action_id = "RA-" + hashlib.sha256(("semantic-merge|" + link_id + "|" + canonical).encode("utf-8")).hexdigest()[:24]
    payload = {"link_id": link_id, "relation": relation, "action": "human_merge",
               "canonical_root_cause_id": canonical, "loser_root_cause_id": loser,
               "merged": True, "actor": actor, "reason": reason,
               "identities_preserved": True}
    store.conn.execute(
        "INSERT OR IGNORE INTO eg_review_action(action_id, root_cause_id, action, actor, reason, payload_json, created_at) VALUES (?, ?, 'human_merge', ?, ?, ?, datetime('now'))",
        (action_id, canonical, actor, reason, json.dumps(payload, sort_keys=True)))
    event_fn = getattr(store, "_event", None)
    if callable(event_fn):
        event_fn("root_cause_link", link_id, "human_merged", payload)
    signals = 0
    if not already_merged:
        for occ in occurrences:
            if occ["root_cause_id"] != loser:
                continue
            store.record_duplicate_signal(
                occ["occurrence_id"], "merged_into", "merged_into:" + canonical,
                {"link_id": link_id, "canonical_root_cause_id": canonical,
                 "loser_root_cause_id": loser, "merged": True,
                 "human_reviewed": True, "actor": actor, "reason": reason,
                 "automatic_duplicate_verdict": False},
                status="accepted")
            signals += 1
    store.conn.commit()
    return {"link_id": link_id, "status": "accepted", "merged": True,
            "canonical_root_cause_id": canonical, "loser_root_cause_id": loser,
            "action_id": action_id, "signals_created": signals,
            "already_merged": already_merged}