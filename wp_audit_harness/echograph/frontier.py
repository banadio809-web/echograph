
"""Phase 15.5: weak-frontier collapse and re-ranking.

candidates.jsonl is raw echograph_adapter output: nested entrypoint,
sink, literals, and guards_observed, with no verdict or score field.
Verdict and base score are therefore computed here from actor,
active_installs, and which sink argument the source reaches:
arg 0 / option_name context means name control (strong), anything
else at low actor is weak. Older flat schemas still normalize.
"""
import argparse
import json
import re
import sys
from collections import Counter

SENSITIVE_TOKENS = (
    "settings", "api", "key", "secret", "token", "role", "admin",
    "user", "password", "webhook", "stripe", "mcp", "credential",
    "auth", "permission", "capabilit",
)
BENIGN_TOKENS = (
    "fresh_install", "logger_flag", "review-ask", "review_ask",
    "page_category", "reported", "parameterdata", "closed_message",
    "notice", "dismiss", "wizard", "skip", "version", "cache",
)
LOW_ACTORS = {"anonymous", "subscriber", "customer", "authenticated", "user", "member"}
HIGH_ACTORS = {"admin", "administrator", "editor", "author", "shop_manager", "super_admin"}
SUPERGLOBAL_RE = re.compile(r"\$_(POST|GET|REQUEST|COOKIE|FILES)\b")

ALIASES = {
    "candidate_id": ("candidate_id", "id"),
    "plugin_slug": ("plugin_slug", "slug", "plugin"),
    "actor": ("actor", "auth", "authentication", "access"),
    "active_installs": ("active_installs", "installs"),
}


def explicit_verdict(cand):
    for key in ("verdict", "scope", "classification", "status", "result"):
        val = cand.get(key)
        if isinstance(val, str) and val:
            return val
        if isinstance(val, dict):
            for sub in ("verdict", "scope", "label", "value", "name"):
                if isinstance(val.get(sub), str) and val[sub]:
                    return val[sub]
    return None


ADMIN_CAPS = {
    "manage_options", "install_plugins", "activate_plugins", "delete_plugins",
    "install_themes", "switch_themes", "edit_theme_options", "update_core",
    "update_plugins", "update_themes", "promote_users", "remove_users",
    "create_users", "delete_users", "edit_users", "manage_links",
    "import", "unfiltered_html", "edit_dashboard", "customize",
}
ABOVE_SUBSCRIBER_CAPS = ADMIN_CAPS | {
    "edit_posts", "publish_posts", "edit_pages", "publish_pages",
    "upload_files", "moderate_comments", "edit_others_posts",
    "edit_published_posts", "delete_posts", "read_private_posts",
    "edit_comment", "approve_comments", "delete_comments",
    "edit_post", "delete_post",
    # Custom caps that default to administrator or shop manager in
    # the current corpus; dominating checks with these price the
    # actor above subscriber under default configuration.
    "super_admin", "manage_woocommerce",
    "manage_network", "manage_network_options",
    "manage_network_plugins", "manage_network_themes",
    "manage_network_users", "upgrade_network", "setup_network",
    "manage_burst_statistics", "view_burst_statistics",
    # Core / role-name caps observed dominating in the 50k band.
    "administrator", "edit_roles", "create_roles", "delete_roles",
    "view_site_health_checks", "manage_privacy_options",
    "aipkit_manage_role_manager",
    "aipkit_manage_settings", "wpaicg_settings",
    "backwpup_jobs_edit", "backwpup_settings",
}


def _normalized_guards(c):
    raw_guards = c.get("guards") or []
    if isinstance(raw_guards, (str, dict)):
        raw_guards = [raw_guards]
    result = []
    for raw in raw_guards:
        if isinstance(raw, dict):
            guard = dict(raw)
            guard["kind"] = guard.get("kind") or guard.get("type")
            guard["detail"] = guard.get("detail") or guard.get("name") or guard.get("value") or ""
            result.append(guard)
            continue
        text = str(raw).strip()
        match = re.match(r"^(capability|nonce|token|permission_callback):([^\[]*)(.*)$", text)
        if not match:
            continue
        suffix = match.group(3)
        exposure = re.search(r"\[([^\]]+)\]", suffix)
        result.append({
            "kind": match.group(1),
            "detail": match.group(2).replace(" (non-dominating)", "").strip(),
            "dominates": "(non-dominating)" not in text,
            "exposure": exposure.group(1) if exposure else None,
        })
    return result


def dominating_capabilities(c):
    return [str(g.get("detail") or "") for g in _normalized_guards(c)
            if g.get("kind") == "capability" and g.get("dominates", True)]


def dominating_token_guards(c):
    return [g for g in _normalized_guards(c)
            if g.get("kind") == "token" and g.get("dominates", True)
            and g.get("fails_closed") is not False]


def unminted_nonces(c):
    return [g for g in _normalized_guards(c)
            if g.get("kind") == "nonce" and g.get("dominates", True)
            and g.get("exposure") == "unminted"]


def admin_only_nonces(c):
    return [g for g in _normalized_guards(c)
            if g.get("kind") == "nonce" and g.get("dominates", True)
            and g.get("exposure") == "admin_only"]


def compute_verdict(c):
    actor = str(c.get("actor") or "").strip().lower()
    installs = c.get("active_installs")
    if actor in HIGH_ACTORS:
        return "out_of_scope_actor"
    if isinstance(installs, (int, float)) and installs < 1000:
        return "out_of_scope_installs"
    # Actor is entrypoint reachability; a dominating capability above
    # subscriber level makes the effective actor out of scope.
    for cap in dominating_capabilities(c):
        if cap.startswith("any_of:"):
            branches = cap[len("any_of:"):].split("|")
            if branches and all(
                    branch in ABOVE_SUBSCRIBER_CAPS
                    for branch in branches):
                return "out_of_scope_actor"
        elif cap in ABOVE_SUBSCRIBER_CAPS:
            return "out_of_scope_actor"
    if dominating_token_guards(c):
        return "out_of_scope_actor"
    if admin_only_nonces(c):
        return "out_of_scope_actor"
    if unminted_nonces(c):
        return "out_of_scope_actor"
    # Strong name control requires an unresolved name that is visibly
    # source-derived. A resolved option_name means allowlisted,
    # prefixed, or fixed, however the sink argument is indexed.
    name_expr = c.get("name_expr") or ""
    control = c.get("name_control") or {}
    if isinstance(control, dict):
        allowed = {str(x).lower() for x in
                   control.get("allowlist") or []}
        if allowed & {"default_role", "users_can_register",
                      "admin_email", "siteurl", "home",
                      "template", "stylesheet",
                      "active_plugins"}:
            return "in_scope"
    if not c.get("option_name") and SUPERGLOBAL_RE.search(name_expr):
        return "in_scope"
    if actor in LOW_ACTORS:
        return "in_scope_weak"
    return "in_scope_weak_unknown_actor"


def base_score(c):
    score = 100.0
    actor = str(c.get("actor") or "").lower()
    if actor == "anonymous":
        score += 20
    elif actor in LOW_ACTORS:
        score += 10
    installs = c.get("active_installs") or 0
    if installs >= 100000:
        score += 15
    elif installs >= 10000:
        score += 10
    elif installs >= 1000:
        score += 5
    conf = c.get("static_confidence")
    if isinstance(conf, (int, float)):
        score += conf * 10
    return round(score, 1)


def normalize(cand):
    out = dict(cand)
    for canon, names in ALIASES.items():
        if out.get(canon) in (None, ""):
            for n in names:
                if cand.get(n) not in (None, ""):
                    out[canon] = cand[n]
                    break
    ep = cand.get("entrypoint")
    if isinstance(ep, dict):
        out["entrypoint"] = ep.get("id") or ep.get("callback")
        out["entrypoint_kind"] = ep.get("kind")
        out["callback"] = ep.get("callback")
    elif not out.get("entrypoint"):
        out["entrypoint"] = cand.get("hook") or cand.get("action") or cand.get("route")
    sink = cand.get("sink")
    if isinstance(sink, dict):
        out["sink"] = sink.get("target")
        out["site"] = sink.get("site")
        out["sink_arg"] = sink.get("arg")
        out["context_hint"] = sink.get("context_hint")
    else:
        out["sink"] = sink or cand.get("sink_name") or cand.get("function")
        out["site"] = cand.get("site") or cand.get("sink_site") or cand.get("location")
        if not out.get("site") and cand.get("file"):
            line = cand.get("line") or cand.get("sink_line") or ""
            out["site"] = f"{cand['file']}:{line}" if line else str(cand["file"])
    lit = cand.get("literals") if isinstance(cand.get("literals"), dict) else {}
    out["option_name"] = lit.get("option_name") or cand.get("option_name") or cand.get("option")
    if not out["option_name"]:
        container = cand.get("storage_container") or ""
        if isinstance(container, str) and container.startswith("option:"):
            out["option_name"] = container.split(":", 1)[1] or None
    out["name_expr"] = lit.get("name_expr") or cand.get("name_expr") or cand.get("option_expr")
    out["value_expr"] = lit.get("value_expr")
    out["guards"] = cand.get("guards") or cand.get("guards_observed") or []
    src = cand.get("source")
    if isinstance(src, dict):
        out["source_path"] = src.get("path")
        out["source_kind"] = src.get("kind")
    else:
        out["source_path"] = cand.get("source_path") or src or cand.get("taint_path")
    if out.get("score") in (None, ""):
        for n in ("priority_score", "priority", "rank_score"):
            if cand.get(n) not in (None, ""):
                out["score"] = cand[n]
                break
    if out.get("score") in (None, ""):
        out["score"] = base_score(out)
    out["verdict"] = explicit_verdict(cand) or compute_verdict(out)
    return out


def is_weak(cand):
    v = cand.get("verdict") or ""
    return "weak" in v.strip().lower().replace("-", "_").replace(" ", "_")


def guard_strings(cand):
    out = []
    guards = cand.get("guards") or []
    if isinstance(guards, (str, dict)):
        guards = [guards]
    for g in guards:
        if isinstance(g, dict):
            kind = g.get("kind") or g.get("type") or "?"
            detail = g.get("detail") or g.get("name") or g.get("value") or ""
            suffix = "" if g.get("dominates", True) else " (non-dominating)"
            if g.get("exposure"):
                suffix += " [%s]" % g["exposure"]
            if kind == "token" and "fails_closed" in g:
                suffix += " [fails_closed=%s]" % g["fails_closed"]
            out.append(f"{kind}:{detail}{suffix}")
        else:
            out.append(str(g))
    return out


def _guard_kind(g):
    if isinstance(g, dict):
        return str(g.get("kind") or g.get("type") or "")
    if isinstance(g, str):
        return g.split(":", 1)[0].strip().lower()
    return ""


def _guard_dominated(g):
    if isinstance(g, dict):
        return bool(g.get("dominates", True))
    if isinstance(g, str):
        return "(non-dominating)" not in g.lower()
    return False


GUARD_KIND_NONCE = "nonce"
GUARD_KIND_TOKEN = "token"
GUARD_KIND_CAPABILITY = "capability"


def _is_dominated(g):
    """Check if a guard is dominating (not non-dominating)."""
    if isinstance(g, dict):
        return bool(g.get("dominates", True))
    if isinstance(g, str):
        return "(non-dominating)" not in g.lower()
    return False


def _guard_kind(g):
    """Extract the guard kind from a guard dict or string."""
    if isinstance(g, dict):
        return str(g.get("kind") or g.get("type") or "")
    if isinstance(g, str):
        return g.split(":", 1)[0].strip().lower()
    return ""


def guard_state(cand):
    """Determine the guard state for a candidate using early returns."""
    raw_guards = cand.get("guards") or []
    if isinstance(raw_guards, (str, dict)):
        raw_guards = [raw_guards]
    guards = _normalized_guards(cand)

    # Check registration gate first (early return)
    for guard in guards:
        if guard.get("via") in (
                "registration_gate",
                "registration_gate_caller") and \
                _is_dominated(guard):
            return "registration_gate"

    # No guards at all -> none
    if not guards and not guard_strings(cand):
        return "none"

    # Collect dominating capabilities
    dominating = [g for g in raw_guards if _is_dominated(g)]
    caps = [str(g.get("detail") or g.get("name") or "")
            for g in dominating
            if _guard_kind(g) == "capability"]

    # Token guard check (early return)
    if dominating_token_guards(cand):
        return "token_guard"

    # Admin-only nonce (early return)
    if admin_only_nonces(cand):
        return "nonce_admin_only"

    # Unminted nonce (early return)
    if unminted_nonces(cand):
        return "nonce_unminted"

    # Capability dominating (early return)
    if any(cap and not cap.startswith("dynamic:")
           for cap in caps):
        return "capability_dominating"

    # Capability dynamic unresolved (early return)
    if any(cap.startswith("dynamic:") for cap in caps):
        return "capability_dynamic_unresolved"

    # Capability nondominating (early return)
    if any(_guard_kind(g) == "capability"
           and not _is_dominated(g) for g in raw_guards):
        return "capability_nondominating"

    # Nonce only (early return)
    if any(_guard_kind(g) == GUARD_KIND_NONCE for g in dominating):
        return "nonce_only"

    # Token guard unproven (early return)
    if any(_guard_kind(g) == GUARD_KIND_TOKEN for g in dominating):
        return "token_guard_unproven"

    # Default: has guards or return none
    if guards or raw_guards:
        return "other"

    return "none"


def option_relevance(cand):
    name = (cand.get("option_name") or "").lower()
    if not name:
        return "unresolved"
    if any(t in name for t in BENIGN_TOKENS):
        return "benign"
    if any(t in name for t in SENSITIVE_TOKENS):
        return "sensitive"
    return "neutral"


# Lookup table: guard_state -> (score_delta, reason_prefix)
_GUARD_SCORE_TABLE = {
    "none": (15, "no guards observed; check for delegated helper guard (+15)"),
    "nonce_only": (5, "nonce only; check where it is minted (+5)"),
    "capability_nondominating": (8, "capability check does not dominate sink (+8)"),
    "capability_dynamic_unresolved": (-5, "dynamic capability unresolved; likely admin (-5)"),
    "capability_dominating": (-25, "dominating capability check (-25)"),
    "token_guard": (-25, "dominating token/HMAC guard (-25)"),
    "nonce_unminted": (-25, "nonce action never minted in plugin; handler unreachable (-25)"),
    "nonce_admin_only": (-25, "nonce minted only behind above-low "
                       "capability (-25)"),
    "token_guard_unproven": (-8, "token comparison observed but "
                       "fail-closed behavior unproven (-8)"),
}


def frontier_score(cand):
    """Compute frontier score using a lookup table for guard states."""
    try:
        score = float(cand.get("score") or 0)
    except (TypeError, ValueError):
        score = 0.0
    reasons = []
    state = guard_state(cand)
    if state in _GUARD_SCORE_TABLE:
        delta, reason = _GUARD_SCORE_TABLE[state]
        score += delta
        reasons.append(reason)
    rel = option_relevance(cand)
    if rel == "sensitive":
        score += 10
        reasons.append("option name looks security-relevant (+10)")
    elif rel == "benign":
        score -= 20
        reasons.append("option name looks benign (-20)")
    elif rel == "unresolved":
        reasons.append("option name unresolved; read the handler")
    if cand.get("actor") == "anonymous" and state == "none":
        score += 5
        reasons.append("anonymous and unguarded (+5)")
    return round(score, 1), state, rel, reasons


def dedupe(cands):
    groups = {}
    for c in cands:
        key = (
            c.get("plugin_slug"), c.get("entrypoint"), c.get("sink"),
            c.get("site"), c.get("option_name") or c.get("name_expr"),
        )
        if key not in groups:
            groups[key] = dict(c)
            groups[key]["source_paths"] = [c.get("source_path")]
            groups[key]["candidate_ids"] = [c.get("candidate_id")]
        else:
            g = groups[key]
            if c.get("source_path") not in g["source_paths"]:
                g["source_paths"].append(c.get("source_path"))
            g["candidate_ids"].append(c.get("candidate_id"))
            try:
                newer = float(c.get("score") or 0) > float(g.get("score") or 0)
            except (TypeError, ValueError):
                newer = False
            if newer:
                keep = {k: g[k] for k in ("source_paths", "candidate_ids")}
                g.update(c)
                g.update(keep)
    return list(groups.values())


def build_frontier(cands, per_plugin_cap=3):
    normalized = [normalize(c) for c in cands]
    weak = [c for c in normalized if is_weak(c)]
    unique = dedupe(weak)
    for c in unique:
        fs, state, rel, reasons = frontier_score(c)
        c["frontier_score"] = fs
        c["guard_state"] = state
        c["option_relevance"] = rel
        c["frontier_reasons"] = reasons
        c["name_unresolved"] = not c.get("option_name")
    unique.sort(key=lambda c: -c["frontier_score"])
    capped, counts = [], Counter()
    for c in unique:
        slug = c.get("plugin_slug")
        if counts[slug] >= per_plugin_cap:
            continue
        counts[slug] += 1
        capped.append(c)
    return normalized, weak, unique, capped


def group_by_entrypoint(cands):
    """One handler read decides all sinks in it, so rank handlers."""
    groups = {}
    for c in cands:
        key = (c.get("plugin_slug"), c.get("entrypoint"))
        g = groups.get(key)
        if g is None:
            g = dict(c)
            g["sink_count"] = 0
            g["option_names"] = []
            g["sites"] = []
            groups[key] = g
        g["sink_count"] += 1
        name = c.get("option_name") or c.get("name_expr")
        if name and name not in g["option_names"]:
            g["option_names"].append(name)
        if c.get("site") and c["site"] not in g["sites"]:
            g["sites"].append(c["site"])
        if c["frontier_score"] > g["frontier_score"]:
            keep = {k: g[k] for k in ("sink_count", "option_names", "sites")}
            g.update(c)
            g.update(keep)
    return sorted(groups.values(), key=lambda g: -g["frontier_score"])


def load_triage(path):
    """Manual labels: list of {plugin_slug, entrypoint|candidate_id,
    verdict: manual_kill|manual_live|manual_pending, reason}."""
    if not path:
        return []
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict):
        data = data.get("entries", [])
    return [e for e in data if isinstance(e, dict)]


def apply_triage(groups, entries):
    """Annotate groups with manual labels; split out manual kills."""
    kept, killed = [], []
    for g in groups:
        label = None
        for e in entries:
            if e.get("candidate_id") and e["candidate_id"] == g.get("candidate_id"):
                label = e
                break
            if e.get("plugin_slug") == g.get("plugin_slug") and \
                    e.get("entrypoint") in (g.get("entrypoint"), "*"):
                label = e
                break
        if label:
            g["manual_verdict"] = label.get("verdict")
            g["manual_reason"] = label.get("reason")
        if g.get("manual_verdict") == "manual_kill":
            killed.append(g)
        else:
            kept.append(g)
    return kept, killed


def guard_detail_counts(cands):
    counts = Counter()
    for c in cands:
        for g in guard_strings(c):
            counts[g] += 1
    return dict(counts.most_common())


def main(argv=None):
    ap = argparse.ArgumentParser(prog="frontier")
    ap.add_argument("candidates")
    ap.add_argument("--out", default="frontier.jsonl")
    ap.add_argument("--top", type=int, default=30)
    ap.add_argument("--per-plugin-cap", type=int, default=3)
    ap.add_argument("--triage", default=None, help="manual triage labels JSON")
    args = ap.parse_args(argv)

    cands = []
    with open(args.candidates, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                cands.append(json.loads(line))

    normalized, weak, unique, capped = build_frontier(cands, args.per_plugin_cap)
    groups = group_by_entrypoint(unique)
    groups, manual_kills = apply_triage(groups, load_triage(args.triage))
    summary = {
        "total_records": len(cands),
        "verdict_counts": dict(Counter(c["verdict"] for c in normalized)),
        "weak_candidates": len(weak),
        "unique_entrypoint_sink_pairs": len(unique),
        "unique_by_plugin": dict(Counter(c.get("plugin_slug") for c in unique).most_common()),
        "entrypoint_groups": len(groups),
        "groups_by_plugin": dict(Counter(g.get("plugin_slug") for g in groups).most_common()),
        "guard_states": dict(Counter(c["guard_state"] for c in unique)),
        "guard_detail_counts": guard_detail_counts(unique),
        "manual_kills": [
            {"plugin_slug": g.get("plugin_slug"), "entrypoint": g.get("entrypoint"),
             "reason": g.get("manual_reason")}
            for g in manual_kills
        ],
        "option_relevance": dict(Counter(c["option_relevance"] for c in unique)),
        "top": [
            {
                "frontier_score": c["frontier_score"],
                "plugin_slug": c.get("plugin_slug"),
                "active_installs": c.get("active_installs"),
                "actor": c.get("actor"),
                "entrypoint": c.get("entrypoint"),
                "callback": c.get("callback"),
                "sink": c.get("sink"),
                "site": c.get("site"),
                "option_name": c.get("option_name"),
                "name_expr": c.get("name_expr"),
                "name_unresolved": c["name_unresolved"],
                "guard_state": c["guard_state"],
                "guards": guard_strings(c),
                "option_relevance": c["option_relevance"],
                "source_paths": c.get("source_paths"),
                "candidate_id": c.get("candidate_id"),
                "sink_count": c.get("sink_count"),
                "option_names": (c.get("option_names") or [])[:8],
                "reasons": c["frontier_reasons"],
                "manual_verdict": c.get("manual_verdict"),
                "manual_reason": c.get("manual_reason"),
            }
            for c in groups[: args.top]
        ],
    }
    with open(args.out, "w", encoding="utf-8") as fh:
        for c in capped:
            fh.write(json.dumps(c) + "\n")
    json.dump(summary, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
