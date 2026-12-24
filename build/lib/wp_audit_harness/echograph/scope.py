"""Holiday slow-down scope targeting (Phase 8).

Dec 15 to Jan 15 only High Threat classes count, in plugins and
themes with 1,000+ active installs, exploitable by unauthenticated
or low-level authenticated attackers (subscriber, customer):

  arbitrary_php_upload, arbitrary_php_read,
  arbitrary_php_deletion, arbitrary_options_update, rce,
  auth_bypass_admin, privesc_admin

This module is the gate between static candidates (cog3/cog4) or
compiled hypotheses and the EchoGraph sandbox: classify the sink
into a scope category, infer the minimum actor from the
entrypoint and dominating guards, apply the installs threshold,
and rank what survives. Everything else (SQLi, XSS, SSRF, ...)
is parked until the window closes, however real it is.
"""
from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

SCOPE_WINDOW = ("2026-12-15", "2027-01-15")
MIN_INSTALLS = 1000
LOW_ACTORS = {"anonymous", "subscriber", "customer"}

CATEGORY_WEIGHT = {
    "rce": 100,
    "auth_bypass_admin": 100,
    "arbitrary_php_upload": 95,
    "privesc_admin": 90,
    "arbitrary_options_update": 85,
    "arbitrary_php_deletion": 80,
    "arbitrary_php_read": 75,
}

# sink target -> (category, strength)
# strength: arbitrary = attacker controls the decisive argument,
# value_only / potential = needs a second look before it counts.
SINK_SCOPE: dict[str, tuple[str, str]] = {
    # Arbitrary PHP file upload
    "move_uploaded_file": ("arbitrary_php_upload", "arbitrary"),
    "wp_handle_upload": ("arbitrary_php_upload", "arbitrary"),
    "wp_handle_sideload": ("arbitrary_php_upload", "arbitrary"),
    "media_handle_upload": ("arbitrary_php_upload", "potential"),
    "media_handle_sideload": ("arbitrary_php_upload", "potential"),
    "file_put_contents": ("arbitrary_php_upload", "potential"),
    "fwrite": ("arbitrary_php_upload", "potential"),
    "copy": ("arbitrary_php_upload", "potential"),
    "rename": ("arbitrary_php_upload", "potential"),
    # Arbitrary PHP file read
    "readfile": ("arbitrary_php_read", "arbitrary"),
    "file_get_contents": ("arbitrary_php_read", "arbitrary"),
    "highlight_file": ("arbitrary_php_read", "arbitrary"),
    "show_source": ("arbitrary_php_read", "arbitrary"),
    "file": ("arbitrary_php_read", "potential"),
    "fopen": ("arbitrary_php_read", "potential"),
    "parse_ini_file": ("arbitrary_php_read", "potential"),
    # Arbitrary PHP file deletion
    "unlink": ("arbitrary_php_deletion", "arbitrary"),
    "wp_delete_file": ("arbitrary_php_deletion", "arbitrary"),
    "rmdir": ("arbitrary_php_deletion", "potential"),
    "wp_delete_attachment": ("arbitrary_php_deletion", "potential"),
    # Arbitrary options update (arg decides strength, see below)
    "update_option": ("arbitrary_options_update", "value_only"),
    "add_option": ("arbitrary_options_update", "value_only"),
    "update_site_option": ("arbitrary_options_update", "value_only"),
    "add_site_option": ("arbitrary_options_update", "value_only"),
    "update_network_option": ("arbitrary_options_update",
                              "value_only"),
    # Remote code execution
    "eval": ("rce", "arbitrary"),
    "assert": ("rce", "arbitrary"),
    "create_function": ("rce", "arbitrary"),
    "system": ("rce", "arbitrary"),
    "exec": ("rce", "arbitrary"),
    "shell_exec": ("rce", "arbitrary"),
    "passthru": ("rce", "arbitrary"),
    "proc_open": ("rce", "arbitrary"),
    "popen": ("rce", "arbitrary"),
    "include": ("rce", "potential"),
    "require": ("rce", "potential"),
    "include_once": ("rce", "potential"),
    "require_once": ("rce", "potential"),
    "call_user_func": ("rce", "potential"),
    "call_user_func_array": ("rce", "potential"),
    "unserialize": ("rce", "potential"),
    "preg_replace": ("rce", "potential"),
    # Authentication bypass to admin
    "wp_set_auth_cookie": ("auth_bypass_admin", "arbitrary"),
    "wp_set_current_user": ("auth_bypass_admin", "potential"),
    "switch_to_user": ("auth_bypass_admin", "arbitrary"),
    "wp_login": ("auth_bypass_admin", "potential"),
    # Privilege escalation to admin
    "add_role": ("privesc_admin", "potential"),
    "set_role": ("privesc_admin", "arbitrary"),
    "add_cap": ("privesc_admin", "arbitrary"),
    "wp_insert_user": ("privesc_admin", "potential"),
    "wp_create_user": ("privesc_admin", "potential"),
    "register_new_user": ("privesc_admin", "potential"),
    "create_user": ("privesc_admin", "potential"),
}

# Options whose value alone is a privesc / takeover primitive.
SENSITIVE_OPTIONS = {
    "users_can_register", "default_role", "admin_email",
    "siteurl", "home", "template", "stylesheet", "active_plugins",
    "blogname", "mailserver_url", "ping_sites",
}

# Capabilities a subscriber/customer already has. A dominating
# capability guard outside this set raises the actor floor.
LOW_CAPS = {"read", "level_0", "level_1", "access_admin",
            "view_woocommerce_reports"}

HINT_SCOPE = [
    (re.compile(r"auth.*bypass|bypass.*auth|login.*bypass"),
     "auth_bypass_admin"),
    (re.compile(r"priv.*esc|escalation|role.*change"),
     "privesc_admin"),
    (re.compile(r"file.*upload|upload.*file|arbitrary.*upload"),
     "arbitrary_php_upload"),
    (re.compile(r"file.*delet|delet.*file"),
     "arbitrary_php_deletion"),
    (re.compile(r"file.*read|read.*file|path.*traversal|lfi"),
     "arbitrary_php_read"),
    (re.compile(r"options.*update|update.*options"),
     "arbitrary_options_update"),
    (re.compile(r"\brce\b|remote.*code|command.*inject|code.*exec"),
     "rce"),
]


def _norm_target(target: str) -> str:
    text = str(target or "").strip()
    text = text.split("::")[-1]
    text = text.split("->")[-1]
    return text.strip().lower()


def _candidate_fields(record: dict[str, Any]) -> dict[str, Any]:
    """Normalize a static candidate or a compiled hypothesis."""
    if "sink" in record and isinstance(record["sink"], dict):
        entry = record.get("entrypoint") or {}
        return {
            "candidate_id": record.get("candidate_id"),
            "plugin_slug": record.get("plugin_slug"),
            "actor": record.get("actor"),
            "entrypoint_id": entry.get("id"),
            "permission_callback": entry.get("permission_callback"),
            "sink_target": (record.get("sink") or {}).get("target"),
            "sink_arg": (record.get("sink") or {}).get("arg"),
            "context_hint": (record.get("sink") or {})
                            .get("context_hint"),
            "guards": record.get("guards_observed") or [],
            "static_path": record.get("static_path") or [],
            "literals": record.get("literals") or {},
            "hint": record.get("vuln_class_hint") or "",
            "static_confidence": record.get("static_confidence"),
            "active_installs": record.get("active_installs"),
            "storage_container": record.get("storage_container"),
            "name_control": record.get("name_control") or {},
        }
    return {
        "candidate_id": record.get("hypothesis_id"),
        "plugin_slug": record.get("plugin_slug"),
        "actor": record.get("actor"),
        "entrypoint_id": record.get("entrypoint_id"),
        "permission_callback": record.get("permission_callback"),
        "sink_target": record.get("sink_kind"),
        "sink_arg": record.get("sink_arg"),
        "context_hint": record.get("context"),
        "guards": record.get("guards_observed") or [],
        "static_path": record.get("static_path") or [],
        "literals": record.get("literals") or {},
        "hint": record.get("vuln_class") or "",
        "static_confidence": record.get("static_confidence"),
        "active_installs": record.get("active_installs"),
        "storage_container": record.get("storage_container"),
        "name_control": record.get("name_control") or {},
    }


def classify_sink(fields: dict[str, Any]):
    """Return (category, strength, reasons) or (None, None, [])."""
    target = _norm_target(fields.get("sink_target") or "")
    reasons: list[str] = []
    if target in SINK_SCOPE:
        category, strength = SINK_SCOPE[target]
        reasons.append("sink %s maps to %s" % (target, category))
        if category == "arbitrary_options_update":
            strength = _options_strength(fields, reasons)
        if target == "update_user_meta" or (
                fields.get("context_hint") == "capabilities"):
            category, strength = "privesc_admin", "arbitrary"
        return category, strength, reasons
    if target == "update_user_meta":
        blob = " ".join(str(x) for x in fields["static_path"])
        if "capabilit" in blob or "role" in blob:
            return "privesc_admin", "arbitrary", [
                "update_user_meta on capabilities/role"]
        return None, None, ["update_user_meta without "
                            "capabilities context is out of scope"]
    hint = str(fields.get("hint") or "").lower()
    for pattern, category in HINT_SCOPE:
        if pattern.search(hint):
            return category, "potential", [
                "vuln class hint %r maps to %s" % (hint, category)]
    return None, None, ["sink %r is not a slow-down category"
                        % target]


def _options_strength(fields, reasons):
    if fields.get("sink_arg") == 0:
        control = fields.get("name_control") or {}
        kind = control.get("kind")
        # No classification (legacy candidates) keeps the old
        # assumption; the adapter now always classifies.
        if kind in (None, "full"):
            reasons.append("attacker controls full option name "
                           "(arg 0): arbitrary options update")
            return "arbitrary"
        if kind == "unknown":
            reasons.append("option name flows through an "
                           "unresolved transform; may be full "
                           "control, verify manually")
            return "potential"
        if kind in ("prefixed", "suffixed", "embedded"):
            reasons.append(
                "attacker controls only part of the option name "
                "(%s, fixed text %r); cannot reach arbitrary "
                "options" % (kind, control.get("fixed_text")))
            return "prefixed"
        if kind == "allowlisted":
            allowed = set(control.get("allowlist") or [])
            hit = sorted(allowed & SENSITIVE_OPTIONS)
            if hit:
                reasons.append("allowlisted option name includes "
                               "sensitive option "
                               + ",".join(hit))
                return "sensitive_value"
            reasons.append("option name constrained to an "
                           "allowlist without sensitive options")
            return "allowlisted"
        if kind == "constrained":
            reasons.append("option name constrained by cast/hash "
                           "(%s)" % control.get("detail"))
            return "constrained"
        reasons.append("unrecognized name control %r" % kind)
        return "potential"
    # Sensitive match is exact on the option name itself. A
    # substring scan false-positives on source params such as
    # templateName matching the sensitive option "template".
    option_name = (fields.get("literals") or {}).get("option_name")
    container = str(fields.get("storage_container") or "")
    if container.startswith("option:"):
        option_name = option_name or container[len("option:"):]
    if option_name in SENSITIVE_OPTIONS:
        reasons.append("value-only write to sensitive option "
                       + str(option_name))
        return "sensitive_value"
    reasons.append("value-only option write; counts only if the "
                   "option is security-relevant")
    return "value_only"


def infer_actor(fields: dict[str, Any]):
    """Minimum actor: anonymous, subscriber, or above_low."""
    reasons: list[str] = []
    entry = str(fields.get("entrypoint_id") or "")
    perm = str(fields.get("permission_callback") or "")
    if "nopriv" in entry or perm == "__return_true":
        actor = "anonymous"
        reasons.append("nopriv entrypoint / open permission "
                       "callback")
    elif fields.get("actor") in LOW_ACTORS:
        actor = str(fields["actor"])
        reasons.append("declared actor " + actor)
    elif fields.get("actor"):
        actor = "above_low"
        reasons.append("declared actor %s is above low-level"
                       % fields["actor"])
    else:
        actor = "subscriber"
        reasons.append("authenticated entrypoint, no actor floor "
                       "observed; subscriber assumed reachable")
    for guard in fields["guards"]:
        if not guard.get("dominates"):
            continue
        if guard.get("kind") == "capability":
            cap = str(guard.get("detail") or "")
            if cap.startswith("dynamic:") or cap.endswith("*"):
                reasons.append("dominating capability guard "
                               "unresolved: " + cap)
            elif cap and cap not in LOW_CAPS:
                actor = "above_low"
                reasons.append("dominating capability guard "
                               + cap)
        elif guard.get("kind") == "token":
            if guard.get("fails_closed") is not False:
                actor = "above_low"
                reasons.append("dominating token guard "
                               + str(guard.get("detail")))
            else:
                reasons.append("token guard does not fail "
                               "closed: "
                               + str(guard.get("detail")))
        elif guard.get("kind") == "nonce" and \
                guard.get("exposure") == "admin_only":
            actor = "above_low"
            reasons.append("nonce %s minted only behind "
                           "above-low capability"
                           % guard.get("detail"))
        elif guard.get("kind") == "permission_callback":
            detail = str(guard.get("detail") or "")
            if detail and detail != "__return_true" \
                    and "current_user_can" in detail:
                caps = re.findall(r"['\"]([a-z_]+)['\"]", detail)
                if caps and not set(caps) <= LOW_CAPS:
                    actor = "above_low"
                    reasons.append("permission_callback requires "
                                   + ",".join(caps))
    return actor, reasons


def scope_record(record: dict[str, Any],
                 installs: dict[str, Any] | None = None,
                 min_installs: int = MIN_INSTALLS) -> dict[str, Any]:
    fields = _candidate_fields(record)
    category, strength, reasons = classify_sink(fields)
    actor, actor_reasons = infer_actor(fields)
    reasons.extend(actor_reasons)
    slug = fields.get("plugin_slug")
    count = fields.get("active_installs")
    if count is None and installs and slug in installs:
        raw = installs[slug]
        count = raw.get("active_installs") \
            if isinstance(raw, dict) else raw
    if count is not None:
        count = int(count)

    if category is None:
        verdict = "out_of_scope_category"
    elif actor not in LOW_ACTORS:
        verdict = "out_of_scope_actor"
        reasons.append("actor floor above subscriber/customer")
    elif count is None:
        verdict = "needs_installs_enrichment"
        reasons.append("active installs unknown; enrich from "
                       "WordPress.org before counting in scope")
    elif count < min_installs:
        verdict = "out_of_scope_installs"
        reasons.append("%d active installs below %d"
                       % (count, min_installs))
    elif strength in ("value_only", "prefixed", "allowlisted",
                      "constrained"):
        verdict = "in_scope_weak"
        reasons.append("in window category but strength is %s; "
                       "verify option relevance" % strength)
    else:
        verdict = "in_scope"

    score = 0.0
    if category:
        score += CATEGORY_WEIGHT[category]
        score += {"anonymous": 20, "subscriber": 10,
                  "customer": 10}.get(actor, 0)
        score += {"arbitrary": 15, "sensitive_value": 12,
                  "potential": 5, "prefixed": 2,
                  "value_only": 0, "allowlisted": 0,
                  "constrained": 0}.get(strength, 0)
        if count:
            score += min(20.0, math.log10(max(count, 1)) * 4)
        if fields.get("static_confidence") is not None:
            score += float(fields["static_confidence"]) * 10
    return {
        "candidate_id": fields.get("candidate_id"),
        "plugin_slug": slug,
        "category": category,
        "strength": strength,
        "actor_requirement": actor,
        "active_installs": count,
        "verdict": verdict,
        "in_scope": verdict in ("in_scope", "in_scope_weak"),
        "score": round(score, 1),
        "reasons": reasons,
    }


def scope_records(records, installs=None,
                  min_installs=MIN_INSTALLS):
    scoped = [scope_record(r, installs, min_installs)
              for r in records]
    scoped.sort(key=lambda r: (-r["score"],
                               str(r["plugin_slug"])))
    summary: dict[str, int] = {}
    by_category: dict[str, int] = {}
    for row in scoped:
        summary[row["verdict"]] = summary.get(row["verdict"], 0) + 1
        if row["in_scope"] and row["category"]:
            by_category[row["category"]] = \
                by_category.get(row["category"], 0) + 1
    return {"window": list(SCOPE_WINDOW),
            "min_installs": min_installs,
            "summary": summary,
            "in_scope_by_category": by_category,
            "records": scoped}


def load_records(path: str | Path) -> list[dict[str, Any]]:
    text = Path(path).read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("["):
        return json.loads(text)
    if text.startswith("{"):
        try:
            payload = json.loads(text)
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            for key in ("hypotheses", "candidates", "records"):
                if isinstance(payload.get(key), list):
                    return payload[key]
            return [payload]
    return [json.loads(line) for line in text.splitlines()
            if line.strip()]


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="echograph-scope")
    parser.add_argument("records",
                        help="candidates .jsonl or hypotheses .json")
    parser.add_argument("--installs", default=None,
                        help='JSON {slug: active_installs} or '
                             '{slug: {"active_installs": n}}')
    parser.add_argument("--min-installs", type=int,
                        default=MIN_INSTALLS)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    installs = None
    if args.installs:
        installs = json.loads(Path(args.installs).read_text(
            encoding="utf-8"))
    result = scope_records(load_records(args.records), installs,
                           args.min_installs)
    text = json.dumps(result, indent=2, sort_keys=True)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
