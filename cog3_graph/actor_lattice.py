"""Actor-lattice registration solver (Plan 04, Wave 1 foundation).

Extracts WordPress entrypoint registrations, resolves static callback identity,
enclosing registration conditions, simple include reachability, finite hook
string domains, and the minimum actor who can reach each handler.

Feature flag: ``actor_lattice_registration_solver`` (env
``WP_AUDIT_ACTOR_LATTICE_REGISTRATION_SOLVER=1``); default off.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "actor_lattice_registration_solver"
FLAG_ENV = "WP_AUDIT_ACTOR_LATTICE_REGISTRATION_SOLVER"

ANONYMOUS = "anonymous"
SUBSCRIBER = "subscriber"
CONTRIBUTOR = "contributor"
AUTHOR = "author"
EDITOR = "editor"
ADMINISTRATOR = "administrator"
UNKNOWN = "unknown"

ACTOR_ORDER = {
    ANONYMOUS: 0,
    SUBSCRIBER: 1,
    CONTRIBUTOR: 2,
    AUTHOR: 3,
    EDITOR: 4,
    ADMINISTRATOR: 5,
}

CAP_ACTORS = {
    "read": SUBSCRIBER,
    "edit_posts": CONTRIBUTOR,
    "publish_posts": AUTHOR,
    "edit_others_posts": EDITOR,
    "manage_categories": EDITOR,
    "edit_users": ADMINISTRATOR,
    "manage_options": ADMINISTRATOR,
    "activate_plugins": ADMINISTRATOR,
    "manage_network_options": ADMINISTRATOR,
    "administrator": ADMINISTRATOR,
}


_HOOK_ACTORS: dict[str, tuple[str, str]] = {
    "init": (ANONYMOUS, "init runs on every WordPress request, including anonymous"),
    "plugins_loaded": (ANONYMOUS, "plugins_loaded runs on every WordPress request"),
    "wp_loaded": (ANONYMOUS, "wp_loaded runs on every WordPress request"),
    "template_redirect": (ANONYMOUS, "template_redirect runs for public front-end requests"),
    "wp_enqueue_scripts": (ANONYMOUS, "wp_enqueue_scripts runs on public front-end requests"),
    "wp_head": (ANONYMOUS, "wp_head runs on public front-end requests"),
    "wp_footer": (ANONYMOUS, "wp_footer runs on public front-end requests"),
    "wp": (ANONYMOUS, "wp action runs for public requests after query resolution"),
    "wp_body_open": (ANONYMOUS, "wp_body_open runs on public front-end requests"),
    "rest_api_init": (ANONYMOUS, "rest_api_init runs for public REST requests; route permission is separate"),
    "widgets_init": (ANONYMOUS, "widgets_init runs on every request"),
    "after_setup_theme": (ANONYMOUS, "after_setup_theme runs during bootstrap for every request"),
    "shutdown": (ANONYMOUS, "shutdown runs at the end of every request"),
    "the_content": (ANONYMOUS, "the_content filter runs when public content is rendered"),
    "pre_get_posts": (ANONYMOUS, "pre_get_posts runs on public and admin queries"),
    "wp_login": (ANONYMOUS, "wp_login fires on login attempts before authentication"),
    "user_register": (ANONYMOUS, "user_register fires during public registration"),
    "admin_init": (SUBSCRIBER, "admin_init requires an authenticated wp-admin session"),
    "admin_menu": (SUBSCRIBER, "admin_menu requires an authenticated wp-admin session"),
    "admin_enqueue_scripts": (SUBSCRIBER, "admin_enqueue_scripts runs in wp-admin for authenticated users"),
    "admin_notices": (SUBSCRIBER, "admin_notices runs in wp-admin for authenticated users"),
    "admin_footer": (SUBSCRIBER, "admin_footer runs in wp-admin for authenticated users"),
    "admin_head": (SUBSCRIBER, "admin_head runs in wp-admin for authenticated users"),
    "admin_bar_menu": (SUBSCRIBER, "admin_bar_menu runs for authenticated admin-bar users"),
    "admin_print_scripts": (SUBSCRIBER, "admin_print_scripts runs in wp-admin for authenticated users"),
    "admin_body_class": (SUBSCRIBER, "admin_body_class runs in wp-admin for authenticated users"),
    "plugin_row_meta": (SUBSCRIBER, "plugin_row_meta runs on the authenticated plugins screen"),
    "add_meta_boxes": (CONTRIBUTOR, "add_meta_boxes requires post-editing access"),
    "save_post": (CONTRIBUTOR, "save_post runs for users allowed to save posts"),
    "enqueue_block_editor_assets": (CONTRIBUTOR, "block editor assets require post-editing access"),
}

_REGISTRATION_NAMES = ("add_action", "add_filter", "add_shortcode", "register_rest_route", "add_menu_page", "add_submenu_page")
_LITERAL_RE = re.compile(r"^['\"](.*)['\"]$")


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _strip_quotes(expr: str) -> str | None:
    expr = expr.strip()
    m = _LITERAL_RE.match(expr)
    return m.group(1) if m else None


def _split_args(text: str) -> list[str]:
    args: list[str] = []
    current: list[str] = []
    depth = 0
    quote = ""
    escape = False
    for ch in text:
        if quote:
            current.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote:
                quote = ""
            continue
        if ch in "'\"":
            quote = ch
            current.append(ch)
        elif ch in "([{":
            depth += 1
            current.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            current.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    if current:
        args.append("".join(current).strip())
    return args


def _iter_calls(text: str) -> list[tuple[str, str, int]]:
    """Return (function_name, raw_args, offset) for registration calls."""
    results: list[tuple[str, str, int]] = []
    pattern = re.compile(r"(?<![A-Za-z0-9_>])(" + "|".join(_REGISTRATION_NAMES) + r")\s*\(")
    for match in pattern.finditer(text):
        name = match.group(1)
        start = match.end()
        depth = 1
        quote = ""
        escape = False
        pos = start
        while pos < len(text) and depth > 0:
            ch = text[pos]
            if quote:
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == quote:
                    quote = ""
            elif ch in "'\"":
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            pos += 1
        if depth == 0:
            results.append((name, text[start:pos], match.start()))
    return results


def _dynamic_hook_domains(text: str) -> dict[str, list[str]]:
    """Map simple PHP variables to finite literal string lists."""
    domains: dict[str, list[str]] = {}
    assign_re = re.compile(
        r"(\$[A-Za-z_]\w*)\s*=\s*(?:array\s*\(([^)]*)\)|\[([^\]]*)\])", re.S
    )
    for match in assign_re.finditer(text):
        var = match.group(1)
        body = match.group(2) if match.group(2) is not None else match.group(3)
        values = [m.group(1) for m in re.finditer(r"['\"]([^'\"]+)['\"]", body or "")]
        if values:
            domains[var] = values
    foreach_re = re.compile(
        r"foreach\s*\(\s*(?:array\s*\(([^)]*)\)|\[([^\]]*)\])\s+as\s+(\$[A-Za-z_]\w*)",
        re.S,
    )
    for match in foreach_re.finditer(text):
        body = match.group(1) if match.group(1) is not None else match.group(2)
        values = [m.group(1) for m in re.finditer(r"['\"]([^'\"]+)['\"]", body or "")]
        if values:
            domains[match.group(3)] = values
    # foreach ($known_list as $item) propagates the finite domain of the list.
    var_foreach_re = re.compile(r"foreach\s*\(\s*(\$[A-Za-z_]\w*)\s+as\s+(\$[A-Za-z_]\w*)")
    for match in var_foreach_re.finditer(text):
        source = match.group(1)
        if source in domains:
            domains[match.group(2)] = list(domains[source])
    return domains


def _resolve_hooks(expr: str, domains: dict[str, list[str]]) -> tuple[list[str], bool]:
    literal = _strip_quotes(expr)
    if literal is not None:
        return [literal], True
    var = expr.strip()
    if var in domains:
        return list(domains[var]), True
    if expr.strip().startswith(("'", '"')) and "." in expr:
        literal = _strip_quotes(expr)
        if literal is not None:
            return [literal], True
    return [expr.strip()], False


def _parse_callback(expr: str) -> tuple[str, dict[str, Any]]:
    value = expr.strip()
    literal = _strip_quotes(value)
    if literal is not None:
        if "::" in literal:
            cls, method = literal.split("::", 1)
            return literal, {"class_name": cls, "method": method, "function": None, "closure_id": None, "resolved": True}
        return literal, {"class_name": None, "method": None, "function": literal, "closure_id": None, "resolved": True}
    if value.startswith(("array(", "[")):
        items = _split_args(value[6:-1] if value.startswith("array(") else value[1:-1])
        if len(items) >= 2:
            cls = _strip_quotes(items[0]) or items[0].strip()
            method = _strip_quotes(items[1]) or items[1].strip()
            return f"{cls}::{method}", {"class_name": cls, "method": method, "function": None, "closure_id": None, "resolved": True}
    if value.startswith("function") or value.startswith("fn"):
        closure_id = "closure:" + _sha256(value)[:12]
        return closure_id, {"class_name": None, "method": None, "function": None, "closure_id": closure_id, "resolved": True}
    return value, {"class_name": None, "method": None, "function": None, "closure_id": None, "resolved": False}


def _cap_actor(expr: str) -> tuple[str, str | None]:
    literal = _strip_quotes(expr)
    cap = literal if literal is not None else None
    if cap and cap in CAP_ACTORS:
        return CAP_ACTORS[cap], f"capability {cap} maps to {CAP_ACTORS[cap]}"
    m = re.search(r"['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]", expr)
    if m and m.group(1) in CAP_ACTORS:
        return CAP_ACTORS[m.group(1)], f"capability {m.group(1)} maps to {CAP_ACTORS[m.group(1)]}"
    return UNKNOWN, "capability_unresolved"


def _conditions_for_offset(text: str, offset: int) -> list[str]:
    """Approximate enclosing braced ``if`` conditions for a source offset."""
    before = text[:offset]
    lines = before.splitlines()
    stack: list[tuple[int, str]] = []
    depth = 0
    for raw in lines:
        line = raw.strip()
        m = re.match(r"(?:else\s*)?if\s*\((.*)\)\s*\{", line)
        if m:
            stack.append((depth, m.group(1).strip()))
        depth += line.count("{") - line.count("}")
        while stack and depth <= stack[-1][0]:
            stack.pop()
    return [condition for _, condition in stack]


def _include_graph(root: Path, php_texts: dict[str, str]) -> dict[str, set[str]]:
    graph: dict[str, set[str]] = {rel: set() for rel in php_texts}
    inc_re = re.compile(r"(?:require|include)(?:_once)?\s*\(?\s*['\"]([^'\"]+)['\"]")
    for rel, text in php_texts.items():
        base = (root / rel).parent
        for match in inc_re.finditer(text):
            target = match.group(1)
            candidate = (base / target).resolve()
            try:
                target_rel = candidate.relative_to(root.resolve()).as_posix()
            except ValueError:
                continue
            if target_rel in php_texts:
                graph[rel].add(target_rel)
    return graph


def _reachable_files(php_texts: dict[str, str], graph: dict[str, set[str]]) -> set[str]:
    main_file = None
    for rel, text in php_texts.items():
        if re.search(r"Plugin\s+Name\s*:", text, re.I):
            main_file = rel
            break
    if main_file is None:
        return set(php_texts)
    seen: set[str] = set()
    queue = [main_file]
    while queue:
        current = queue.pop()
        if current in seen:
            continue
        seen.add(current)
        queue.extend(graph.get(current, set()))
    return seen


def _make_entrypoint(
    *,
    slug: str,
    kind: str,
    hook_name: str,
    callback: str,
    callback_ref: dict[str, Any],
    file: str,
    line: int,
    condition: str | None,
    permission_callback: str | None,
    min_actor: str,
    actor_proof: str,
    unknown_reason: str | None,
) -> dict[str, Any]:
    entry_id = "ep_" + _sha256("|".join((slug, kind, hook_name, callback, file, str(line))))[:24]
    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "entrypoint_id": entry_id,
        "slug": slug,
        "kind": kind,
        "hook_name": hook_name,
        "callback": callback,
        "callback_ref": callback_ref,
        "file": file,
        "line": line,
        "condition": condition,
        "permission_callback": permission_callback,
        "min_actor": min_actor,
        "actor_proof": actor_proof,
        "unknown_reason": unknown_reason,
    }
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    record["receipt"] = _sha256(canonical.decode("utf-8"))
    return record


def _assign_hook_actor(hook: str, callback: str, callback_ref: dict[str, Any]) -> tuple[str, str, str, str | None]:
    if hook.startswith("wp_ajax_nopriv_"):
        return "ajax_nopriv", ANONYMOUS, "wp_ajax_nopriv hook is reachable anonymously", None
    if hook.startswith("wp_ajax_"):
        return "ajax", SUBSCRIBER, "wp_ajax hook requires an authenticated user (minimum subscriber)", None
    if hook.startswith("admin_post_nopriv_"):
        return "admin_post_nopriv", ANONYMOUS, "admin_post_nopriv hook is reachable anonymously", None
    if hook.startswith("admin_post_"):
        return "admin_post", SUBSCRIBER, "admin_post hook requires an authenticated user", None
    if hook in _HOOK_ACTORS:
        actor, proof = _HOOK_ACTORS[hook]
        kind = "filter" if hook == "the_content" else "action"
        return kind, actor, proof, None
    kind = "filter" if hook == "the_content" else "action"
    return kind, UNKNOWN, "hook registration context unresolved", "hook_actor_unresolved"


def _assign_rest_actor(options_expr: str) -> tuple[str, str | None, str, str | None]:
    m = re.search(r"['\"]permission_callback['\"]\s*=>\s*(.*)", options_expr, re.S)
    if not m:
        # WP_REST_Server::dispatch only runs the permission check when
        # permission_callback is non-empty: `! empty( $handler['permission_callback'] )`.
        # A route registered without one is therefore PUBLIC (WP 5.5+ also emits a
        # _doing_it_wrong notice, but access is still allowed).
        return "", None, ANONYMOUS, "rest_permission_callback_missing"
    expr = m.group(1).split(",", 1)[0].strip().rstrip("])} \n\t")
    literal = _strip_quotes(expr)
    if literal == "__return_true":
        return expr, literal, ANONYMOUS, None
    if literal == "__return_false":
        return expr, literal, UNKNOWN, "rest_permission_callback_denied"
    if literal in ("", "null", "NULL"):
        # Empty permission_callback is skipped by the dispatch `! empty()` check
        # -> the route is public.
        return expr, literal, ANONYMOUS, "rest_permission_callback_empty"
    cap_match = re.search(r"current_user_can\s*\(\s*['\"]([^'\"]+)['\"]", expr)
    if cap_match and cap_match.group(1) in CAP_ACTORS:
        actor = CAP_ACTORS[cap_match.group(1)]
        return expr, literal, actor, None
    if expr.startswith(("function", "fn")):
        cb = "closure:" + _sha256(expr)[:12]
        return expr, cb, UNKNOWN, "rest_permission_callback_unresolved"
    return expr, literal, UNKNOWN, "rest_permission_callback_unresolved"


def analyze_plugin(plugin_dir: Path | str, *, slug: str | None = None, php_texts: dict[str, str] | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    root = Path(plugin_dir).resolve()
    slug = slug or root.name
    _shared = php_texts is not None
    if _shared:
        # Item 7: shared in-memory texts; keep this analyser's vendor rule.
        php_texts = {rel: text for rel, text in php_texts.items()
                     if not rel.startswith(("vendor/", "node_modules/"))}
    elif php_texts is None:
        php_texts = {}
    for path in sorted(root.rglob("*.php")) if not _shared else []:
        rel = path.relative_to(root).as_posix()
        if rel in php_texts:
            continue
        if rel.startswith(("vendor/", "node_modules/")):
            continue
        try:
            php_texts[rel] = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

    graph = _include_graph(root, php_texts)
    reachable = _reachable_files(php_texts, graph)
    records: list[dict[str, Any]] = []
    unknown_count = 0
    for rel, text in php_texts.items():
        domains = _dynamic_hook_domains(text)
        for name, args_text, offset in _iter_calls(text):
            args = _split_args(args_text)
            line = text.count("\n", 0, offset) + 1
            conditions = _conditions_for_offset(text, offset)
            if rel not in reachable:
                conditions.append("unreachable_from_bootstrap")
            condition = "; ".join(conditions) if conditions else None
            if name in ("add_action", "add_filter"):
                if len(args) < 2:
                    continue
                hooks, resolved = _resolve_hooks(args[0], domains)
                callback, callback_ref = _parse_callback(args[1])
                for hook in hooks:
                    kind, actor, proof, unknown_reason = _assign_hook_actor(hook, callback, callback_ref)
                    if not resolved:
                        actor, proof, unknown_reason = UNKNOWN, "dynamic hook string unresolved", "dynamic_hook_unresolved"
                    if unknown_reason:
                        unknown_count += 1
                    records.append(
                        _make_entrypoint(
                            slug=slug, kind=kind, hook_name=hook, callback=callback,
                            callback_ref=callback_ref, file=rel, line=line, condition=condition,
                            permission_callback=None, min_actor=actor, actor_proof=proof,
                            unknown_reason=unknown_reason,
                        )
                    )
            elif name == "add_shortcode":
                if len(args) < 2:
                    continue
                tag = _strip_quotes(args[0]) or args[0]
                callback, callback_ref = _parse_callback(args[1])
                unknown_count += 1
                records.append(
                    _make_entrypoint(
                        slug=slug, kind="shortcode", hook_name=tag, callback=callback,
                        callback_ref=callback_ref, file=rel, line=line, condition=condition,
                        permission_callback=None, min_actor=UNKNOWN,
                        actor_proof="shortcode render context is not statically determined",
                        unknown_reason="shortcode_render_context",
                    )
                )
            elif name == "register_rest_route":
                if len(args) < 2:
                    continue
                namespace = _strip_quotes(args[0]) or args[0]
                route = _strip_quotes(args[1]) or args[1]
                options = args[2] if len(args) > 2 else ""
                cb_expr = args[3] if len(args) > 3 else ""
                callback, callback_ref = _parse_callback(cb_expr) if cb_expr else ("", {"resolved": False})
                perm_expr, perm_cb, actor, unknown_reason = _assign_rest_actor(options)
                if unknown_reason:
                    unknown_count += 1
                proof = f"REST permission_callback {perm_cb or 'missing'} maps to {actor}"
                records.append(
                    _make_entrypoint(
                        slug=slug, kind="rest", hook_name=f"{namespace}::{route}", callback=callback,
                        callback_ref=callback_ref, file=rel, line=line, condition=condition,
                        permission_callback=perm_cb, min_actor=actor, actor_proof=proof,
                        unknown_reason=unknown_reason,
                    )
                )
            elif name in ("add_menu_page", "add_submenu_page"):
                cap_index = 2 if name == "add_menu_page" else 3
                cap_expr = args[cap_index] if len(args) > cap_index else ""
                cb_index = 4 if name == "add_menu_page" else 5
                cb_expr = args[cb_index] if len(args) > cb_index else ""
                callback, callback_ref = _parse_callback(cb_expr) if cb_expr else ("", {"resolved": False})
                actor, proof = _cap_actor(cap_expr)
                unknown_reason = None if actor != UNKNOWN else "menu_capability_unresolved"
                if unknown_reason:
                    unknown_count += 1
                records.append(
                    _make_entrypoint(
                        slug=slug, kind="admin_menu", hook_name=name, callback=callback,
                        callback_ref=callback_ref, file=rel, line=line, condition=condition,
                        permission_callback=None, min_actor=actor, actor_proof=proof,
                        unknown_reason=unknown_reason,
                    )
                )

    records.sort(key=lambda r: (r["file"], r["line"], r["kind"], r["hook_name"], r["callback"]))
    for record in records:
        record.pop("receipt", None)
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
        record["receipt"] = _sha256(canonical)
    summary = {
        "entrypoints": len(records),
        "unknown_actor": unknown_count,
        "reachable_files": len(reachable),
        "scanned_files": len(php_texts),
    }
    return records, summary


def validate_entrypoint_record(record: dict[str, Any]) -> None:
    required = {
        "schema_version", "entrypoint_id", "slug", "kind", "hook_name", "callback",
        "callback_ref", "file", "line", "condition", "permission_callback",
        "min_actor", "actor_proof", "unknown_reason", "receipt",
    }
    missing = sorted(required - set(record))
    if missing:
        raise ValueError(f"actor-lattice record missing fields: {', '.join(missing)}")
    if record["schema_version"] != SCHEMA_VERSION:
        raise ValueError("unsupported actor-lattice schema_version")
    if record["min_actor"] not in set(ACTOR_ORDER) | {UNKNOWN}:
        raise ValueError("invalid min_actor value")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plugin-dir", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--slug", default=None)
    args = parser.parse_args(argv)

    records, summary = analyze_plugin(args.plugin_dir, slug=args.slug)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as handle:
        for record in records:
            validate_entrypoint_record(record)
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    summary_path = args.out.with_name(args.out.stem + "_summary.json")
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"summary": summary, "out": str(args.out)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
