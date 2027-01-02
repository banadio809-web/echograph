"""Nonce-exposure graph (Plan 06 foundation).

Extracts nonce mint and verify sites, resolves finite action-string domains,
pairs sites by action, and classifies whether a nonce is exposed to low-privilege
actors or only reachable from admin contexts.

Feature flag: ``nonce_exposure_graph`` (env ``WP_AUDIT_NONCE_EXPOSURE_GRAPH=1``).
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
FEATURE_FLAG = "nonce_exposure_graph"
FLAG_ENV = "WP_AUDIT_NONCE_EXPOSURE_GRAPH"

_CALL_NAMES = (
    "wp_create_nonce", "wp_nonce_field", "wp_nonce_url",
    "wp_verify_nonce", "check_admin_referer", "check_ajax_referer",
    "add_shortcode", "add_action", "add_filter", "wp_localize_script",
    "add_menu_page", "add_submenu_page",
)
_CALL_RE = re.compile(r"(?<![A-Za-z0-9_>])(" + "|".join(_CALL_NAMES) + r")\s*\(")
_LITERAL_RE = re.compile(r"^['\"](.*)['\"]$")
_TERMINATING_CHECK = {"check_admin_referer", "check_ajax_referer"}


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _split_args(text: str) -> list[str]:
    args: list[str] = []
    buf: list[str] = []
    depth = 0
    quote = ""
    escape = False
    for ch in text:
        if quote:
            buf.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote:
                quote = ""
            continue
        if ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        args.append("".join(buf).strip())
    return args


def _iter_calls(text: str) -> list[tuple[str, list[str], int]]:
    calls: list[tuple[str, list[str], int]] = []
    for match in _CALL_RE.finditer(text):
        name = match.group(1)
        pos = match.end()
        depth = 1
        quote = ""
        escape = False
        start = pos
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
            calls.append((name, _split_args(text[start:pos]), match.start()))
    return calls


def _enclosing_function(text: str, offset: int) -> tuple[str | None, int]:
    lines = text.splitlines()
    target_line = text.count("\n", 0, offset) + 1
    active: list[tuple[int, str]] = []
    depth = 0
    func_re = re.compile(r"(?:^|[^A-Za-z0-9_])function\s+([A-Za-z_]\w*)\s*\(")
    for idx, line in enumerate(lines, start=1):
        start_depth = depth
        match = func_re.search(line)
        if match:
            active.append((start_depth, match.group(1)))
        depth += line.count("{") - line.count("}")
        if idx == target_line and active:
            return active[-1][1], target_line
        while active and depth <= active[-1][0]:
            active.pop()
    return None, target_line


def _string_domains(text: str) -> dict[str, list[str]]:
    domains: dict[str, list[str]] = {}
    assign_re = re.compile(r"(\$[A-Za-z_]\w*)\s*=\s*(?:array\s*\(([^)]*)\)|\[([^\]]*)\])", re.S)
    for match in assign_re.finditer(text):
        body = match.group(2) if match.group(2) is not None else match.group(3)
        values = [m.group(1) for m in re.finditer(r"['\"]([^'\"]+)['\"]", body or "")]
        if values:
            domains[match.group(1)] = values
    foreach_re = re.compile(r"foreach\s*\(\s*(\$[A-Za-z_]\w*)\s+as\s+(\$[A-Za-z_]\w*)")
    for match in foreach_re.finditer(text):
        if match.group(1) in domains:
            domains[match.group(2)] = list(domains[match.group(1)])
    return domains


def _resolve_expr(expr: str, domains: dict[str, list[str]]) -> list[str]:
    value = expr.strip()
    literal = _LITERAL_RE.match(value)
    if literal:
        return [literal.group(1)]
    if value in domains:
        return list(domains[value])
    if "." in value:
        pieces = [p.strip() for p in value.split(".")]
        results = [""]
        for piece in pieces:
            if _LITERAL_RE.match(piece):
                piece_values = [_LITERAL_RE.match(piece).group(1)]
            elif piece in domains:
                piece_values = domains[piece]
            else:
                continue
            results = [prefix + suffix for prefix in results for suffix in piece_values]
        if results:
            return results
    return []


def analyze_workspace(workspace: Path | str, php_texts: dict[str, str] | None = None) -> list[dict[str, Any]]:
    root = Path(workspace).resolve()
    from cog3_graph.actor_lattice import analyze_plugin

    actor_records, _stats = analyze_plugin(root, php_texts=php_texts)
    actors_by_function: dict[str, list[dict[str, Any]]] = {}
    for record in actor_records:
        cb = record.get("callback_ref") or {}
        for name in {cb.get("function"), cb.get("method"), str(record.get("callback") or "").split("::")[-1]}:
            if name:
                actors_by_function.setdefault(str(name), []).append(record)

    mints: list[dict[str, Any]] = []
    verifies: list[dict[str, Any]] = []
    if php_texts is not None:
        _items = sorted(php_texts.items())
    else:
        _items = []
        for _path in sorted(root.rglob("*.php")):
            _rel = _path.relative_to(root).as_posix()
            if _rel.startswith(("vendor/", "node_modules/", "ac_vendor/")):
                continue
            try:
                _items.append((_rel, _path.read_text(encoding="utf-8", errors="ignore")))
            except OSError:
                continue
    for rel, text in _items:
        if rel.startswith(("vendor/", "node_modules/", "ac_vendor/")):
            continue
        domains = _string_domains(text)
        lines = text.splitlines()
        for name, args, offset in _iter_calls(text):
            line = text.count("\n", 0, offset) + 1
            func_name, _ = _enclosing_function(text, offset)
            if name in {"wp_create_nonce", "wp_nonce_field", "wp_nonce_url"}:
                action_expr = args[1] if name == "wp_nonce_url" and len(args) > 1 else (args[0] if args else "")
                actions = _resolve_expr(action_expr, domains)
                actor_records_for_func = actors_by_function.get(func_name or "", [])
                kind = "unknown"
                min_actor: str | None = None
                for rec in actor_records_for_func:
                    rec_kind = str(rec.get("kind") or "unknown")
                    if rec_kind == "shortcode":
                        min_actor = "anonymous"
                        kind = "shortcode"
                        break
                    if rec.get("min_actor") in {"anonymous", "subscriber", "contributor", "author", "editor", "administrator"}:
                        min_actor = rec.get("min_actor")
                        kind = rec_kind
                        break
                context = "\n".join(lines[max(0, line - 4) : min(len(lines), line + 3)])
                if "wp_localize_script" in context:
                    kind = "localized_script"
                if min_actor is None:
                    min_actor = "unknown"
                    kind = kind if kind != "unknown" else "unknown"
                for action in actions or [""]:
                    mint_id = "nm_" + _sha256(f"{rel}:{line}:{name}:{action}")[:20]
                    mint = {
                        "schema_version": SCHEMA_VERSION,
                        "record_type": "nonce_mint",
                        "mint_id": mint_id,
                        "action_domain": actions,
                        "file": rel,
                        "line": line,
                        "mint_function": name,
                        "exposure_kind": kind,
                        "min_actor": min_actor,
                        "evidence": {"function": func_name, "action_expr": action_expr},
                        "unknown_reason": None if actions and min_actor != "unknown" else
                            ("no_nonce_action_resolved" if not actions else "mint_actor_unresolved"),
                    }
                    mint["receipt"] = _sha256(json.dumps(mint, sort_keys=True, separators=(",", ":")))
                    mints.append(mint)
            elif name in {"wp_verify_nonce", "check_admin_referer", "check_ajax_referer"}:
                action_expr = args[1] if name == "wp_verify_nonce" and len(args) > 1 else (args[0] if args else "")
                actions = _resolve_expr(action_expr, domains)
                for action in actions or [""]:
                    verify_id = "nv_" + _sha256(f"{rel}:{line}:{name}:{action}")[:20]
                    verify = {
                        "schema_version": SCHEMA_VERSION,
                        "record_type": "nonce_verify",
                        "verify_id": verify_id,
                        "action_domain": actions,
                        "file": rel,
                        "line": line,
                        "verify_function": name,
                        "terminating": name in _TERMINATING_CHECK,
                        "handler_id": func_name,
                        "unknown_reason": None if actions else "no_nonce_action_resolved",
                    }
                    verify["receipt"] = _sha256(json.dumps(verify, sort_keys=True, separators=(",", ":")))
                    verifies.append(verify)

    pairs: list[dict[str, Any]] = []
    for mint in mints:
        mints_actions = set(mint.get("action_domain") or [])
        if not mints_actions:
            continue
        for verify in verifies:
            if not mints_actions.intersection(set(verify.get("action_domain") or [])):
                continue
            min_actor = mint.get("min_actor") or "unknown"
            if min_actor in {"anonymous", "subscriber"}:
                verdict, reason = "exposed", None
            elif min_actor == "administrator":
                verdict, reason = "admin_only_protected", None
            elif min_actor == "unknown":
                verdict, reason = "unknown", "mint_actor_unresolved"
            else:
                verdict, reason = "privileged_actor", None
            match = sorted(mints_actions.intersection(set(verify.get("action_domain") or [])))
            pair = {
                "schema_version": SCHEMA_VERSION,
                "record_type": "nonce_pair",
                "mint_id": mint["mint_id"],
                "verify_id": verify["verify_id"],
                "action_match": match,
                "mint_min_actor": min_actor,
                "verdict": verdict,
                "reason": reason,
                "receipt": _sha256(f"{mint['mint_id']}:{verify['verify_id']}:{verdict}"),
            }
            pairs.append(pair)

    pairs.sort(key=lambda p: (p["mint_id"], p["verify_id"]))
    mints.sort(key=lambda m: (m["file"], m["line"], m["mint_id"]))
    verifies.sort(key=lambda v: (v["file"], v["line"], v["verify_id"]))
    return mints + verifies + pairs


def validate_nonce_record(record: dict[str, Any]) -> None:
    record_type = record.get("record_type")
    required_by_type = {
        "nonce_mint": {"mint_id", "action_domain", "file", "line", "exposure_kind", "min_actor"},
        "nonce_verify": {"verify_id", "action_domain", "file", "line", "terminating", "handler_id"},
        "nonce_pair": {"mint_id", "verify_id", "action_match", "mint_min_actor", "verdict"},
    }
    if record_type not in required_by_type:
        raise ValueError("unknown nonce record_type")
    missing = sorted(required_by_type[record_type] - set(record))
    if missing:
        raise ValueError(f"nonce {record_type} missing fields: {', '.join(missing)}")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported nonce schema_version")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plugin-dir", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    records = analyze_workspace(args.plugin_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as handle:
        for record in records:
            validate_nonce_record(record)
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    print(json.dumps({"records": len(records), "out": str(args.out)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
