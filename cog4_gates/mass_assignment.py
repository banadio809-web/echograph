"""Mass-assignment and array key-control detector (Plan 10 foundation).

Tracks array-key domains from request superglobals through unset and allowlist
operations, then checks whether dangerous keys can reach user/option/post sinks.

Feature flag: ``mass_assignment_key_control`` (env
``WP_AUDIT_MASS_ASSIGNMENT_KEY_CONTROL=1``).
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
FEATURE_FLAG = "mass_assignment_key_control"
FLAG_ENV = "WP_AUDIT_MASS_ASSIGNMENT_KEY_CONTROL"

DANGEROUS_KEYS: dict[str, list[str]] = {
    "user_update": ["role", "roles", "capabilities", "user_level", "user_pass", "user_login"],
    "options_update": ["<any_option_key>"],
    "post_update": ["post_author", "post_status", "post_type"],
    "meta_update": ["meta_key"],
    "wpdb_update": ["user_login", "user_pass", "role", "user_level"],
}

_SINK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("user_update", re.compile(r"\b(?:wp_update_user|wp_insert_user)\s*\(\s*(\$\w+|\$_POST|\$_GET|\$_REQUEST)")),
    ("options_update", re.compile(r"\b(?:update_option|update_site_option|add_option|add_site_option)\s*\(\s*([^,]+),\s*([^)]+)")),
    ("post_update", re.compile(r"\b(?:wp_update_post|wp_insert_post)\s*\(\s*(\$\w+|\$_POST|\$_GET|\$_REQUEST)")),
    ("meta_update", re.compile(r"\b(?:update_post_meta|update_user_meta|add_user_meta)\s*\(\s*([^,]+),\s*([^,]+)")),
]


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _literal_keys(fragment: str) -> list[str]:
    keys = re.findall(r"['\"]([A-Za-z0-9_\-]+)['\"]\s*=>", fragment)
    if not keys:
        # bare list used with array_flip(...)
        m = re.search(r"\[(.*)\]", fragment, re.S)
        if m:
            keys = re.findall(r"['\"]([A-Za-z0-9_\-]+)['\"]", m.group(1))
    return keys


def _domain_dict(kind: str, keys: list[str] | None, removed: list[str] | None = None, transforms: list[str] | None = None):
    return {
        "kind": kind,
        "keys": set(keys or []),
        "removed": set(removed or []),
        "transformations": list(transforms or []),
    }


def _domain_for_expr(expr: str, domains: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    expr = expr.strip()
    if expr in domains:
        return domains[expr]
    if re.match(r"^\$_(?:POST|GET|REQUEST)\b", expr):
        return _domain_dict("open", None)
    return None


def _dangerous_for(sink: str, domain: dict[str, Any] | None) -> list[str]:
    registry = DANGEROUS_KEYS.get(sink, [])
    if sink == "options_update":
        return list(registry) if domain is not None else []
    if domain is None:
        return []
    if domain["kind"] == "finite":
        return sorted(k for k in registry if k in domain["keys"])
    return sorted(k for k in registry if k not in domain["removed"])


def analyze_workspace(workspace: Path | str, php_texts: dict[str, str] | None = None) -> list[dict[str, Any]]:
    root = Path(workspace).resolve()
    records: list[dict[str, Any]] = []
    if php_texts is not None:
        _items = sorted(php_texts.items())
    else:
        _items = []
        for _path in sorted(root.rglob("*.php")):
            _rel = _path.relative_to(root).as_posix()
            try:
                _items.append((_rel, _path.read_text(encoding="utf-8", errors="ignore")))
            except OSError:
                continue
    for rel, text in _items:
        if rel.startswith(("vendor/", "node_modules/", "ac_vendor/")):
            continue
        domains: dict[str, dict[str, Any]] = {}
        loop_keys: dict[str, dict[str, Any]] = {}
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            # Assignment from request superglobal.
            m = re.match(r"(\$[A-Za-z_]\w*)\s*=\s*(\$_(?:POST|GET|REQUEST)\b|json_decode\s*\(.*php://input)", stripped)
            if m:
                domains[m.group(1)] = _domain_dict("open", None, transforms=["request_assignment"])
                continue
            # Assignment from literal array.
            m = re.match(r"(\$[A-Za-z_]\w*)\s*=\s*(?:array\s*\(|\[)(.*)", stripped, re.S)
            if m:
                keys = _literal_keys(stripped)
                if keys:
                    domains[m.group(1)] = _domain_dict("finite", keys, transforms=["literal_keys"])
                    continue
            # unset($var['key'])
            m = re.search(r"unset\s*\(\s*(\$[A-Za-z_]\w*)\s*\[\s*['\"]([^'\"]+)['\"]\s*\]\s*\)", stripped)
            if m:
                target = m.group(1)
                domain = domains.get(target)
                if domain is None and target in {"$_POST", "$_GET", "$_REQUEST"}:
                    domain = _domain_dict("open", None, transforms=["request_assignment"])
                    domains[target] = domain
                if domain is not None:
                    domain["removed"].add(m.group(2))
                    domain["keys"].discard(m.group(2))
                    domain["transformations"].append(f"unset:{m.group(2)}")
                continue
            # Allowlist rebuild: $var = array_intersect_key($source, array_flip([...]))
            m = re.search(
                r"(\$[A-Za-z_]\w*)\s*=\s*array_intersect_key\s*\(\s*([^,]+),\s*(?:array_flip\s*\(\s*)?(\[[^\]]*\]|array\s*\([^)]*\)|\$[A-Za-z_]\w*)",
                stripped,
            )
            if m:
                target, second = m.group(1), m.group(3)
                keys = _literal_keys(second)
                if not keys and second.strip() in domains:
                    keys = sorted(domains[second.strip()]["keys"])
                if keys:
                    domains[target] = _domain_dict("finite", keys, transforms=["array_intersect_key"])
                continue
            # foreach ($src as $key => $value)
            m = re.match(r"foreach\s*\(\s*(\$[A-Za-z_]\w*|\$_\w+)\s+as\s+(\$[A-Za-z_]\w*)(?:\s*=>\s*(\$[A-Za-z_]\w*))?", stripped)
            if m:
                source_domain = _domain_for_expr(m.group(1), domains)
                if source_domain is not None:
                    target = m.group(2)
                    loop_keys[target] = dict(source_domain)
                    if "update_option" not in line and "add_option" not in line:
                        continue
            # Sink detection.
            for sink, pattern in _SINK_PATTERNS:
                match = pattern.search(line)
                if not match:
                    continue
                if sink == "options_update":
                    key_expr = match.group(1).strip()
                    domain = _domain_for_expr(key_expr, {**domains, **loop_keys})
                    if domain is None and key_expr in loop_keys:
                        domain = loop_keys[key_expr]
                    if domain is None:
                        # Literal option names are not attacker key control.
                        if re.match(r"^['\"]", key_expr):
                            continue
                        continue
                    if re.match(r"^['\"]", key_expr):
                        continue
                    dangerous = _dangerous_for(sink, domain)
                    verdict = "candidate"
                else:
                    var_expr = match.group(1).strip()
                    domain = _domain_for_expr(var_expr, domains)
                    if domain is None:
                        continue
                    dangerous = _dangerous_for(sink, domain)
                    if sink == "meta_update":
                        key_expr = match.group(2).strip() if match.lastindex and match.lastindex >= 2 else ""
                        if key_expr and re.match(r"^['\"]", key_expr):
                            continue
                        domain = _domain_for_expr(key_expr, domains) or domain
                    verdict = "candidate" if dangerous else "kill"
                candidate_id = "ma_" + _sha256(f"{rel}:{lineno}:{sink}:{line.strip()}")[:20]
                safe = not dangerous
                if safe:
                    verdict = "kill"
                flow = {
                    "schema_version": SCHEMA_VERSION,
                    "record_type": "array_flow",
                    "candidate_id": candidate_id,
                    "source": "request" if domain["kind"] == "open" else "finite",
                    "transformations": domain["transformations"],
                    "key_domain": "open" if domain["kind"] == "open" else sorted(domain["keys"]),
                    "value_domain": "open",
                    "sink": sink,
                    "dangerous_keys_reachable": dangerous,
                    "receipt": _sha256(f"{candidate_id}:flow"),
                }
                candidate = {
                    "schema_version": SCHEMA_VERSION,
                    "record_type": "mass_assignment_candidate",
                    "candidate_id": candidate_id,
                    "actor": "unknown",
                    "sink": sink,
                    "key_control": "open" if domain["kind"] == "open" else "finite",
                    "value_control": "open",
                    "allowlist_evidence": sorted(domain["keys"]) if domain["kind"] == "finite" else [],
                    "dangerous_keys_reachable": dangerous,
                    "verdict": verdict,
                    "file": rel,
                    "line": lineno,
                    "expr": stripped[:300],
                    "receipt": _sha256(f"{candidate_id}:candidate:{verdict}"),
                }
                records.extend([flow, candidate])
                break
    records.sort(key=lambda r: (r.get("file", ""), r.get("line", 0), r.get("record_type", ""), r.get("candidate_id", "")))
    return records


def validate_mass_assignment_record(record: dict[str, Any]) -> None:
    record_type = record.get("record_type")
    if record_type == "array_flow":
        required = {"candidate_id", "source", "transformations", "key_domain", "value_domain", "sink", "dangerous_keys_reachable"}
    elif record_type == "mass_assignment_candidate":
        required = {"candidate_id", "actor", "sink", "key_control", "value_control", "allowlist_evidence", "verdict"}
    else:
        raise ValueError("unknown mass-assignment record_type")
    missing = sorted(required - set(record))
    if missing:
        raise ValueError(f"mass-assignment {record_type} missing fields: {', '.join(missing)}")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported mass-assignment schema_version")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plugin-dir", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    records = analyze_workspace(args.plugin_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as handle:
        for record in records:
            validate_mass_assignment_record(record)
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    print(json.dumps({"records": len(records), "out": str(args.out)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
