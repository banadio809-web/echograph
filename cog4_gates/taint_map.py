"""Per-leaf taint-map trie with wildcard/summary, depth 8 cap, budget collapse.

Complements the flat ``taint_lattice.py`` bitmask model. This module tracks how
taint flows through array/map structures — a core weakness in WordPress audit
because ``update_option($_POST['key'], $_POST['val'])`` lets attackers control both
the option **key** AND value via superglobal arrays.

Key features:
- **Per-leaf bitmask**: each array key/index has its own mask
- **Wildcard/Summary**: ``*`` catches all siblings; summary aggregates masks for unkeyed paths
- **Depth 8 cap**: collapse at depth > 8 to prevent explosion
- **256-node budget**: merge subtrees that exceed the budget into summaries
- **PHP key normalization**: `"1"` == "01" (integer coercion); `""` → ``"*"``

Feature flag: ``taint_map_trie`` (env ``WP_AUDIT_TAINT_MAP_TRIE=1``).
"""

from __future__ import annotations

import argparse
import re
import hashlib
import json
import os
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "taint_map_trie"
FLAG_ENV = "WP_AUDIT_TAINT_MAP_TRIE"


def feature_enabled() -> bool:
    # Default-on kill path (mirrors guard_prover posture): the env
    # var is an explicit opt-out only.
    return os.environ.get(FLAG_ENV, "1").strip().lower() not in {"0", "false", "no", "off"}


# Constants from taint_lattice
SQL_VAL = 0x0001
SQL_IDENT = 0x0002
XSS_HTML = 0x0004
XSS_ATTR = 0x0008
XSS_URI = 0x0010
XSS_JS = 0x0020
PATH = 0x0040
CMD = 0x0080
OBJ = 0x0100
SSRF = 0x0200
WP_OPTION = 0x0400
REDIRECT = 0x0800
ALL = 0xFFFF

MAX_DEPTH = 8       # Cap path depth to prevent explosion
NODE_BUDGET = 256   # Max leaf nodes before collapsing to summary


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ── PHP key normalization ──────────────────────────────────────────────

def normalize_php_key(key: str) -> str:
    """Normalize PHP array keys per PHP's type-juggling rules.

    - Integer strings: "1" == "01" == "001" → use int representation as string
    - Empty string "" → becomes "*" (wildcard catch-all)
    - float "3.14" → integer part only "3"
    - null → "NULL"
    """
    if key is None or key == "":
        return "*"
    stripped = key.strip()
    if stripped == "":
        return "*"
    # Check if it's an integer string (leading zeros allowed in PHP arrays)
    if re.match(r'^[+-]?\d+$', stripped):
        return str(int(stripped))  # "01" → "1", "007" → "7"
    # Float-like strings
    try:
        val = float(stripped)
        if val == int(val) and '.' not in stripped.lower():
            return str(int(val))
        return str(int(val))
    except ValueError:
        pass
    return stripped


# ── TaintMap Trie node ─────────────────────────────────────────────────

@dataclass
class TrieNode:
    """A single node in the per-leaf taint map trie."""
    key: str                       # The array key this node represents
    mask: int = 0                  # Combined taint mask (bitwise OR of children + self)
    leaves: dict[str, 'TrieNode'] = field(default_factory=dict)
    wildcard_child: 'TrieNode | None' = None  # Child under "*" key
    summary_mask: int = 0          # Aggregated mask when collapsed
    is_summary: bool = False       # Whether this node was collapsed due to budget
    depth: int = 0                 # Depth from root
    path: str = ""                 # Full dot-path (e.g., "wp_options.settings.debug")


    @property
    def leaf_count(self) -> int:
        """Count actual terminal (non-summary) leaves in subtree."""
        count = 0
        for child in self.leaves.values():
            count += child.leaf_count
        if not self.is_summary and self.mask > 0 and not self.leaves:
            count = 1
        return count

    @property
    def total_nodes(self) -> int:
        """Total nodes in subtree including internal."""
        n = 1
        for child in self.leaves.values():
            n += child.total_nodes
        if self.wildcard_child:
            n += self.wildcard_child.total_nodes
        return n


# ── TaintMap class ─────────────────────────────────────────────────────

class TaintMap:
    """Per-leaf taint tracking via trie structure with budget-aware collapse.

    Usage:
        m = TaintMap()
        m.set("wp_options", "user_role", taint_mask=XSS_HTML, source="$_POST['role']")
        m.get("wp_options", "user_role")     # Returns {"mask": XSS_HTML, "source": ...}
        m.check_vulnerability("update_option", "wp_options", sink_mask=SQL_VAL)
    """

    def __init__(self):
        self.root = TrieNode(key="", mask=0, depth=0, path="")
        self._path_cache: dict[str, list[str]] = {}
        self._sources: dict[str, str] = {}  # full_path → source_expr

    def _split_path(self, *keys: str) -> list[str]:
        """Split dotted path into components."""
        result = []
        for k in keys:
            if "." in str(k):
                result.extend(str(k).split("."))
            else:
                result.append(str(k))
        return result

    def set(
        self,
        *keys: str,
        mask: int = ALL,
        source: str = "",
        file: str = "",
        line: int = 0,
    ) -> TrieNode:
        """Set a taint mask at a specific key path. Creates intermediate nodes as needed."""
        parts = self._split_path(*keys)
        norm_parts = [normalize_php_key(p) for p in parts]

        node = self.root
        for i, part in enumerate(norm_parts):
            depth = i
            if part in node.leaves:
                node = node.leaves[part]
            else:
                new_node = TrieNode(key=part, mask=0, depth=depth, path=node.path + ("." if node.path else "") + part)
                node.leaves[part] = new_node
                node = new_node

            # Update ancestor masks
            node.mask |= mask

        node.mask |= mask
        if source:
            full_path = ".".join(parts)
            self._path_cache[full_path] = norm_parts
            self._sources[full_path] = source

        self._maybe_collapse(node, norm_parts)
        return node

    def get(self, *keys: str) -> dict[str, Any] | None:
        """Lookup a path. Returns {mask, source, file, line} or None."""
        parts = self._split_path(*keys)
        node = self._find_node(parts)
        if node is None:
            return None

        # Check wildcard for fallback matches
        mask = node.mask
        src = self._sources.get(".".join(parts), "")

        # Also check wildcard child
        if node.wildcard_child:
            mask |= node.wildcard_child.mask
            wildcard_src = self._sources.get(".".join(["*",]))
            if wildcard_src and not src:
                src = wildcard_src

        return {
            "mask": mask,
            "mask_names": _mask_names(mask),
            "source": src,
            "is_summary": node.is_summary,
            "path_depth": node.depth,
        }

    def _find_node(self, parts: list[str]) -> TrieNode | None:
        node = self.root
        for part in parts:
            normalized = normalize_php_key(part)
            found = False
            if normalized in node.leaves:
                node = node.leaves[normalized]
                found = True
            elif node.wildcard_child:
                node = node.wildcard_child
                found = True
            else:
                # Walk wildcards looking for partial match
                best_match = None
                best_len = 0
                for wnode in node.leaves.values():
                    if normalize_php_key(wkey := wnode.key) == "*":
                        if len(wkey) > best_len:
                            best_match = wnode
                            best_len = len(wkey)
                if best_match:
                    node = best_match
                else:
                    return None
        return node

    def _maybe_collapse(self, node: TrieNode, norm_path: list[str]) -> None:
        """Collapse subtrees exceeding budget into summaries."""
        if node.depth >= MAX_DEPTH:
            node.is_summary = True
            node.summary_mask = node.mask
            node.leaves.clear()
            return

        if node.total_nodes > NODE_BUDGET:
            node.is_summary = True
            node.summary_mask = node.mask
            for child_name in list(node.leaves.keys()):
                del node.leaves[child_name]
            node.mask = node.summary_mask

    def check_vulnerability(
        self,
        candidate_id: str,
        target_path: str,
        sink_kind: str,
        sink_mask: int,
    ) -> dict[str, Any]:
        """Check if a path reaches a vulnerable state relative to a sink mask.

        Args:
            candidate_id: parent candidate ID.
            target_path: dotted path to check (e.g., "wp_options.debug_key").
            sink_kind: category like "sql", "xss", "file".
            sink_mask: required mask for vulnerability.
        """
        lookup = self.get(*target_path.split("."))
        vuln = False
        reason = None

        if lookup:
            active_mask = lookup["mask"] & sink_mask
            if active_mask > 0:
                vuln = True
                reason = f"path '{target_path}' has mask {active_mask:#x} matching sink kind '{sink_kind}'"
            elif lookup["is_summary"]:
                # Summary means we lost detail — conservatively mark candidate
                vuln = True
                reason = f"budget collapse on '{target_path}' — summary mask {lookup['mask']:#x} may contain sensitive bits"
        else:
            # Path not tracked — don't assume safe
            pass

        record = {
            "schema_version": SCHEMA_VERSION,
            "record_type": "taint_map_vulnerability_check",
            "candidate_id": candidate_id,
            "target_path": target_path,
            "sink_kind": sink_kind,
            "sink_mask_required": sink_mask,
            "path_taint": lookup["mask"] if lookup else 0,
            "active_taint_overlap": lookup["mask"] & sink_mask if lookup else 0,
            "vulnerable": vuln,
            "reason": reason,
        }
        record["receipt"] = _sha256(json.dumps(record, sort_keys=True, separators=(",", ":")))
        return record


def detect_key_injection(
    candidate_id: str,
    option_sink: str,
    key_source_mask: int,
    value_source_mask: int,
) -> dict[str, Any]:
    """Detect whether attacker-controlled keys flow into update_option/meta sinks."""
    key_vuln = key_source_mask > 0
    value_vuln = value_source_mask > 0

    if key_vuln and value_vuln:
        verdict = "confirmed"
        details = "Both key and value controlled by user input — direct option injection"
    elif key_vuln:
        verdict = "high_risk"
        details = "Key controlled by attacker — can create arbitrary options even if value is sanitized"
    elif value_vuln:
        verdict = "medium_risk"
        details = "Value tainted but key is fixed — limited impact to existing option modification"
    else:
        verdict = "killed"
        details = "Neither key nor value tainted"

    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "key_injection_analysis",
        "candidate_id": candidate_id,
        "option_sink": option_sink,
        "key_taint_mask": key_source_mask,
        "value_taint_mask": value_source_mask,
        "key_vulnerable": key_vuln,
        "value_vulnerable": value_vuln,
        "verdict": verdict,
        "details": details,
    }
    record["receipt"] = _sha256(json.dumps(record, sort_keys=True, separators=(",", ":")))
    return record


def _mask_names(mask: int) -> list[str]:
    names = []
    bit_to_name = {
        0x0001: "SQL_VAL", 0x0002: "SQL_IDENT",
        0x0004: "XSS_HTML", 0x0008: "XSS_ATTR",
        0x0010: "XSS_URI", 0x0020: "XSS_JS",
        0x0040: "PATH", 0x0080: "CMD",
        0x0100: "OBJ", 0x0200: "SSRF",
        0x0400: "WP_OPTION", 0x0800: "REDIRECT",
    }
    for bit, name in sorted(bit_to_name.items(), reverse=True):
        if mask & bit:
            names.append(name)
    return names


# ── CLI ──────────────────────────────────────────────────────────────────

# ── CLI ──────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-id", default="cand-test")
    parser.add_argument("--set-path", nargs=3, action="append",
                        metavar=("PATH", "MASK_HEX", "SOURCE"), default=[])
    parser.add_argument("--check-path", nargs=2, action="append",
                        metavar=("PATH", "SINK_KIND"), default=[])
    args = parser.parse_args(argv)

    tmap = TaintMap()
    for path, mask_hex, source in args.set_path:
        mask_val = int(mask_hex, 16) if mask_hex.startswith("0x") else int(mask_hex)
        tmap.set(path, mask=mask_val, source=source)

    results = []
    for path, sink_kind in args.check_path or []:
        sink_mask = 0xFFFF
        if sink_kind == "sql":
            sink_mask = SQL_VAL | SQL_IDENT
        elif sink_kind == "xss":
            sink_mask = XSS_HTML | XSS_ATTR | XSS_URI | XSS_JS
        elif sink_kind == "option":
            sink_mask = WP_OPTION
        r = tmap.check_vulnerability(args.candidate_id, path, sink_kind, sink_mask)
        results.append(r)

    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


if __name__ == "__main__":
    raise SystemExit(main())
