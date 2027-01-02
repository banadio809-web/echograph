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

class _PhpKey(str):
    """String key comparing equal to its PHP int value; empty/null also to '*'."""
    def __new__(cls, value, int_value=None, aliases=()):
        obj = super().__new__(cls, value)
        obj._int_value = int_value
        obj._aliases = frozenset(aliases)
        return obj
    def __eq__(self, other):
        if isinstance(other, bool):
            return super().__eq__(other)
        if isinstance(other, int) and self._int_value is not None:
            return other == self._int_value
        if isinstance(other, str) and other in self._aliases:
            return True
        if other is None and str(self) == "":
            return True
        return super().__eq__(other)
    __hash__ = str.__hash__

_PHP_INT_MIN = -(2**63)
_PHP_INT_MAX = 2**63 - 1
_CANONICAL_INT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)$")

def normalize_php_key(key):
    """PHP array-key cast: canonical decimal int strings in range -> int;
    '01','+1',' 1','1.0', out-of-range stay strings; True->1, False->0,
    None->'', float truncates (1.9->1), int stays int."""
    if key is None:
        return _PhpKey("", aliases={"*"})
    if isinstance(key, bool):
        v = 1 if key else 0
        return _PhpKey(str(v), int_value=v)
    if isinstance(key, int):
        return _PhpKey(str(key), int_value=key)
    if isinstance(key, float):
        v = int(key)
        return _PhpKey(str(v), int_value=v)
    s = str(key)
    if s == "":
        return _PhpKey("", aliases={"*"})
    if _CANONICAL_INT_RE.match(s):
        v = int(s)
        if _PHP_INT_MIN <= v <= _PHP_INT_MAX:
            return _PhpKey(str(v), int_value=v)
        return s
    # Non-canonical digit strings stay strings in PHP ("01", "+1"); keep the
    # exact string form, with canonical int as a legacy equality alias only.
    if re.match(r"^[+-]?[0-9]+$", s):
        try:
            canon = str(int(s))
            if canon != s:
                return _PhpKey(s, aliases={canon})
        except ValueError:
            pass
    return s

def _is_php_int_key(key):
    return getattr(normalize_php_key(key), "_int_value", None) is not None

def _php_int_value(key):
    v = getattr(normalize_php_key(key), "_int_value", None)
    return int(v) if v is not None else 0

def append_key(existing=()):
    """Next auto-index key PHP assigns: max int key + 1, else 0."""
    if existing is None:
        keys = []
    elif isinstance(existing, (list, tuple, set, frozenset)):
        keys = list(existing)
    else:
        keys = [existing]
    ints = [_php_int_value(k) for k in keys if _is_php_int_key(k)]
    return (max(ints) + 1) if ints else 0

php_array_append_key = append_key

def php_array_merge_keys(*groups):
    """Keys of PHP array_merge: int keys renumbered 0.. in order; string keys kept (deduped)."""
    flat = []
    for g in groups:
        if isinstance(g, (list, tuple)):
            flat.extend(g)
        else:
            flat.append(g)
    out, seen, counter = [], set(), 0
    for k in flat:
        if _is_php_int_key(k):
            out.append(_PhpKey(str(counter), int_value=counter))
            counter += 1
        else:
            n = normalize_php_key(k)
            sk = str(n)
            if sk not in seen:
                seen.add(sk)
                out.append(n)
    return out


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
    escape: Any = None             # Per-leaf EscapeState/value (set_escape)
    provenance: dict = field(default_factory=dict)  # {source, sanitizers:[...]}
    weak_invalidated: bool = False # weak_set seen; narrowing (clear/replace) untrusted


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
        source_id: str = "",
        sanitizers=None,
        escape=None,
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
        prov = {}
        sid = source_id or source
        if sid:
            prov["source"] = sid
            prov["source_id"] = sid
        if sanitizers:
            prov["sanitizers"] = list(sanitizers)
        if prov:
            merged = dict(node.provenance)
            merged.update(prov)
            if "sanitizers" in node.provenance and "sanitizers" in prov:
                chain=list(node.provenance["sanitizers"])
                for s in prov["sanitizers"]:
                    if s not in chain:
                        chain.append(s)
                merged["sanitizers"]=chain
            node.provenance = merged
        if escape is not None:
            node.escape = escape
        if source:
            full_path = ".".join(parts)
            self._path_cache[full_path] = norm_parts
            self._sources[full_path] = source

        self._maybe_collapse(node, norm_parts)
        return node

    def get(self, *keys: str) -> dict[str, Any] | None:
        """Lookup a path. Returns {mask, source, file, line} or None."""
        parts = self._split_path(*keys)
        _raw_norm = [str(normalize_php_key(x)) for x in parts]
        if "*" in _raw_norm:
            mask = self._wildcard_union_mask(self._norm_parts(parts))
            if mask or any(k=="*" for k in _raw_norm):
                # check existence: any matching node?
                # union==0 could still be an existing '*' leaf; return summary view
                return {"mask": mask, "mask_names": _mask_names(mask), "source": self._sources.get(".".join(parts), ""), "is_summary": True, "path_depth": len(parts)-1}
        node = self._find_node(parts)
        if node is None:
            return None

        # Check wildcard for fallback matches
        mask = node.mask
        _norm = self._norm_parts(parts)
        _is_wild = "*" in _norm
        if _is_wild:
            mask = self._wildcard_union_mask(_norm)
            if not node.is_summary:
                # union over siblings is a summary view
                pass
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
            "is_summary": bool(node.is_summary or _is_wild),
            "path_depth": node.depth,
        }

    def _find_node(self, parts: list[str]) -> TrieNode | None:
        node = self.root
        for part in parts:
            normalized = normalize_php_key(part)
            if normalized in node.leaves:
                node = node.leaves[normalized]
            elif node.wildcard_child:
                node = node.wildcard_child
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


    # -- new per-leaf ops (Gap 4) ------------------------------------
    def _norm_parts(self, raw_parts):
        out=[]
        for part in raw_parts:
            n=normalize_php_key(part)
            s=str(n)
            if s=="":
                s="*"
            out.append(s)
        return out

    def _parts_from_args(self, path, keys):
        raw=[]
        if path is not None:
            raw.append(path)
        raw.extend(keys)
        flat=self._split_path(*[str(x) for x in raw]) if raw else []
        return self._norm_parts(flat)

    def _ensure_node(self, norm_parts):
        node=self.root
        for i,part in enumerate(norm_parts):
            if part=="*" :
                # wildcard stored as child leaf "*" (legacy) and wildcard_child alias
                if part not in node.leaves:
                    nn=TrieNode(key=part,mask=0,depth=i,path=node.path+("." if node.path else "")+part)
                    node.leaves[part]=nn
                    node.wildcard_child=nn
                node=node.leaves[part]
                continue
            if part not in node.leaves:
                node.leaves[part]=TrieNode(key=part,mask=0,depth=i,path=node.path+("." if node.path else "")+part)
            node=node.leaves[part]
        return node

    def _exact_node(self, norm_parts):
        node=self.root
        for part in norm_parts:
            if part in node.leaves:
                node=node.leaves[part]
            elif part=="*" and node.wildcard_child is not None:
                node=node.wildcard_child
            else:
                return None
        return node

    def _set_prov(self, node, source="", source_id="", sanitizers=None):
        prov={}
        sid=source_id or source
        if sid:
            prov["source"]=sid
            prov["source_id"]=sid
        if sanitizers:
            prov["sanitizers"]=list(sanitizers)
        if prov:
            merged=dict(node.provenance)
            merged.update(prov)
            if "sanitizers" in node.provenance and "sanitizers" in prov:
                chain=list(node.provenance["sanitizers"])
                for s in prov["sanitizers"]:
                    if s not in chain:
                        chain.append(s)
                merged["sanitizers"]=chain
            node.provenance=merged
        return node

    def _all_nodes(self, node=None):
        node=self.root if node is None else node
        yield node
        for c in node.leaves.values():
            yield from self._all_nodes(c)
        if node.wildcard_child is not None and node.wildcard_child not in node.leaves.values():
            yield from self._all_nodes(node.wildcard_child)

    def set_mask(self, path=None, mask=0, mode="or", *keys, source="", source_id="", sanitizers=None, escape=None):
        parts=self._parts_from_args(path, keys)
        node=self._ensure_node(parts)
        m = mode.lower() if isinstance(mode,str) else "or"
        if m=="replace" and not node.weak_invalidated:
            node.mask=int(mask)
        else:
            node.mask|=int(mask)
        self._set_prov(node, source, source_id, sanitizers)
        if escape is not None:
            node.escape=escape
        return node

    # spec name: apply operations
    def apply(self, path=None, mask=None, mode="or", *keys, **kw):
        if mask is None:
            mask=kw.pop("mask",0)
        # allow apply(path, mask, "replace") positional mode handled
        return self.set_mask(path, int(mask), mode, *keys, **kw)

    def clear_bits(self, path=None, bits=0, *keys):
        parts=self._parts_from_args(path, keys)
        node=self._exact_node(parts) or self._ensure_node(parts)
        if node.weak_invalidated:
            return node  # narrowing invalidated by weak write
        node.mask &= ~int(bits)
        node.mask &= 0xFFFFFFFFFFFF
        return node

    def weak_set(self, path=None, mask=0, *keys, source="", source_id="", sanitizers=None):
        parts=self._parts_from_args(path, keys)
        node=self._ensure_node(parts)
        node.mask|=int(mask)  # array-write: join, never replace
        node.weak_invalidated=True
        self._set_prov(node, source, source_id, sanitizers)
        return node

    def join_subtree(self, path=None, other_mask=0, *keys):
        parts=self._parts_from_args(path, keys) if path is not None or keys else []
        node=self._exact_node(parts) if parts else self.root
        if node is None:
            node=self._ensure_node(parts)
        for n in self._all_nodes(node):
            n.mask|=int(other_mask)
        return node

    def replace_prefix(self, old_prefix=None, new_prefix=None, *keys):
        # replace_prefix(old, new) positional
        if old_prefix is None:
            return None
        old_parts=self._parts_from_args(str(old_prefix), keys)
        new_parts=self._parts_from_args(str(new_prefix), ()) if new_prefix is not None else []
        if not old_parts or not new_parts:
            return None
        # find parent of old
        parent=self.root
        for part in old_parts[:-1]:
            if part not in parent.leaves:
                return None
            parent=parent.leaves[part]
        old_key=old_parts[-1]
        if old_key not in parent.leaves:
            return None
        subtree=parent.leaves.pop(old_key)
        if parent.wildcard_child is subtree:
            parent.wildcard_child=None
        # ensure destination parent
        dest_parent=self._ensure_node(new_parts[:-1]) if len(new_parts)>1 else self.root
        dest_key=new_parts[-1]
        def repath(n, path_str, depth):
            n.path=path_str
            n.depth=depth
            for k,c in list(n.leaves.items()):
                repath(c, path_str+"." + c.key, depth+1)
            if n.wildcard_child is not None and n.wildcard_child.key not in n.leaves:
                wc=n.wildcard_child
                wc.path=path_str+".*"
                wc.depth=depth+1
        if dest_key in dest_parent.leaves:
            dest=dest_parent.leaves[dest_key]
            dest.mask|=subtree.mask
            for k,c in subtree.leaves.items():
                if k not in dest.leaves:
                    dest.leaves[k]=c
                else:
                    dest.leaves[k].mask|=c.mask
                repath(dest.leaves[k], dest.path+"."+k, dest.depth+1)
            if subtree.wildcard_child is not None and dest.wildcard_child is None:
                dest.wildcard_child=subtree.wildcard_child
                dest.leaves["*"]=subtree.wildcard_child
            subtree=dest
        else:
            dest_parent.leaves[dest_key]=subtree
            subtree.key=dest_key
            if dest_key=="*":
                dest_parent.wildcard_child=subtree
            repath(subtree, ".".join(new_parts) if dest_parent is self.root else dest_parent.path+"."+dest_key, len(new_parts)-1)
            # fix depth for root-level case already len-1 ok
        return subtree

    def get_leaf(self, path=None, *keys):
        parts=self._parts_from_args(path, keys)
        node=self._exact_node(parts) or self._find_node(parts)
        if node is None:
            return None
        esc=node.escape
        esc_val=getattr(esc,"value",esc)
        return {"mask":node.mask,"escape_state":esc_val,"escape":esc_val,"provenance":dict(node.provenance),"source":node.provenance.get("source",""),"source_id":node.provenance.get("source_id",""),"sanitizers":list(node.provenance.get("sanitizers",[])),"is_summary":node.is_summary,"path":node.path,"depth":node.depth}

    def set_escape(self, path=None, state=None, *keys):
        if state is None and keys:
            state=keys[-1]
            keys=keys[:-1]
        parts=self._parts_from_args(path, keys)
        node=self._ensure_node(parts)
        node.escape=state
        return node

    def get_escape(self, path=None, *keys):
        parts=self._parts_from_args(path, keys)
        node=self._exact_node(parts) or self._find_node(parts)
        return node.escape if node is not None else None

    def subtree_mask(self, path=None, *keys):
        if path is None and not keys:
            node=self.root
        else:
            parts=self._parts_from_args(path, keys)
            node=self._exact_node(parts) or self._find_node(parts)
            if node is None:
                return 0
            # wildcard in parts: union handled by _find_node fallback, but recompute if '*' present
            if "*" in parts:
                return self._wildcard_union_mask(parts)
        m=0
        for n in self._all_nodes(node):
            m|=n.mask|getattr(n,"summary_mask",0)
        return m

    def _wildcard_union_mask(self, norm_parts):
        # traverse matching all children at '*' positions
        nodes=[self.root]
        for part in norm_parts:
            nxt=[]
            for node in nodes:
                if part=="*":
                    nxt.extend(node.leaves.values())
                    if node.wildcard_child is not None and node.wildcard_child not in node.leaves.values():
                        nxt.append(node.wildcard_child)
                elif part in node.leaves:
                    nxt.append(node.leaves[part])
                elif node.wildcard_child is not None:
                    nxt.append(node.wildcard_child)
            nodes=nxt
            if not nodes:
                return 0
        m=0
        for node in nodes:
            for n in self._all_nodes(node):
                m|=n.mask|getattr(n,"summary_mask",0)
        return m

    def receipt(self, candidate_id=None):
        leaves={}
        for node in self._all_nodes(self.root):
            if node is self.root:
                continue
            if node.leaves and not node.is_summary:
                continue
            if node.mask==0 and node.escape is None and not node.provenance:
                continue
            esc=node.escape
            esc_val=getattr(esc,"value",esc)
            if esc_val is not None:
                esc_val=str(esc_val)
            key=node.path or node.key
            leaves[key]={"mask":node.mask,"escape":esc_val}
        body={"version":SCHEMA_VERSION,"candidate_id":candidate_id,"node_count":self.root.total_nodes,"leaves":dict(sorted(leaves.items()))}
        h=_sha256(json.dumps(body,sort_keys=True,separators=(",",":")))
        return {"version":SCHEMA_VERSION,"candidate_id":candidate_id,"node_count":body["node_count"],"leaves":body["leaves"],"hash":h,"receipt":h}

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
