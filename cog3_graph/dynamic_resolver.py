"""Gap 6: dynamic callable / include / OOP resolution (pure Python).

Fail-closed resolver over records already extracted by bridge/fallback.

Enhanced with points-to set tracking for dynamic callable resolution
(Plan 01: points-to/type inference resolver for dynamic callables).
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Dict, List

def _s(v): return str(v) if v is not None else ""
def _fq(v): return _s(v).lstrip("\\")

def _norm_symbols(symbols):
    out = []
    if isinstance(symbols, dict):
        for k, v in symbols.items():
            d = dict(v) if isinstance(v, dict) else {"type": _s(v)}
            d.setdefault("fqname", _fq(k))
            out.append(d)
        return [d for d in out if d.get("fqname")]
    for s in symbols or []:
        if isinstance(s, dict):
            d = {"fqname": _fq(s.get("fqname") or s.get("name") or s.get("fq") or ""),
                 "type": _s(s.get("type"))}
            if s.get("file"):
                d["file"] = s["file"]
            if s.get("path"):
                d["path"] = s["path"]
            out.append(d)
        elif isinstance(s, str):
            out.append({"fqname": _fq(s), "type": ""})
    return [s for s in out if s["fqname"]]

def _resolve_rhs(rhs: str, var_map: Dict[str, str]) -> str | None:
    """Resolve a rhs string through the var_map, following assignment chains.

    Given a right-hand side like '$a' or 'update_option' or '$b', this function
    resolves it to its ultimate string value by following the assignment chain.

    e.g., if var_map = {'a': 'update_option', 'b': 'a'}, then '$b' resolves to 'update_option'.
    """
    rhs = rhs.strip()
    # If it's already a bare string (not starting with $), return as-is
    if not rhs.startswith("$"):
        return rhs

    # It's a variable reference like $var
    var_name = rhs[1:]  # strip the $

    # Follow the chain: $var -> var_map[$var] -> var_map[var_map[$var]] -> ... until we get a non-$ value
    visited = set()
    current = var_name
    while current in var_map:
        if current in visited:
            # Circular reference - stop
            break
        visited.add(current)
        next_val = var_map[current]
        # If the resolved value is another variable reference, continue chasing
        if _s(next_val).startswith("$"):
            current = _s(next_val)[1:]  # strip the $
        else:
            # We've reached a bare string value
            return _s(next_val)

    # If we exited the loop without finding a bare string, return None
    return None

_STR_RE = r"'(?:\\.|[^'\\])*'"
_STR_RE2 = r'"(?:\\.|[^"\\])*"'


def _unq(tok):
    tok = tok.strip()
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in "'\"":
        body = tok[1:-1]
        if tok[0] == "'":
            return body.replace("\\'", "'").replace("\\\\", "\\")
        return body.replace('\\"', '"').replace("\\\\", "\\")
    return tok


def parse_callable_expr(expr, current_class=None, namespace=""):
    """Original parse_callable_expr - unchanged for backward compatibility."""
    e = _s(expr).strip().rstrip(";")
    if not e:
        return None
    if re.fullmatch(f"(?:{_STR_RE}|{_STR_RE2})", e, re.S):
        return _unq(e).lstrip("\\")
    inner = None
    m = re.fullmatch(r"\[(.*)\]", e, re.S)
    if m:
        inner = m.group(1)
    else:
        m = re.fullmatch(r"array\s*\((.*)\)", e, re.S | re.I)
        if m:
            inner = m.group(1)
    if inner is not None:
        parts = _split_top(inner)
        if len(parts) >= 2:
            first, second = parts[0].strip(), parts[1].strip()
            if not re.fullmatch(f"(?:{_STR_RE}|{_STR_RE2})", second, re.S):
                return None
            meth = _unq(second)
            if first == "$this":
                return f"{_fq(current_class)}::{meth}" if current_class else None
            if re.fullmatch(f"(?:{_STR_RE}|{_STR_RE2})", first, re.S):
                return f"{_unq(first).lstrip(chr(92))}::{meth}"
            mm = re.match(r"^([\\A-Za-z_][\\w]*)(?:::class)?\s*$", first)
            if mm:
                cls = mm.group(1).lstrip("\\")
                if cls.lower() in ("self", "static") and current_class:
                    cls = _fq(current_class)
                elif cls.lower() == "parent":
                    return None
                return f"{cls}::{meth}"
            return None
    return None

def _split_top(text):
    """Split a top-level expression by commas, respecting quotes and brackets."""
    parts = []
    depth = 0
    q = ""
    cur = ""
    i = 0
    text = _s(text)
    while i < len(text):
        ch = text[i]
        if q:
            cur += ch
            if ch == "\\" and i + 1 < len(text):
                cur += text[i + 1]
                i += 2
                continue
            if ch == q:
                q = ""
        elif ch in "'\"":
            q = ch
            cur += ch
        elif ch in "([{":
            depth += 1
            cur += ch
        elif ch in ")]}":
            depth -= 1
            cur += ch
        elif ch == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
        i += 1
    if cur.strip():
        parts.append(cur.strip())
    return parts

def _first_class_callable(rhs, current_class=None):
    rhs = _s(rhs).strip()
    m1 = re.match(r"^([\\A-Za-z_][\w\\]*)\s*\(\s*\.\.\.\s*\)\s*$", rhs)
    m2 = re.match(r"^\$this->([A-Za-z_]\w*)\s*\(\s*\.\.\.\s*\)\s*$", rhs)
    m3 = re.match(r"^([\\A-Za-z_][\w\\]*)::([A-Za-z_]\w*)\s*\(\s*\.\.\.\s*\)\s*$", rhs)
    if m1:
        return m1.group(1).lstrip("\\")
    if m2 and current_class:
        return f"{_fq(current_class)}::{m2.group(1)}"
    if m3:
        return f"{m3.group(1).lstrip(chr(92))}::{m3.group(2)}"
    return None


def _canonical_assignment_value(value, current_class=None):
    value = _s(value).strip().rstrip(";")
    if not value:
        return None
    parsed = parse_callable_expr(value, current_class=current_class)
    if parsed is not None:
        return parsed
    first_class = _first_class_callable(value, current_class)
    if first_class is not None:
        return first_class
    # Keep the staged resolver's support for bare function names without
    # treating arbitrary expressions (for example, `new Class()`) as callables.
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\\]*", value.lstrip(chr(92))):
        return value
    return None


def _resolve_assignment_value(rhs, var_map, current_class=None):
    resolved = _resolve_rhs(rhs, var_map)
    if resolved is not None and _s(rhs).strip().startswith("$"):
        # var_map already contains canonical values; do not parse them twice.
        return _s(resolved)
    if resolved is not None:
        return _canonical_assignment_value(resolved, current_class)
    return _canonical_assignment_value(rhs, current_class)


def parse_callable_assignments(text, current_class=None):
    """Parse PHP-style callable assignments and build points-to information.

    Enhanced for Plan 01: points-to/type inference resolver for dynamic callables.

    Returns a dict with:
    - "by_var": varname -> resolved string value (or fqname like "Class::method")
    - "ordered": list of {var, rhs, line, fqname} entries
    - "points_to": varname -> JSON-serializable list of possible resolved values
    """
    text = text or ""

    # First pass: collect all assignments and build a var->rhs mapping.
    assignments = {}
    assign_lines = {}
    for mm in _ASSIGN_RE.finditer(text):
        var, rhs = mm.group(1), mm.group(2).strip()
        line = text[:mm.start()].count("\n") + 1
        assignments[var] = rhs
        assign_lines[var] = line

    # Second pass: follow assignment chains until the mapping is stable.
    var_map = {}
    changed = True
    while changed:
        changed = False
        for var in list(assignments.keys()):
            rhs = assignments[var]
            resolved = _resolve_assignment_value(rhs, var_map, current_class)
            if resolved is not None and var_map.get(var) != resolved:
                var_map[var] = resolved
                changed = True

    # Third pass: build ordered records and JSON-serializable points-to lists.
    out = {"by_var": {}, "ordered": [], "points_to": {}}
    ordered = []
    for mm in _ASSIGN_RE.finditer(text):
        var, rhs = mm.group(1), mm.group(2).strip()
        line = text[:mm.start()].count("\n") + 1
        resolved = _resolve_assignment_value(rhs, var_map, current_class)

        pts = set()
        if resolved:
            pts.add(resolved)
            for other_var, other_resolved in var_map.items():
                if other_resolved == resolved and other_var != var:
                    pts.add(other_resolved)

        out["by_var"][var] = resolved
        ordered.append({"var": var, "rhs": rhs, "line": line, "fqname": resolved})
        out["points_to"][var] = sorted(pts)

    out["ordered"] = ordered
    return out


def callable_at(assignments, var, line):
    var = _s(var).lstrip("$")
    result = None
    items = assignments.get("ordered", []) if isinstance(assignments, dict) else []
    for rec in items:
        if rec.get("var") == var and int(rec.get("line") or 0) <= int(line or 0):
            result = rec.get("fqname")
    return result


def resolve_callable_value(expr, current_class=None):
    return parse_callable_expr(expr, current_class=current_class)

# Keep original _ASSIGN_RE for backward compatibility
_ASSIGN_RE = re.compile(r"\$([A-Za-z_]\w*)\s*=(?![=>])\s*([^;]+);")


# ---------------------------------------------------------------------------
# Class hierarchy and method dispatch
# ---------------------------------------------------------------------------


def class_hierarchy(symbols, inheritance):
    syms = _norm_symbols(symbols)
    classes = {}

    def ensure(c):
        c = _fq(c)
        if c and c not in classes:
            classes[c] = {
                "ancestors": [],
                "traits": [],
                "methods": {},
                "trait_origins": {},
                "interfaces": [],
                "extends": None,
            }
        return classes.get(c)

    own = {}
    for s in syms:
        fq = s["fqname"]
        if s.get("type") in ("class", "trait", "interface"):
            ensure(fq)
        if "::" in fq and s.get("type") == "method":
            cls, method = fq.rsplit("::", 1)
            ensure(cls)
            own.setdefault(cls, {})[method] = cls

    extends = []
    uses = []
    impls = []
    for e in list(inheritance or []):
        if not isinstance(e, dict):
            continue
        ch = _fq(e.get("child"))
        pa = _fq(e.get("parent"))
        k = _s(e.get("kind") or "extends").lower()
        if not ch or not pa:
            continue
        ensure(ch)
        ensure(pa)
        if k == "use":
            uses.append((ch, pa))
        elif k == "implements":
            impls.append((ch, pa))
        else:
            extends.append((ch, pa))

    parent_of = {}
    for ch, pa in sorted(extends):
        parent_of.setdefault(ch, pa)
    trait_of = {}
    iface_of = {}
    for ch, pa in sorted(uses):
        trait_of.setdefault(ch, []).append(pa)
    for ch, pa in sorted(impls):
        iface_of.setdefault(ch, []).append(pa)

    def ancestors_of(cls):
        out = []
        cur = cls
        vis = set()
        while cur in parent_of and cur not in vis:
            vis.add(cur)
            cur = parent_of[cur]
            if cur not in out:
                out.append(cur)
        return out

    def trait_closure(cls):
        out = []
        queue = []
        for c in [cls] + ancestors_of(cls):
            queue.extend(trait_of.get(c, []))
        vis = set()
        while queue:
            trait = queue.pop(0)
            if trait in vis:
                continue
            vis.add(trait)
            out.append(trait)
            queue.extend(trait_of.get(trait, []))
        return out

    for cls in list(classes):
        anc = ancestors_of(cls)
        traits = trait_closure(cls)
        methods = {}
        origins = {}
        for c in reversed(anc):
            for trait in trait_of.get(c, []):
                for method in own.get(trait, {}):
                    methods[method] = c
                    origins[method] = trait
            for method in own.get(c, {}):
                methods[method] = c
                origins.pop(method, None)
        for trait in trait_of.get(cls, []):
            for method in own.get(trait, {}):
                methods[method] = cls
                origins[method] = trait
        for method in own.get(cls, {}):
            methods[method] = cls
            origins.pop(method, None)
        classes[cls].update({
            "ancestors": anc,
            "traits": traits,
            "methods": dict(sorted(methods.items())),
            "trait_origins": origins,
            "interfaces": sorted(set(iface_of.get(cls, []))),
            "extends": parent_of.get(cls),
        })
    return dict(sorted(classes.items()))


@dataclass
class DispatchSet:
    status: str
    callees: List[str] = field(default_factory=list)
    reason: str = ""
    method: str = ""
    receiver: str = ""

    def to_dict(self):
        return {
            "status": self.status,
            "callees": list(self.callees),
            "reason": self.reason,
            "method": self.method,
            "receiver": self.receiver,
        }


def _all_methods(hier, symbols):
    idx = {}
    for s in _norm_symbols(symbols):
        fq = s["fqname"]
        if "::" in fq and s.get("type") == "method":
            idx.setdefault(fq.rsplit("::", 1)[1], []).append(fq)
    for cls, info in hier.items():
        for method in info.get("methods", {}):
            origin = info.get("trait_origins", {}).get(method)
            if origin:
                candidate = f"{origin}::{method}"
            else:
                candidate = f"{info['methods'][method]}::{method}"
            if candidate not in idx.get(method, []):
                idx.setdefault(method, []).append(candidate)
    return {key: sorted(set(value)) for key, value in idx.items()}


def _dispatch_on_class(method, cls, hier, method_index, receiver, via="class"):
    cls = _fq(cls)
    info = hier.get(cls)
    if info:
        if method in info.get("methods", {}):
            trait_origin = info.get("trait_origins", {}).get(method)
            declaring_class = info["methods"][method]
            if trait_origin:
                callee = f"{trait_origin}::{method}"
            else:
                callee = f"{declaring_class}::{method}"
            return DispatchSet("resolved", [callee], f"{via}_hierarchy", method, receiver)
        for ancestor in info.get("ancestors", []):
            ancestor_info = hier.get(ancestor)
            if ancestor_info and method in ancestor_info.get("methods", {}):
                trait_origin = ancestor_info.get("trait_origins", {}).get(method)
                if trait_origin:
                    callee = f"{trait_origin}::{method}"
                else:
                    callee = f"{ancestor_info['methods'][method]}::{method}"
                return DispatchSet("resolved", [callee], f"{via}_hierarchy", method, receiver)
    exact = f"{cls}::{method}"
    if exact in method_index.get(method, []):
        return DispatchSet("resolved", [exact], "exact_symbol", method, receiver)
    return DispatchSet(
        "unresolved", reason="method_not_on_class", method=method, receiver=receiver
    )


def dispatch_method(method, receiver, hier, method_index, late_static_class=None):
    method = _s(method).strip()
    if not method or method.startswith("$") or method.startswith("{"):
        return DispatchSet(
            "unresolved",
            reason="dynamic_method_name",
            method=method,
            receiver=_s(receiver),
        )
    receiver = _s(receiver).strip()
    low = receiver.lower()
    if low in ("parent::", "parent"):
        cls = _fq(late_static_class or "")
        if not cls:
            return DispatchSet(
                "unresolved", reason="parent_without_context", method=method, receiver=receiver
            )
        info = hier.get(cls)
        if not info or not info.get("ancestors"):
            return DispatchSet(
                "unresolved", reason="parent_not_found", method=method, receiver=receiver
            )
        return _dispatch_on_class(
            method, info["ancestors"][0], hier, method_index, receiver, via="parent"
        )
    if low in ("self::", "self", "static::", "static"):
        cls = _fq(late_static_class or "")
        if not cls:
            return DispatchSet(
                "unresolved", reason="self_without_context", method=method, receiver=receiver
            )
        return _dispatch_on_class(
            method, cls, hier, method_index, receiver, via="late_static"
        )
    if receiver == "$this":
        cls = _fq(late_static_class or "")
        if not cls:
            return DispatchSet(
                "unresolved", reason="this_without_context", method=method, receiver=receiver
            )
        return _dispatch_on_class(method, cls, hier, method_index, receiver, via="this")
    if receiver.startswith("$"):
        candidates = method_index.get(method, [])
        if len(candidates) == 1:
            return DispatchSet(
                "resolved", [candidates[0]], "unique_method_name", method, receiver
            )
        if candidates:
            return DispatchSet(
                "ambiguous", candidates[:10], "ambiguous_method_name", method, receiver
            )
        return DispatchSet(
            "unresolved", reason="method_not_found", method=method, receiver=receiver
        )
    return _dispatch_on_class(method, _fq(receiver), hier, method_index, receiver, via="class")


# ---------------------------------------------------------------------------
# Include and autoload resolution
# ---------------------------------------------------------------------------


def _is_abs(path):
    return bool(re.match(r"^(?:[A-Za-z]:/|/)", _s(path).replace("\\", "/")))


def _norm_posix(path):
    return posixpath.normpath(_s(path).replace("\\", "/"))


def _split_concat(expr):
    """Split a top-level concatenation by dots, respecting quotes/brackets."""
    parts = []
    depth = 0
    quote = ""
    current = ""
    text = _s(expr).strip().rstrip(";")
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            current += ch
            if ch == "\\" and i + 1 < len(text):
                current += text[i + 1]
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
            current += ch
        elif ch in "([{":
            depth += 1
            current += ch
        elif ch in ")]}":
            depth -= 1
            current += ch
        elif ch == "." and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += ch
        i += 1
    if current.strip():
        parts.append(current.strip())
    return parts


def evaluate_include(expr, env=None):
    env = env or {}
    constants = {_s(key): _s(value) for key, value in (env.get("constants") or {}).items()}
    plugin_root = _s(env.get("plugin_root") or "").replace("\\", "/").rstrip("/")
    current_dir = _s(
        env.get("__DIR__") or env.get("dir") or env.get("current_dir") or ""
    ).replace("\\", "/")
    raw = _s(expr).strip()
    value = ""
    used_const = False
    dynamic = False

    for part in _split_concat(raw):
        item = part.strip()
        if re.fullmatch(f"(?:{_STR_RE}|{_STR_RE2})", item, re.S):
            value += _unq(item)
        elif item == "__DIR__":
            if not current_dir:
                dynamic = True
                break
            value += current_dir
        elif item == "__FILE__":
            dynamic = True
            break
        elif re.fullmatch(r"[A-Za-z_]\w*", item):
            if item not in constants:
                dynamic = True
                break
            used_const = True
            constant_value = constants[item]
            if not value and plugin_root and not _is_abs(constant_value):
                value = plugin_root.rstrip("/") + "/" + constant_value.replace("\\", "/").lstrip("/")
            else:
                value += constant_value
        elif item.startswith("plugin_dir_path(") or item.startswith("plugin_dir_url("):
            if not plugin_root:
                dynamic = True
                break
            value += plugin_root
        elif "::" in item and not item.startswith("$"):
            cls, const = item.split("::", 1)
            key = f"{cls.strip().lstrip(chr(92))}::{const.strip()}"
            # Match class constants case-insensitively, as in the HEAD resolver.
            constant_key = next(
                (candidate for candidate in constants if candidate.lower() == key.lower()),
                None,
            )
            if not constant_key:
                dynamic = True
                break
            used_const = True
            value += constants[constant_key]
        else:
            dynamic = True
            break

    if dynamic:
        return {
            "status": "dynamic_unresolved",
            "target_path": None,
            "reason": "dynamic_include_expr",
            "raw": raw,
            "is_dynamic_unresolved": True,
        }

    norm = _norm_posix(value)
    if _is_abs(norm):
        if plugin_root:
            root = _norm_posix(plugin_root)
            if norm == root or norm.startswith(root.rstrip("/") + "/"):
                relative = posixpath.relpath(norm, root)
                if relative.startswith(".."):
                    return {
                        "status": "unsafe_or_out_of_root",
                        "target_path": None,
                        "reason": "include_escapes_root",
                        "raw": raw,
                        "is_dynamic_unresolved": True,
                    }
                return {
                    "status": "resolved_constant" if used_const else "resolved_plugin_relative",
                    "target_path": relative,
                    "reason": "constant_relative" if used_const else "plugin_relative",
                    "raw": raw,
                    "is_dynamic_unresolved": False,
                }
            if ".." in PurePosixPath(norm).parts or not (
                norm == root or norm.startswith(root + "/")
            ):
                return {
                    "status": "unsafe_or_out_of_root",
                    "target_path": None,
                    "reason": "include_outside_plugin_root",
                    "raw": raw,
                    "is_dynamic_unresolved": True,
                }
        if ".." in PurePosixPath(norm).parts:
            return {
                "status": "unsafe_or_out_of_root",
                "target_path": None,
                "reason": "include_escapes_root",
                "raw": raw,
                "is_dynamic_unresolved": True,
            }
        return {
            "status": "resolved_constant" if used_const else "resolved_plugin_relative",
            "target_path": norm,
            "reason": "ok",
            "raw": raw,
            "is_dynamic_unresolved": False,
        }

    relative = _norm_posix(norm.lstrip("/"))
    if relative == ".." or relative.startswith("../") or "/../" in ("/" + relative + "/"):
        return {
            "status": "unsafe_or_out_of_root",
            "target_path": None,
            "reason": "include_escapes_root",
            "raw": raw,
            "is_dynamic_unresolved": True,
        }
    if used_const:
        return {
            "status": "resolved_constant",
            "target_path": relative,
            "reason": "constant_relative",
            "raw": raw,
            "is_dynamic_unresolved": False,
        }
    return {
        "status": "resolved_plugin_relative",
        "target_path": relative,
        "reason": "plugin_relative",
        "raw": raw,
        "is_dynamic_unresolved": False,
    }


def build_autoload_map(composer_json_texts):
    psr4 = {}
    classmap = {}
    if isinstance(composer_json_texts, (str, bytes, dict)):
        texts = [composer_json_texts]
    elif composer_json_texts:
        texts = list(composer_json_texts)
    else:
        texts = []
    for text in texts:
        try:
            data = json.loads(text) if isinstance(text, (str, bytes)) else text
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        for section in ("autoload", "autoload-dev"):
            autoload = data.get(section) or {}
            if not isinstance(autoload, dict):
                continue
            psr4_section = autoload.get("psr-4") or {}
            if isinstance(psr4_section, dict):
                for prefix, directories in psr4_section.items():
                    directory = (
                        directories[0]
                        if isinstance(directories, list) and directories
                        else directories
                    )
                    psr4[_s(prefix).rstrip("\\") + "\\"] = _s(directory).replace("\\", "/")
            classmap_section = autoload.get("classmap") or {}
            if isinstance(classmap_section, dict):
                for key, value in classmap_section.items():
                    classmap[_fq(key)] = _s(value).replace("\\", "/")
            elif isinstance(classmap_section, list):
                for value in classmap_section:
                    classmap.setdefault(_s(value), _s(value))
    return {
        "psr4": dict(sorted(psr4.items())),
        "classmap": dict(sorted(classmap.items())),
        "prefix": dict(sorted(psr4.items())),
    }


def resolve_class_to_file(classname, autoload_map=None, symbols=None):
    cls = _fq(classname)
    autoload_map = autoload_map or {}
    classmap = autoload_map.get("classmap") or {}
    if cls in classmap:
        return classmap[cls]
    psr4 = autoload_map.get("psr4") or autoload_map.get("prefix") or {}
    best = None
    for prefix, directory in psr4.items():
        normalized_prefix = prefix if prefix.endswith("\\") else prefix + "\\"
        if cls.startswith(normalized_prefix) and (
            best is None or len(normalized_prefix) > len(best[0])
        ):
            best = (normalized_prefix, directory)
    if best:
        relative = cls[len(best[0]):].replace("\\", "/") + ".php"
        base = _s(best[1]).rstrip("/")
        return f"{base}/{relative}" if base else relative
    for symbol in _norm_symbols(symbols):
        if _fq(symbol["fqname"]) == cls and symbol.get("file"):
            return symbol["file"]
        if _fq(symbol["fqname"]) == cls and symbol.get("path"):
            return symbol["path"]
    return None


# ---------------------------------------------------------------------------
# Call-site resolution
# ---------------------------------------------------------------------------


def _caller_class(caller, hier):
    caller = _fq(caller)
    if "::" in caller:
        return caller.split("::", 1)[0]
    return caller if caller in hier else ""


def _result(record, result):
    call_id = (
        record.get("call_id")
        or record.get("id")
        or f"{record.get('file', '')}:{record.get('line', 0)}:"
        f"{record.get('raw_callee') or record.get('raw', '')}"
    )
    return {
        "call_id": call_id,
        "file": record.get("file") or record.get("path") or "",
        "line": int(record.get("line") or 0),
        "raw": record.get("raw_callee")
        or record.get("raw")
        or record.get("raw_expression")
        or "",
        "status": result.status,
        "callees": list(result.callees),
        "reason": result.reason,
    }


def _typed_var_class(var, text):
    if not text:
        return None
    var = var if var.startswith("$") else "$" + var
    found = None
    pattern = re.escape(var) + r"\s*=\s*new\s+([\\A-Za-z_][\w\\]*)"
    for match in re.finditer(pattern, text):
        found = match.group(1)
    return found.lstrip("\\") if found else None


def _invokable_for_var(var, text, hier):
    cls = _typed_var_class(var, text)
    if not cls:
        return None
    info = hier.get(cls)
    if info and "__invoke" in info.get("methods", {}):
        return f"{info['methods']['__invoke']}::__invoke"
    return None


def resolve_calls(records, symbols, inheritance, autoload=None):
    hier = class_hierarchy(symbols, inheritance)
    method_index = _all_methods(hier, symbols)
    symbol_fqnames = {symbol["fqname"] for symbol in _norm_symbols(symbols)}
    texts = {}
    recs = []
    if isinstance(records, dict):
        for file_label, extra in records.items():
            if isinstance(extra, dict):
                texts[file_label] = extra.get("source") or extra.get("code") or extra.get("text") or ""
                for call in extra.get("calls", []) or []:
                    call_copy = dict(call)
                    call_copy.setdefault("file", file_label)
                    recs.append(call_copy)
            elif isinstance(extra, list):
                recs.extend(extra)
    else:
        recs = list(records or [])
    for rec in recs:
        if isinstance(rec, dict):
            source = rec.get("source") or rec.get("code") or rec.get("text") or ""
            if source and rec.get("file"):
                texts.setdefault(rec["file"], source)

    assign_cache = {}

    def assigns_for(rec):
        explicit = rec.get("assignments") or []
        cls = _caller_class(rec.get("caller", ""), hier)
        if explicit:
            ordered = []
            for assignment in explicit:
                if isinstance(assignment, dict):
                    var = _s(assignment.get("target") or assignment.get("var") or "").lstrip("$")
                    rhs = _s(assignment.get("rhs") or assignment.get("value") or "")
                    ordered.append({
                        "var": var,
                        "rhs": rhs,
                        "line": int(assignment.get("line") or 0),
                        "fqname": _canonical_assignment_value(rhs, cls),
                    })
            return {"by_var": {}, "ordered": ordered}
        key = (rec.get("file") or "", rec.get("caller") or "", cls)
        if key not in assign_cache:
            text = texts.get(rec.get("file") or "", "")
            assign_cache[key] = (
                parse_callable_assignments(text, current_class=cls)
                if text
                else {"by_var": {}, "ordered": []}
            )
        return assign_cache[key]

    out = []

    def sortkey(rec):
        return (
            _s(rec.get("file")),
            int(rec.get("line") or 0),
            _s(rec.get("raw_callee") or rec.get("raw") or rec.get("caller")),
        )

    for rec in sorted([item for item in recs if isinstance(item, dict)], key=sortkey):
        raw = _s(rec.get("raw_callee") or rec.get("raw") or "")
        args = rec.get("arguments") or rec.get("args") or []
        if isinstance(args, (list, tuple)):
            args = [_s(arg) for arg in args]
        else:
            args = [_s(args)]
        caller = _fq(rec.get("caller") or rec.get("caller_fq") or "")
        cls = _caller_class(caller, hier) or _fq(rec.get("current_class") or rec.get("class") or "")
        callee = _fq(rec.get("callee") or "")
        function_name = raw.split("->")[-1].split("::")[-1].strip()
        is_call_user_func = function_name in (
            "call_user_func",
            "call_user_func_array",
            "forward_static_call",
            "forward_static_call_array",
        )
        if is_call_user_func:
            callback_expr = args[0] if args else ""
            fq = parse_callable_expr(callback_expr, current_class=cls)
            if fq is None and callback_expr.strip().startswith("$"):
                fq = callable_at(
                    assigns_for(rec), callback_expr.strip(), int(rec.get("line") or 0)
                )
            if fq:
                out.append(_result(rec, DispatchSet("resolved", [fq], "literal_callable", raw, raw)))
            else:
                out.append(_result(
                    rec,
                    DispatchSet(
                        "unresolved",
                        reason="dynamic_callable_unresolved",
                        method=raw,
                        receiver=raw,
                    ),
                ))
            continue

        if re.fullmatch(r"\$[A-Za-z_]\w*", raw):
            fq = callable_at(assigns_for(rec), raw, int(rec.get("line") or 0))
            if fq:
                out.append(_result(
                    rec, DispatchSet("resolved", [fq], "variable_function_assignment", raw, raw)
                ))
                continue
            invokable = _invokable_for_var(raw, texts.get(rec.get("file") or "", ""), hier)
            if invokable:
                out.append(_result(rec, DispatchSet("resolved", [invokable], "invokable_object", raw, raw)))
                continue
            out.append(_result(
                rec,
                DispatchSet(
                    "unresolved",
                    reason="variable_function_unresolved",
                    method=raw,
                    receiver=raw,
                ),
            ))
            continue

        match = re.match(r"^(.*?)(?:->|::)([A-Za-z_]\w*)$", raw)
        if "->" in raw or "::" in raw:
            if match:
                receiver, method = match.group(1), match.group(2)
                if receiver.lower() == "parent":
                    result = dispatch_method(
                        method, "parent::", hier, method_index, late_static_class=cls
                    )
                elif receiver in ("self", "static"):
                    result = dispatch_method(
                        method, receiver + "::", hier, method_index, late_static_class=cls
                    )
                elif receiver == "$this":
                    result = dispatch_method(
                        method, "$this", hier, method_index, late_static_class=cls
                    )
                elif receiver.startswith("$"):
                    typed_class = _typed_var_class(
                        receiver, texts.get(rec.get("file") or "", "")
                    )
                    if typed_class:
                        result = dispatch_method(
                            method, typed_class, hier, method_index, late_static_class=cls
                        )
                    else:
                        result = dispatch_method(
                            method, receiver, hier, method_index, late_static_class=cls
                        )
                else:
                    result = dispatch_method(
                        method, receiver, hier, method_index, late_static_class=cls
                    )
                out.append(_result(rec, result))
                continue
            out.append(_result(
                rec,
                DispatchSet(
                    "unresolved", reason="dynamic_method_name", method=raw, receiver=raw
                ),
            ))
            continue

        if callee:
            if "::" in callee:
                callee_class, callee_method = callee.rsplit("::", 1)
                result = dispatch_method(
                    callee_method, callee_class, hier, method_index, late_static_class=cls
                )
                if result.status == "resolved":
                    out.append(_result(rec, result))
                    continue
                if callee in symbol_fqnames:
                    out.append(_result(
                        rec, DispatchSet("resolved", [callee], "exact_symbol", raw, raw)
                    ))
                    continue
                if cls:
                    result = dispatch_method(
                        callee_method, "$this", hier, method_index, late_static_class=cls
                    )
                    if result.status == "resolved":
                        out.append(_result(rec, result))
                        continue
                out.append(_result(
                    rec, DispatchSet("resolved", [callee], "declared_callee", raw, raw)
                ))
                continue
            out.append(_result(
                rec, DispatchSet("resolved", [callee], "declared_callee", raw, raw)
            ))
            continue

        if raw and re.fullmatch(r"[\\A-Za-z_][\w\\]*", raw):
            out.append(_result(
                rec, DispatchSet("resolved", [_fq(raw)], "plain_function", raw, raw)
            ))
            continue
        out.append(_result(
            rec,
            DispatchSet(
                "unresolved", reason="unrecognized_call_shape", method=raw, receiver=raw
            ),
        ))
    return out


__all__ = [
    "class_hierarchy",
    "DispatchSet",
    "dispatch_method",
    "parse_callable_expr",
    "parse_callable_assignments",
    "callable_at",
    "resolve_callable_value",
    "evaluate_include",
    "build_autoload_map",
    "resolve_class_to_file",
    "resolve_calls",
]