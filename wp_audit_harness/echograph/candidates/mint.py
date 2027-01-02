"""Nonce-minting exposure for the echograph candidates package.

Verbatim extraction from candidates/_core.py (S5): registration
indexing, mint-site classification (functions, closures, factories,
templates), core nonce actions, and _nonce_exposure pricing. A
nonce only minted behind high capabilities is not subscriber-
reachable; frontend/core minted nonces are. References into
guards/proofs/filters/textutil are direct; registration helpers
still in _core are late-bound. No behaviour change.
"""
from __future__ import annotations

import re

from .filters import (
    _class_ancestors, _normalize_callback_ref, _patterns_can_match,
    _tag_pattern,
)
from .guards import _capability_detail, guards_before
from .proofs import (
    _FRONTEND_HOOKS, _LOW_CAPS_157, _MENU_CALLBACK_INDEX,
    _MENU_CAP_INDEX,
)
from .textutil import (
    _split_top, line_of, match_delim, parse_callback, split_args,
    string_literal,
)


def _reg_enclosing(functions, file, offset):
    from .registration import _reg_enclosing as _f
    return _f(functions, file, offset)


def _reg_gates_at_site(*args, **kwargs):
    from .registration import _reg_gates_at_site as _f
    return _f(*args, **kwargs)


def _reg_call_sites(fn, functions, texts):
    from .registration import _reg_call_sites as _f
    return _f(fn, functions, texts)


# ----------------------------------------------------------------
# Nonce minting exposure
# ----------------------------------------------------------------

def _registration_index(texts, functions, hierarchy=None,
                        property_classes=None):
    """Function id -> registrations that can invoke it, plus
    closure registration spans for inline minting."""
    by_function = {}
    closures = []

    def record(ref, registration, path, offset):
        enclosing = _reg_enclosing(functions, path, offset)
        ref = _normalize_callback_ref(
            ref, enclosing.get("class") if enclosing else None,
            hierarchy, property_classes)
        registration = dict(registration)
        registration["file"] = path
        registration["offset"] = offset
        registration["registering_function"] = enclosing
        if ref.get("closure_body") is not None:
            registration["closure_body"] = ref["closure_body"]
            closures.append(registration)
            return
        name = ref.get("name")
        if not name:
            return
        for fn in functions.get(name) or []:
            hint = ref.get("class_hint")
            if hint:
                allowed = {hint} | set(
                    _class_ancestors(hierarchy, hint))
                if fn.get("class") not in allowed:
                    continue
            elif fn.get("class") is not None:
                continue
            by_function.setdefault(id(fn), []).append(
                registration)

    for path, text in texts.items():
        for match in re.finditer(
                r"\b(add_action|add_filter|add_shortcode)\s*\(",
                text):
            paren = match.end() - 1
            end = match_delim(text, paren, "(", ")")
            if end == -1:
                continue
            args = split_args(text[paren + 1:end - 1])
            if len(args) < 2:
                continue
            hook = string_literal(args[0])
            record(parse_callback(args[1]), {
                "kind": "shortcode" if match.group(1) ==
                "add_shortcode" else "hook",
                "hook": hook,
            }, path, match.start())
        for fn_name, cap_index in _MENU_CAP_INDEX.items():
            for match in re.finditer(
                    r"\b" + fn_name + r"\s*\(", text):
                paren = match.end() - 1
                end = match_delim(text, paren, "(", ")")
                if end == -1:
                    continue
                args = split_args(text[paren + 1:end - 1])
                callback_index = _MENU_CALLBACK_INDEX[fn_name]
                if len(args) <= callback_index:
                    continue
                record(parse_callback(args[callback_index]), {
                    "kind": "menu",
                    "hook": fn_name,
                    "cap": string_literal(args[cap_index])
                    if len(args) > cap_index else None,
                    "cap_expr": args[cap_index]
                    if len(args) > cap_index else None,
                }, path, match.start())
    return {"by_function": by_function, "closures": closures}


def _site_above_low_caps(path, offset, texts, functions,
                         symbols, registry, hierarchy):
    text = texts[path]
    enclosing = _reg_enclosing(functions, path, offset)
    if enclosing:
        body_offset = offset - enclosing["body_offset"]
        guards = guards_before(
            enclosing["body"], body_offset, symbols, functions,
            enclosing.get("class"), registry, hierarchy)
        caps = [guard["detail"] for guard in guards
                if guard["kind"] == "capability" and
                guard["dominates"] and
                guard["detail"] not in _LOW_CAPS_157 and
                not guard["detail"].startswith("dynamic:")]
        if caps:
            return caps
        gates = _reg_gates_at_site(
            enclosing["body"], body_offset, path,
            enclosing["body_offset"], text, texts, symbols,
            functions, enclosing.get("class"))
        return [guard["detail"] for guard in gates
                if guard["detail"] not in _LOW_CAPS_157]
    guards = _reg_gates_at_site(
        text, offset, path, 0, text, texts, symbols, functions,
        None)
    return [guard["detail"] for guard in guards
            if guard["detail"] not in _LOW_CAPS_157]


def _classify_registration(registration, texts, functions,
                           symbols, registry, hierarchy):
    if registration["kind"] == "menu":
        cap = registration.get("cap")
        if not cap and registration.get("cap_expr"):
            registering = registration.get("registering_function")
            resolved = _capability_detail(
                registration["cap_expr"], symbols, functions,
                registering.get("class") if registering else None)
            if resolved and not resolved.startswith("dynamic:"):
                cap = resolved
            else:
                # A menu page gated by an unresolved capability
                # expression is not proven exposed.
                return "unknown", []
        if cap and cap not in _LOW_CAPS_157:
            return "admin_only", [cap]
        return "exposed", []
    if registration["kind"] == "shortcode":
        return "exposed", []
    caps = _site_above_low_caps(
        registration["file"], registration["offset"], texts,
        functions, symbols, registry, hierarchy)
    if caps:
        return "admin_only", caps
    hook = registration.get("hook") or ""
    if hook in _FRONTEND_HOOKS or \
            hook.startswith("wp_ajax_") or \
            hook.startswith("admin_post_") or \
            hook.startswith("admin_") or \
            hook in ("admin_menu", "admin_init",
                     "admin_enqueue_scripts"):
        # Admin hooks still fire for subscribers (profile.php);
        # without a cap gate the nonce is obtainable.
        return "exposed", []
    return "unknown", []


def _classify_mint_function(fn, texts, functions, symbols,
                            registry, hierarchy, index,
                            depth=0, seen=None):
    seen = seen or set()
    if id(fn) in seen or depth > 2:
        return "unknown", []
    registrations = index["by_function"].get(id(fn)) or []
    if registrations:
        results = [_classify_registration(
            registration, texts, functions, symbols, registry,
            hierarchy) for registration in registrations]
        if all(result[0] == "admin_only" for result in results):
            caps = sorted({cap for _, found in results
                           for cap in found})
            return "admin_only", caps
        if any(result[0] == "exposed" for result in results):
            return "exposed", []
        return "unknown", []
    sites = _reg_call_sites(fn, functions, texts)
    if not sites:
        return "unknown", []
    results = []
    for site in sites:
        caps = _site_above_low_caps(
            site["file"], site["offset"], texts, functions,
            symbols, registry, hierarchy)
        if caps:
            results.append(("admin_only", caps))
            continue
        caller = site.get("enclosing")
        if caller:
            results.append(_classify_mint_function(
                caller, texts, functions, symbols, registry,
                hierarchy, index, depth + 1,
                seen | {id(fn)}))
        else:
            results.append(("unknown", []))
    if results and all(result[0] == "admin_only"
                       for result in results):
        caps = sorted({cap for _, found in results
                       for cap in found})
        return "admin_only", caps
    if any(result[0] == "exposed" for result in results):
        return "exposed", []
    return "unknown", []


def _combine_mint_results(results):
    if results and all(r[0] == "admin_only" for r in results):
        return "admin_only", sorted(
            {cap for _, caps in results for cap in caps})
    if any(r[0] == "exposed" for r in results):
        return "exposed", []
    return "unknown", []


def _classify_closure_hook_site(path, offset, texts, functions,
                                symbols, registry, hierarchy,
                                index):
    """Factory/mint site inside an add_action closure: classify
    by the custom hook's firing sites. Core hooks that fire for
    low actors are exposed; a custom hook with no firing site
    in the plugin stays unknown."""
    text = texts[path]
    for match in re.finditer(r"\b(add_action|add_filter)\s*\(",
                             text):
        paren = match.end() - 1
        end = match_delim(text, paren, "(", ")")
        if end == -1 or not (match.start() <= offset < end):
            continue
        args = split_args(text[paren + 1:end - 1])
        hook = string_literal(args[0]) if args else None
        if not hook:
            return "unknown", []
        if hook in _FRONTEND_HOOKS or \
                hook.startswith(("wp_ajax_", "admin_post_",
                                 "admin_")) or \
                hook in ("admin_menu", "admin_init",
                         "admin_enqueue_scripts"):
            return "exposed", []
        results = []
        for other_path, other_text in texts.items():
            for fire in re.finditer(
                    r"\bdo_action\s*\(\s*['\"]" +
                    re.escape(hook) + r"['\"]", other_text):
                closure = _classify_closure_hook_site(
                    other_path, fire.start(), texts, functions,
                    symbols, registry, hierarchy, index)
                if closure[0] != "unknown":
                    results.append(closure)
                    continue
                caps = _site_above_low_caps(
                    other_path, fire.start(), texts, functions,
                    symbols, registry, hierarchy)
                if caps:
                    results.append(("admin_only", caps))
                    continue
                caller = _reg_enclosing(
                    functions, other_path, fire.start())
                if caller:
                    results.append(_classify_mint_function(
                        caller, texts, functions, symbols,
                        registry, hierarchy, index))
                else:
                    results.append(_classify_closure_hook_site(
                        other_path, fire.start(), texts,
                        functions, symbols, registry, hierarchy,
                        index))
        return _combine_mint_results(results)
    return "unknown", []


def _classify_factory_sites(cls, texts, functions, symbols,
                            registry, hierarchy, index):
    """Call sites that instantiate cls, directly or through a
    createInstance factory, classified by their enclosing
    function. Empty when no site is found."""
    results = []
    patterns = [
        r"\b\\?" + re.escape(cls) +
        r"\s*::\s*createInstance\s*\(",
        r"\bnew\s+\\?" + re.escape(cls) + r"\s*\(",
    ]
    for path, text in texts.items():
        for pattern in patterns:
            for match in re.finditer(pattern, text):
                caps = _site_above_low_caps(
                    path, match.start(), texts, functions,
                    symbols, registry, hierarchy)
                if caps:
                    results.append(("admin_only", caps))
                    continue
                caller = _reg_enclosing(
                    functions, path, match.start())
                if caller:
                    results.append(_classify_mint_function(
                        caller, texts, functions, symbols,
                        registry, hierarchy, index))
                else:
                    results.append(_classify_closure_hook_site(
                        path, match.start(), texts, functions,
                        symbols, registry, hierarchy, index))
    return results


def _classify_template_mint(path, texts, functions, symbols,
                            registry, hierarchy, index):
    """File-scope mint in a template: classify by the functions
    that reference the template by name, e.g.
    loadPHPFile(getTemplate('installer-page.html.php')) in a
    page constructor reached through a factory from a menu
    callback."""
    basename = path.rsplit("/", 1)[-1]
    if "." not in basename:
        return "unknown", []
    results = []
    for other_path, text in texts.items():
        if other_path == path or basename not in text:
            continue
        for match in re.finditer(
                r"['\"][^'\"]*" + re.escape(basename) +
                r"['\"]", text):
            fn = _reg_enclosing(functions, other_path,
                                match.start())
            if not fn:
                continue
            caps = _site_above_low_caps(
                other_path, match.start(), texts, functions,
                symbols, registry, hierarchy)
            if caps:
                results.append(("admin_only", caps))
                continue
            if fn["name"] == "__construct" and fn.get("class"):
                factory = _classify_factory_sites(
                    fn["class"], texts, functions, symbols,
                    registry, hierarchy, index)
                if factory:
                    results.extend(factory)
                    continue
            results.append(_classify_mint_function(
                fn, texts, functions, symbols, registry,
                hierarchy, index))
    return _combine_mint_results(results)


def _call_args_at(text, offset, name):
    match = re.search(re.escape(name) + r"\s*\(",
                      text[offset:offset + 300])
    if not match:
        return None
    paren = offset + match.end() - 1
    end = match_delim(text, paren, "(", ")")
    if end == -1:
        return None
    return split_args(text[paren + 1:end - 1])


def _param_literal_domain(fn, param_index, texts, functions,
                          depth=0, seen=None):
    """Literal values a parameter can take across every found
    call site, following variable passthrough one caller up.
    None when any call site is unresolved: exclusion requires
    a complete domain."""
    if depth > 2:
        return None
    seen = seen or set()
    if id(fn) in seen:
        return None
    sites = _reg_call_sites(fn, functions, texts)
    if not sites:
        return None
    values = set()
    for site in sites:
        args = _call_args_at(texts[site["file"]],
                             site["offset"], fn["name"])
        if not args or len(args) <= param_index:
            return None
        arg = args[param_index].strip()
        literal = string_literal(arg)
        if literal is not None:
            values.add(literal)
            continue
        var = re.fullmatch(r"\$([A-Za-z_]\w*)", arg)
        caller = site.get("enclosing")
        if var and caller and var.group(1) in (
                caller.get("params") or []):
            sub = _param_literal_domain(
                caller,
                caller["params"].index(var.group(1)),
                texts, functions, depth + 1, seen | {id(fn)})
            if sub is None:
                return None
            values |= sub
            continue
        return None
    return values or None


def _mint_domain_excludes(action, mint_expr, enclosing,
                          texts, functions):
    """Dynamic mint 'prefix' . $param where $param's complete
    literal domain cannot produce this action, e.g.
    wp_create_nonce('wpgmza_' . $route) with $route ranging
    over registered route literals only."""
    if not enclosing:
        return False
    parts = _split_top((mint_expr or "").strip(), ".")
    if len(parts) != 2:
        return False
    prefix = string_literal(parts[0].strip())
    suffix = string_literal(parts[1].strip())
    if prefix is not None:
        var = re.fullmatch(r"\$([A-Za-z_]\w*)",
                           parts[1].strip())
        def make(value):
            return prefix + value
    elif suffix is not None:
        var = re.fullmatch(r"\$([A-Za-z_]\w*)",
                           parts[0].strip())

        def make(value):
            return value + suffix
    else:
        return False
    if not var or var.group(1) not in (
            enclosing.get("params") or []):
        return False
    domain = _param_literal_domain(
        enclosing,
        enclosing["params"].index(var.group(1)),
        texts, functions)
    if domain is None:
        return False
    if action.endswith("*"):
        return all(not make(value).startswith(action[:-1])
                   for value in domain)
    return all(make(value) != action for value in domain)


CORE_NONCE_ACTIONS = {
    "wp_rest", "log-out", "verify-theme-editor-email",
    "update-core", "upgrade-core", "delete-user",
    "remove-user", "promote-user", "delete-site",
    "archive-site", "unarchive-site", "spam-site",
    "unspam-site", "deactivate-site", "activate-site",
    "setup-network", "upgrade-network",
}
CORE_NONCE_PREFIXES = (
    "bulk-", "activate-plugin_", "deactivate-plugin_",
    "upgrade-plugin_", "delete-plugin_", "install-plugin_",
    "activate-theme_", "switch-theme_", "delete-theme_",
    "install-theme_", "edit-theme_", "edit-plugin_",
    "trash-post_", "untrash-post_", "delete-post_",
    "delete-page_", "delete-comment_", "approve-comment_",
    "spam-comment_", "unspam-comment_", "trash-comment_",
    "untrash-comment_",
)


def _is_core_nonce_action(action):
    return action in CORE_NONCE_ACTIONS or \
        action.startswith(CORE_NONCE_PREFIXES)


_NONCE_MINT_PATTERNS = [
    (r"\bwp_create_nonce\s*\(", 0, ""),
    (r"\bwp_nonce_field\s*\(", 0, ""),
    (r"\bwp_nonce_url\s*\(", 1, ""),
    # settings_fields($group) mints "{$group}-options".
    (r"\bsettings_fields\s*\(", 0, "-options"),
]
_MINT_SITE_CACHE: dict[int, tuple[dict, list]] = {}


def _mint_sites_by_file(texts):
    key = id(texts)
    holder = _MINT_SITE_CACHE.get(key)
    if holder is not None and holder[0] is texts:
        return holder[1]
    if len(_MINT_SITE_CACHE) >= 4:
        _MINT_SITE_CACHE.clear()
    out = []
    for path, text in texts.items():
        for pattern, arg_index, mint_suffix in _NONCE_MINT_PATTERNS:
            for match in re.finditer(pattern, text):
                paren = match.end() - 1
                end = match_delim(text, paren, "(", ")")
                if end == -1:
                    continue
                args = split_args(text[paren + 1:end - 1])
                if len(args) <= arg_index:
                    continue
                out.append((path, match.start(), args[arg_index],
                            mint_suffix))
    _MINT_SITE_CACHE[key] = (texts, out)
    return out


def _nonce_exposure(action, texts, functions, symbols,
                    registry, hierarchy, index):
    prefix = action[:-1] if action.endswith("*") else None
    if prefix is None and _is_core_nonce_action(action):
        # Core mints this action outside the plugin; a plugin
        # mint site behind admin caps does not make it
        # admin-only, and no plugin mint does not make it
        # unminted.
        return {"exposure": "unknown", "mint_caps": [],
                "mint_sites": []}
    if action == "-1":
        return {"exposure": "unknown", "mint_caps": [],
                "mint_sites": []}
    sites = []
    for path, offset, arg, mint_suffix in _mint_sites_by_file(texts):
        text = texts[path]
        minted = _tag_pattern(arg, symbols)
        if mint_suffix:
            minted = {
                "literal": minted["literal"] + mint_suffix
                if minted["literal"] else None,
                "prefix": minted["prefix"],
                "suffix": minted["suffix"] + mint_suffix,
                "dynamic": minted["dynamic"],
            }
        if prefix is not None:
            possible = bool(
                minted["literal"] and
                minted["literal"].startswith(prefix)) or \
                _patterns_can_match(
                    {"literal": None, "prefix": prefix,
                     "suffix": "", "dynamic": True},
                    minted)
        else:
            possible = minted["literal"] == action or \
                (minted["dynamic"] and
                 _patterns_can_match(
                     {"literal": action,
                      "prefix": action,
                      "suffix": action,
                      "dynamic": False}, minted))
        if not possible:
            continue
        enclosing = _reg_enclosing(functions, path, offset)
        if _mint_domain_excludes(
                action, arg, enclosing,
                texts, functions):
            continue
        if action.endswith("*") and \
                minted.get("prefix", "").startswith(
                    action[:-1]) and not _patterns_can_match(
                        {"literal": None,
                         "prefix": action[:-1],
                         "suffix": "", "dynamic": True},
                        minted):
            continue
        classification, caps = "unknown", []
        direct_caps = _site_above_low_caps(
            path, offset, texts, functions,
            symbols, registry, hierarchy)
        if direct_caps:
            classification, caps = "admin_only", direct_caps
        elif enclosing:
            classification, caps = \
                _classify_mint_function(
                    enclosing, texts, functions, symbols,
                    registry, hierarchy, index)
        else:
            classification, caps = \
                _classify_template_mint(
                    path, texts, functions, symbols,
                    registry, hierarchy, index)
            for registration in index["closures"]:
                if classification != "unknown":
                    break
                if registration["file"] == path and \
                        registration["offset"] <= offset:
                    classification, caps = \
                        _classify_registration(
                            registration, texts,
                            functions, symbols, registry,
                            hierarchy)
        sites.append({
            "site": "%s:%d" % (
                path, line_of(text, offset)),
            "function": enclosing["name"]
            if enclosing else None,
            "classification": classification,
            "caps": caps,
        })
    if sites and all(site["classification"] == "admin_only"
                     for site in sites):
        exposure = "admin_only"
    elif any(site["classification"] == "exposed"
             for site in sites):
        exposure = "exposed"
    elif not sites and (action in ("-1", "wp_rest") or
                        action.endswith("*")):
        exposure = "unknown"
    elif not sites and action.startswith("dynamic:"):
        exposure = "unknown"
    elif not sites:
        # Only a fixed, plugin-specific literal action can be
        # proven unminted. Prefix/dynamic actions (x_* from a
        # concatenation with request data), core default "-1",
        # and unresolved dynamic: actions may be minted outside
        # this plugin, so they stay unknown (still weak).
        if prefix is not None or action == "-1" or action.startswith("dynamic:"):
            exposure = "unknown"
        elif any(re.search(r"\$[A-Za-z_]\w*\s*=\s*['\"]" + re.escape(action) + r"['\"]", txt) for txt in texts.values()):
            # Resolved via property/variable indirection (e.g. $this->identifier):
            # mint may use same indirection, so literal scan cannot prove unminted.
            exposure = "unknown"
        else:
            exposure = "unminted"
    else:
        exposure = "unknown"
    caps = sorted({cap for site in sites for cap in site["caps"]})
    return {"exposure": exposure, "mint_caps": caps,
            "mint_sites": sites}
