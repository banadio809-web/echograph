"""Single class-registry: canonical classes and per-target spellings.

Before this module, alias tables lived in at least five places
(cog4 builtin ELIGIBILITY_ALIASES, cog5 _CLASS_ALIASES -- deleted in
item 2, harness _SCANNER_CATEGORY_TO_COG4, cog6 scope routing, and
this constants table) and diverged silently. This module is now the
one hand-owned home:

- canonical_class(raw)        -> scope spelling via COG2_TO_SCOPE_ALIASES
- cog4_class(raw)             -> Cog4 class_id spelling (upper-derived)
- cog5_class(raw)             -> Cog5 vuln_class spelling (same as Cog4)
- eligibility_aliases(raw)    -> frozenset of spellings a class may use

The scope spelling is derived from policies.constants (generated +
pinned aliases); the Cog4/Cog5 sets below are review-owned policy
judgements, pinned by tests/test_class_registry.py.
"""
from __future__ import annotations

from policies.constants import COG2_TO_SCOPE_ALIASES, cog2_to_scope_class

# Cog4 class_id -> accepted spellings (was builtin_scanner.
# ELIGIBILITY_ALIASES; kept identical, now sourced here).
ELIGIBILITY_ALIASES: dict[str, frozenset[str]] = {
    'sql_injection': frozenset({'sql_injection', 'sqli', 'sql'}),
    'xss': frozenset({'xss', 'stored_xss', 'reflected_xss', 'dom_xss'}),
    'local_file_inclusion': frozenset({'local_file_inclusion', 'lfi', 'path_traversal'}),
    'arbitrary_options_update': frozenset(
        {'arbitrary_options_update', 'arbitrary_option_update', 'options_update'}
    ),
    'arbitrary_file_upload': frozenset(
        {'arbitrary_file_upload', 'file_upload', 'upload'}
    ),
    'arbitrary_file_read': frozenset(
        {'arbitrary_file_read', 'arbitrary_php_file_read', 'file_read'}
    ),
    'arbitrary_file_deletion': frozenset(
        {'arbitrary_file_deletion', 'arbitrary_php_file_deletion', 'file_delete'}
    ),
    'auth_bypass': frozenset({'auth_bypass', 'authentication_bypass'}),
    'privilege_escalation': frozenset(
        {'priv_esc', 'privilege_escalation', 'privilege_escalation_admin'}
    ),
    'broken_access_control': frozenset(
        {'broken_access_control', 'privilege_escalation', 'missing_auth'}
    ),
    'info_disclosure': frozenset({'info_disclosure', 'information_disclosure'}),
    'exec': frozenset({'exec', 'command_injection', 'cmdi', 'rce'}),
    'unserialize': frozenset({'unserialize', 'object_injection', 'deserialization'}),
}


def canonical_class(raw: str) -> str:
    """Canonical (scope) spelling of any class raw spelling."""
    return cog2_to_scope_class(raw)


def cog4_class(raw: str) -> str:
    """Cog4 class_id spelling: reverse-lookup in ELIGIBILITY_ALIASES,
    else scope spelling, else normalized raw."""
    key = str(raw or '').strip().lower().replace(' ', '_').replace('-', '_')
    if key in ELIGIBILITY_ALIASES:
        return key
    for cid, spells in ELIGIBILITY_ALIASES.items():
        if key in spells:
            return cid
    return canonical_class(key)


def cog5_class(raw: str) -> str:
    """Cog5 vuln_class uses Cog4 spellings."""
    return cog4_class(raw)


def eligibility_aliases(raw: str) -> frozenset[str]:
    """All spellings accepted for this class in eligibility checks."""
    canon = canonical_class(raw)
    cid = cog4_class(raw)
    out = set(ELIGIBILITY_ALIASES.get(cid, frozenset())) | {canon, cid, str(raw).strip().lower()}
    # also include every COG2 key that maps to this canonical class
    out.update(k for k, v in COG2_TO_SCOPE_ALIASES.items() if v == canon)
    return frozenset(out)


__all__ = [
    'ELIGIBILITY_ALIASES', 'canonical_class', 'cog4_class', 'cog5_class',
    'eligibility_aliases',
]
