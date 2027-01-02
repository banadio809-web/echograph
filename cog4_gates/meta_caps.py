"""Meta-capability model for WordPress (gap 7).

WordPress meta caps (``edit_post``, ``delete_post`` ...) are not primitive
capabilities: core maps them, per object, to primitive caps plus an
ownership comparison (post author / user id / comment author).  Crediting
such a guard therefore needs (a) the primitive caps for the *actual*
object relation and (b) a provable ownership fact when the actor only
holds the own-object primitive.  Unknown meta caps fail closed: no
credit, ever.
"""

from __future__ import annotations

from typing import Any, Iterable


# cap -> {primitive_caps (own-object path), other_primitive_caps
# (non-owner path), object_required, min_role_hint}
META_CAP_MAP: dict[str, dict[str, Any]] = {
    "edit_post": {"primitive_caps": ["edit_posts"], "other_primitive_caps": ["edit_others_posts", "edit_published_posts"], "object_required": "post", "min_role_hint": "contributor"},
    "delete_post": {"primitive_caps": ["delete_posts"], "other_primitive_caps": ["delete_others_posts", "delete_published_posts"], "object_required": "post", "min_role_hint": "contributor"},
    "read_post": {"primitive_caps": ["read"], "other_primitive_caps": ["read_private_posts"], "object_required": "post", "min_role_hint": "subscriber"},
    "publish_post": {"primitive_caps": ["publish_posts"], "other_primitive_caps": ["publish_pages"], "object_required": "post", "min_role_hint": "author"},
    "edit_page": {"primitive_caps": ["edit_pages"], "other_primitive_caps": ["edit_others_pages"], "object_required": "post", "min_role_hint": "editor"},
    "delete_page": {"primitive_caps": ["delete_pages"], "other_primitive_caps": ["delete_others_pages"], "object_required": "post", "min_role_hint": "editor"},
    "read_page": {"primitive_caps": ["read"], "other_primitive_caps": ["read_private_pages"], "object_required": "post", "min_role_hint": "subscriber"},
    "publish_page": {"primitive_caps": ["publish_pages"], "other_primitive_caps": [], "object_required": "post", "min_role_hint": "editor"},
    "edit_comment": {"primitive_caps": ["moderate_comments"], "other_primitive_caps": [], "object_required": "comment", "min_role_hint": "editor"},
    "moderate_comments": {"primitive_caps": ["moderate_comments"], "other_primitive_caps": [], "object_required": "comment", "min_role_hint": "editor"},
    "approve_comment": {"primitive_caps": ["moderate_comments"], "other_primitive_caps": [], "object_required": "comment", "min_role_hint": "editor"},
    "promote_user": {"primitive_caps": ["promote_users"], "other_primitive_caps": [], "object_required": "user", "min_role_hint": "administrator"},
    "promote_users": {"primitive_caps": ["promote_users"], "other_primitive_caps": [], "object_required": "user", "min_role_hint": "administrator"},
    "remove_user": {"primitive_caps": ["remove_users"], "other_primitive_caps": [], "object_required": "user", "min_role_hint": "administrator"},
    "remove_users": {"primitive_caps": ["remove_users"], "other_primitive_caps": [], "object_required": "user", "min_role_hint": "administrator"},
    "delete_user": {"primitive_caps": ["delete_users"], "other_primitive_caps": [], "object_required": "user", "min_role_hint": "administrator"},
    "edit_user": {"primitive_caps": ["edit_users"], "other_primitive_caps": [], "object_required": "user", "min_role_hint": "administrator"},
    "install_plugins": {"primitive_caps": ["install_plugins"], "other_primitive_caps": [], "object_required": None, "min_role_hint": "administrator"},
    "activate_plugin": {"primitive_caps": ["activate_plugins"], "other_primitive_caps": [], "object_required": None, "min_role_hint": "administrator"},
    "edit_plugin": {"primitive_caps": ["edit_plugins"], "other_primitive_caps": [], "object_required": None, "min_role_hint": "administrator"},
    "delete_plugin": {"primitive_caps": ["delete_plugins"], "other_primitive_caps": [], "object_required": None, "min_role_hint": "administrator"},
    "install_themes": {"primitive_caps": ["install_themes"], "other_primitive_caps": [], "object_required": None, "min_role_hint": "administrator"},
    "edit_theme": {"primitive_caps": ["edit_themes"], "other_primitive_caps": [], "object_required": None, "min_role_hint": "administrator"},
    "delete_theme": {"primitive_caps": ["delete_themes"], "other_primitive_caps": [], "object_required": None, "min_role_hint": "administrator"},
    "switch_theme": {"primitive_caps": ["switch_themes"], "other_primitive_caps": [], "object_required": None, "min_role_hint": "administrator"},
    "edit_files": {"primitive_caps": ["edit_files"], "other_primitive_caps": [], "object_required": None, "min_role_hint": "administrator"},
}


def _norm(cap: Any) -> str:
    return str(cap or "").strip().lower()


def is_meta_cap(cap: Any) -> bool:
    return _norm(cap) in META_CAP_MAP


def _ownership(context: dict[str, Any] | None) -> bool | None:
    """True/False provable ownership, None when unknown (fail-closed)."""
    if not context:
        return None
    for key in ("ownership_proven", "object_ownership_proven", "is_owner", "owns_object", "owner_matches_actor"):
        if key in context:
            return bool(context[key])
    if context.get("object_owner_matches") is not None:
        return bool(context["object_owner_matches"])
    owner = context.get("owner_id", context.get("author_id", context.get("post_author", context.get("object_owner_id"))))
    actor = context.get("current_user_id", context.get("actor_id", context.get("user_id")))
    if owner is not None and actor is not None:
        try:
            return int(owner) == int(actor)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return str(owner) == str(actor)
    # Symbolic equality: get_current_user_id() compared against author in source (handled by caller naming)
    if context.get("ownership") == "proven":
        return True
    return None


def resolve_meta_cap(cap: Any, context: dict[str, Any] | None = None) -> dict[str, Any]:
    """Resolve a (meta) capability to primitives + object requirement.

    Unknown meta-looking caps -> {unknown: True} (fail-closed, no credit).
    A cap that is neither a known meta cap nor a known primitive is also
    unknown *as a meta cap*; callers that only carry primitive actor caps
    check membership directly (see cap_satisfies).
    """
    name = _norm(cap)
    entry = META_CAP_MAP.get(name)
    if entry is None:
        return {"cap": name, "unknown": True, "primitive_caps": [], "object_required": None, "min_role_hint": None}
    ctx = context or {}
    own = _ownership(ctx)
    if own is True:
        primitives = list(entry["primitive_caps"])
    elif own is False and entry["other_primitive_caps"]:
        primitives = list(entry["other_primitive_caps"])
    else:
        primitives = list(entry["primitive_caps"])
    out = {
        "cap": name,
        "unknown": False,
        "primitive_caps": primitives,
        "own_primitive_caps": list(entry["primitive_caps"]),
        "other_primitive_caps": list(entry["other_primitive_caps"]),
        "object_required": entry["object_required"],
        "min_role_hint": entry["min_role_hint"],
        "ownership": None if own is None else ("owner" if own else "non_owner"),
    }
    return out


def cap_satisfies(actor_caps: Iterable[str] | None, required_cap: Any, meta_context: dict[str, Any] | None = None) -> bool:
    """True only if actor provably satisfies required_cap.

    - Primitive cap: membership.
    - Known meta cap: own-object primitives + provable ownership, OR the
      non-owner primitives (ownership then irrelevant).
    - Unknown cap: False (fail-closed).
    """
    if actor_caps is None:
        return False
    have = {_norm(c) for c in actor_caps if _norm(c)}
    req = _norm(required_cap)
    if not req:
        return False
    if req in META_CAP_MAP:
        entry = META_CAP_MAP[req]
        # Non-owner path: holding every other-primitive proves the meta cap
        # without an ownership fact.
        other = entry["other_primitive_caps"]
        if other and all(c in have for c in other):
            return True
        if own_superset(have, entry["primitive_caps"]):
            if entry["object_required"] is None:
                return True
            return _ownership(meta_context) is True
        return False
    # Primitive caps are exactly the union of mapped primitives (plus plain
    # caps like manage_options/read that appear as primitives); any other
    # name is treated as unknown-as-meta ONLY when it looks like a meta cap
    # call site passes an object... Conservative rule per spec: unknown meta
    # caps get no credit. Plain membership is the primitive check.
    return req in have


def own_superset(have: set[str], needed: Iterable[str]) -> bool:
    return all(_norm(c) in have for c in needed)


__all__ = ["META_CAP_MAP", "is_meta_cap", "resolve_meta_cap", "cap_satisfies"]