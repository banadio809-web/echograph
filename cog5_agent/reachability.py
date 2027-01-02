"""Minimum-attacker-role reachability tracing for Cog 5 (real triage).

Static, slice-local tracing of the entry-point gate stack that stands
between an attacker and a candidate sink:

- AJAX: ``wp_ajax_nopriv_*`` (unauthenticated) vs ``wp_ajax_*``
  (any authenticated account, i.e. Subscriber by default);
  same split for ``admin_post_*``.
- REST: ``register_rest_route`` ``permission_callback`` resolution --
  ``__return_true`` is public, ``__return_false`` blocks everyone, a
  named/array/closure callback is resolved against the slice text and
  caller-supplied symbol evidence for ``current_user_can('cap')`` /
  ``is_user_logged_in()``.  A missing or dynamically-unresolvable
  ``permission_callback`` is UNKNOWN (fail-closed REVIEW), never
  silently public or silently safe.
- Shortcodes: ``add_shortcode`` handlers render for any visitor who
  can view content containing the tag, so the base role is
  unauthenticated unless the handler itself gates.
- Handler gates: dominating ``current_user_can('cap')`` checks mapped
  through WP core default cap->role assignments, ``is_user_logged_in()``,
  and nonce checks (``check_ajax_referer`` / ``check_admin_referer`` /
  ``wp_verify_nonce``), which are CSRF controls only and NEVER raise
  the minimum role by themselves.

Only gates that appear at or before the sink line (same file) count;
a capability check after the sink does not gate it.  Unknown gates
(dynamic capability names, unresolved permission callbacks, unknown
entry points) produce ``disposition="REVIEW"`` with explicit reasons --
fail-closed, never a survivor and never a disproof.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

# WP core default roles, lowest privilege first.  Customer (WooCommerce)
# ranks with Subscriber; Shop Manager sits below Administrator.
ROLE_RANK: dict[str, int] = {
    "unauthenticated": 0,
    "subscriber": 1,
    "customer": 1,
    "contributor": 2,
    "author": 3,
    "editor": 4,
    "shop_manager": 4,
    "administrator": 5,
}
RANK_ROLE: dict[int, str] = {
    0: "unauthenticated",
    1: "subscriber",
    2: "contributor",
    3: "author",
    4: "editor",
    5: "administrator",
}

# Capability -> minimum default role holding it (WP core defaults).
# Meta caps (edit_post etc.) are object-dependent; contributor is the
# floor for owning an object, flagged in the gate note.
CAP_MIN_ROLE: dict[str, str] = {
    "read": "subscriber",
    "level_0": "subscriber",
    "level_1": "contributor",
    "edit_posts": "contributor",
    "delete_posts": "contributor",
    "edit_post": "contributor",
    "delete_post": "contributor",
    "read_post": "subscriber",
    "level_2": "author",
    "publish_posts": "author",
    "upload_files": "author",
    "edit_published_posts": "author",
    "delete_published_posts": "author",
    "level_3": "editor",
    "level_4": "editor",
    "level_5": "editor",
    "level_6": "editor",
    "level_7": "editor",
    "edit_others_posts": "editor",
    "delete_others_posts": "editor",
    "edit_pages": "editor",
    "publish_pages": "editor",
    "moderate_comments": "editor",
    "unfiltered_html": "editor",
    "manage_woocommerce": "shop_manager",
    "level_8": "administrator",
    "level_9": "administrator",
    "level_10": "administrator",
    "manage_options": "administrator",
    "install_plugins": "administrator",
    "activate_plugins": "administrator",
    "delete_plugins": "administrator",
    "edit_plugins": "administrator",
    "install_themes": "administrator",
    "switch_themes": "administrator",
    "edit_themes": "administrator",
    "delete_themes": "administrator",
    "edit_users": "administrator",
    "create_users": "administrator",
    "delete_users": "administrator",
    "promote_users": "administrator",
    "remove_users": "administrator",
    "edit_files": "administrator",
    "manage_links": "administrator",
    "import": "administrator",
    "unfiltered_upload": "administrator",
    "edit_dashboard": "administrator",
    "update_plugins": "administrator",
    "update_themes": "administrator",
    "update_core": "administrator",
    "edit_theme_options": "administrator",
    "administrator": "administrator",
}
META_CAPS = frozenset({"edit_post", "delete_post", "read_post"})

# Roles that can ever be in scope for Wordfence/Patchstack WP programs
# (Contributor only via Patchstack mVDP; decided in eligibility merge).
LOW_ROLES = frozenset({"unauthenticated", "subscriber", "customer", "contributor"})


def role_rank(role: str | None) -> int | None:
    if role is None:
        return None
    return ROLE_RANK.get(role.strip().lower())


def max_role(a: str, b: str) -> str:
    return a if ROLE_RANK[a] >= ROLE_RANK[b] else b


@dataclass(frozen=True)
class Gate:
    """One traced gate on the entry->sink path."""

    kind: str  # entry|permission_callback|capability|auth|nonce|blocked
    detail: str
    min_role: str | None  # None = does not raise role (nonce) / unknown
    file: str = ""
    line: int = 0
    verbatim: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "detail": self.detail,
            "min_role": self.min_role,
            "file": self.file,
            "line": self.line,
            "verbatim": self.verbatim,
        }


@dataclass(frozen=True)
class ReachabilityVerdict:
    entry_kind: str  # ajax|ajax_nopriv|admin_post|admin_post_nopriv|rest|shortcode|unknown
    entry_name: str
    base_role: str | None
    min_role: str | None  # None when unknown/blocked; see disposition
    disposition: str  # REACHABLE | HIGH_ROLE | BLOCKED | REVIEW
    gates: tuple[Gate, ...] = ()
    nonce_only: bool = False
    unknown_reasons: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def is_low_role(self) -> bool:
        return self.min_role in LOW_ROLES

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_kind": self.entry_kind,
            "entry_name": self.entry_name,
            "base_role": self.base_role,
            "min_role": self.min_role,
            "disposition": self.disposition,
            "gates": [g.to_dict() for g in self.gates],
            "nonce_only": self.nonce_only,
            "unknown_reasons": list(self.unknown_reasons),
            "notes": list(self.notes),
        }


def _iter_lines(slice_result: dict[str, Any]) -> list[tuple[str, int, str, str]]:
    """(role, file, line_no, code) for every numbered slice line, in order."""
    out: list[tuple[str, int, str, str]] = []
    for seg in slice_result.get("segments", []):
        role = str(seg.get("role", ""))
        file_rel = str(seg.get("file", ""))
        for raw in str(seg.get("code", "")).splitlines():
            if "| " in raw:
                num, code = raw.split("| ", 1)
                if num.strip().isdigit():
                    out.append((role, file_rel, int(num.strip()), code.strip()))
    return out


_CAP_RE = re.compile(r"current_user_can\s*\(\s*(['\"])((?:(?!\1).)+)\1")
_CAP_CONST_RE = re.compile(r"current_user_can\s*\(\s*(?:self::|static::|[A-Z][A-Za-z0-9_]*::)([A-Z][A-Z0-9_]*)\s*\)")
_CONST_DEF_RE5 = re.compile(
    r"(?:const\s+|define\s*\(\s*['\"])([A-Z][A-Z0-9_]*)\s*"
    r"(?:=[^;]*?|[^,)]*?,\s*)['\"]([^'\"]+)['\"]"
)
_CAP_DYNAMIC_RE = re.compile(r"current_user_can\s*\(\s*\$")


def _resolve_slice_consts(lines: list[tuple[str, int, str, str]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for _role, _f, _n, code in lines:
        for m in _CONST_DEF_RE5.finditer(code):
            out.setdefault(m.group(1).upper(), m.group(2))
    return out
_NONCE_RE = re.compile(r"\b(check_ajax_referer|check_admin_referer|wp_verify_nonce)\s*\(")
_LOGGED_IN_RE = re.compile(r"\bis_user_logged_in\s*\(\s*\)")
_PERM_CB_RE = re.compile(
    r"""['"]permission_callback['"]\s*=>\s*(\[[^\]]+\]|array\s*\([^)]*\)|[^,\]]+)""",
    re.IGNORECASE,
)
_REST_RE = re.compile(r"register_rest_route\s*\(")
_SHORTCODE_RE = re.compile(r"add_shortcode\s*\(\s*(['\"])((?:(?!\1).)+)\1")
_AJAX_RE = re.compile(r"['\"](wp_ajax_(?:nopriv_)?[\w-]+|admin_post_(?:nopriv_)?[\w-]+)['\"]")


def _classify_entry(
    path_summary: dict[str, Any], lines: list[tuple[str, int, str, str]]
) -> tuple[str, str, str | None, list[str]]:
    """Return (entry_kind, entry_name, base_role, unknown_reasons)."""
    annotations = path_summary.get("annotations") or {}
    entry_point = str(path_summary.get("entry_point", ""))
    haystacks = [entry_point, str(annotations.get("hook", "")), str(annotations.get("entry_kind", ""))]

    for text in haystacks:
        m = _AJAX_RE.search(text) or re.search(r"\b(wp_ajax_(?:nopriv_)?[\w-]+|admin_post_(?:nopriv_)?[\w-]+)\b", text)
        if m:
            name = m.group(1)
            if name.startswith("wp_ajax_nopriv_"):
                return "ajax_nopriv", name, "unauthenticated", []
            if name.startswith("wp_ajax_"):
                return "ajax", name, "subscriber", []
            if name.startswith("admin_post_nopriv_"):
                return "admin_post_nopriv", name, "unauthenticated", []
            return "admin_post", name, "subscriber", []
    # Slice registration lines are stronger evidence than a bare callback name.
    for _role, _f, _n, code in lines:
        m = _AJAX_RE.search(code)
        if m and ("add_action" in code or "add_filter" in code):
            name = m.group(1)
            if "nopriv_" in name:
                kind = "ajax_nopriv" if name.startswith("wp_ajax") else "admin_post_nopriv"
                return kind, name, "unauthenticated", []
            kind = "ajax" if name.startswith("wp_ajax") else "admin_post"
            return kind, name, "subscriber", []
    for text in haystacks:
        low = text.lower()
        if "register_rest_route" in low or annotations.get("entry_kind") == "rest":
            return "rest", entry_point, None, []  # base role from permission_callback
        if "add_shortcode" in low or annotations.get("entry_kind") == "shortcode":
            return "shortcode", entry_point, "unauthenticated", []
    for _role, _f, _n, code in lines:
        if _REST_RE.search(code):
            return "rest", entry_point or "register_rest_route", None, []
        m = _SHORTCODE_RE.search(code)
        if m:
            return "shortcode", m.group(2), "unauthenticated", []
    # Cron hooks
    for _role, _f, _n, code in lines:
        if "wp_schedule_event" in code or ("do_action" in code and "cron" in code.lower()):
            return "cron", entry_point or "cron_hook", "subscriber", []
    # Admin menu pages
    for text in haystacks:
        low = text.lower()
        if "add_menu_page" in low or "add_submenu_page" in low:
            return "admin_menu", entry_point, "administrator", []
    for _role, _f, _n, code in lines:
        if "add_menu_page" in code or "add_submenu_page" in code:
            return "admin_menu", entry_point or "admin_menu_page", "administrator", []
    # Template hooks
    for text in haystacks:
        low = text.lower()
        if "template_redirect" in low or "template_include" in low:
            return "template_hook", entry_point, "unauthenticated", []
    for _role, _f, _n, code in lines:
        if "template_redirect" in code or "template_include" in code:
            return "template_hook", entry_point or "template_redirect", "unauthenticated", []
    # Widget init
    for text in haystacks:
        low = text.lower()
        if "register_widget" in low or "widgets_init" in low:
            return "widget", entry_point, "unauthenticated", []
    for _role, _f, _n, code in lines:
        if "register_widget" in code or "widgets_init" in code:
            return "widget", entry_point or "widget_init", "unauthenticated", []
    # Init hook
    for _role, _f, _n, code in lines:
        if re.search(r"add_action\s*\(\s*['\"]init['\"]", code):
            return "init_hook", entry_point or "init", "unauthenticated", []
    # Direct-file script: bootstraps WP itself (wp-load.php) and reads
    # superglobals at top level with no hook registration. Reachable by
    # any web client that can hit the file; gates inside apply normally.
    for _role, _f, _n, code in lines:
        if "wp-load.php" in code and re.search(r"\b(require|include)(_once)?\b", code):
            return "direct_file", entry_point or "direct_file", "unauthenticated", []
    # $this-targeted hook registration (add_action($var, [$this,'m']))
    for _role, _f, _n, code in lines:
        if re.search(r"add_action\s*\(\s*\$[A-Za-z_]\w*", code):
            return "dynamic_hook", entry_point or "dynamic_hook", "unauthenticated", []

    # Auth context from upstream stages is a hint, not proof of the gate stack.
    auth = str(path_summary.get("auth_context", "")).strip().lower()
    hint = {
        "unauth": "unauthenticated",
        "unauthenticated": "unauthenticated",
        "subscriber": "subscriber",
        "customer": "customer",
        "contributor": "contributor",
    }.get(auth)
    if hint:
        return "unknown", entry_point, hint, [
            "entry point kind not traced (no AJAX/REST/shortcode registration in slice); "
            f"base role taken from upstream auth_context={auth!r} only"
        ]
    return "unknown", entry_point, None, ["entry point kind and base role could not be traced"]


def _resolve_permission_callback(
    path_summary: dict[str, Any],
    lines: list[tuple[str, int, str, str]],
    symbol_evidence: Iterable[dict[str, Any]],
) -> tuple[str | None, Gate | None, list[str], bool]:
    """Resolve REST permission_callback -> (min_role, gate, unknowns, blocked)."""
    annotations = path_summary.get("annotations") or {}
    perm_raw = annotations.get("permission_callback")
    perm_line: tuple[str, int, str] | None = None
    if perm_raw is None:
        for _role, file_rel, lno, code in lines:
            m = _PERM_CB_RE.search(code)
            if m:
                perm_raw = m.group(1).strip()
                perm_line = (file_rel, lno, code)
                break
    if perm_raw is None or str(perm_raw).strip() == "":
        return None, None, [
            "REST route has no resolvable permission_callback in slice/annotations; "
            "public-vs-gated is unproven (fail-closed)"
        ], False
    perm = str(perm_raw).strip().strip("'\"")
    file_rel, lno, verbatim = perm_line or ("", 0, f"permission_callback => {perm_raw}")
    if perm == "__return_true":
        return "unauthenticated", Gate(
            "permission_callback", "__return_true (public route)", "unauthenticated",
            file_rel, lno, verbatim,
        ), [], False
    if perm == "__return_false":
        return None, Gate(
            "blocked", "__return_false (route blocks every caller)", None,
            file_rel, lno, verbatim,
        ), [], True
    # Named / array / closure callback: look for its body evidence.
    # 1) current_user_can('cap') anywhere in a permission_callback segment
    #    or in caller-supplied symbol evidence for the named callback.
    evidence_texts: list[tuple[str, int, str]] = []
    callback_array = re.match(r"^(?:array\s*\(|\[)\s*(.*?)\s*(?:\)|\])$", perm, re.IGNORECASE)
    if callback_array:
        callback_parts = [part.strip().strip("\'\\\"") for part in callback_array.group(1).split(",")]
        short = callback_parts[-1] if len(callback_parts) > 1 else callback_parts[0]
    else:
        short = perm
    short = short.split("::")[-1].strip("[]\'\\\"$this->, ")
    for ev in symbol_evidence:
        if short and short.lower() in str(ev.get("fqname", "")).lower():
            evidence_texts.append((
                str(ev.get("file", "")), int(ev.get("line", 0) or 0),
                str(ev.get("snippet", "")),
            ))
    for seg_role, f, n, code in lines:
        if seg_role in ("permission_callback", "class_guard", "intermediate") and (
            "current_user_can" in code or "is_user_logged_in" in code
        ):
            evidence_texts.append((f, n, code))
    caps: list[str] = []
    logged_in = False
    for _f, _n, text in evidence_texts:
        caps.extend(m.group(2) for m in _CAP_RE.finditer(text))
        if _LOGGED_IN_RE.search(text):
            logged_in = True
    known = [c for c in caps if c in CAP_MIN_ROLE]
    if known:
        min_role = max((CAP_MIN_ROLE[c] for c in known), key=lambda r: ROLE_RANK[r])
        f, n, text = evidence_texts[0]
        return min_role, Gate(
            "permission_callback",
            f"{perm} requires capability {', '.join(sorted(set(known)))}",
            min_role, f, n, text,
        ), [], False
    if caps:
        return None, None, [
            f"permission_callback {perm!r} checks unknown/custom capability "
            f"{', '.join(sorted(set(caps)))}; minimum role unproven"
        ], False
    if logged_in:
        f, n, text = evidence_texts[0]
        return "subscriber", Gate(
            "permission_callback", f"{perm} requires a logged-in user", "subscriber",
            f, n, text,
        ), [], False
    return None, None, [
        f"permission_callback {perm!r} could not be resolved to a capability/"
        "login check from slice or symbol evidence (dynamic callback; fail-closed)"
    ], False


def trace_reachability(
    path_summary: dict[str, Any],
    slice_result: dict[str, Any],
    *,
    symbol_evidence: Iterable[dict[str, Any]] = (),
    sink_hint: str = "",
) -> ReachabilityVerdict:
    """Trace entry gate stack -> minimum attacker role for one candidate path.

    ``path_summary`` is the Cog 5 query_surface row (entry_point,
    auth_context, sink_symbol, annotations).  ``slice_result`` is the
    Cog 5 slice_path result.  ``symbol_evidence`` carries resolved
    helper/guard evidence dicts ({fqname, file, line, snippet}).
    """
    lines = _iter_lines(slice_result)
    annotations = path_summary.get("annotations") or {}
    entry_kind, entry_name, base_role, unknowns = _classify_entry(path_summary, lines)
    gates: list[Gate] = []
    notes: list[str] = []
    blocked = False

    if entry_kind == "rest":
        perm_role, perm_gate, perm_unknowns, blocked = _resolve_permission_callback(
            path_summary, lines, symbol_evidence
        )
        unknowns.extend(perm_unknowns)
        if perm_gate is not None:
            gates.append(perm_gate)
        base_role = perm_role
    elif base_role is not None:
        gates.append(Gate("entry", f"{entry_kind} entry {entry_name}", base_role))
        if entry_kind == "shortcode":
            notes.append(
                "shortcode renders for any visitor viewing content containing the tag; "
                "content placement is a precondition, handler gates still apply"
            )

    # Sink position: the sink-symbol line inside the sink segment when
    # identifiable (context windows extend past the sink, and a gate
    # after it must not count); else the first sink-segment line.
    sink_pos: tuple[str, int] | None = None
    hint = (sink_hint or str(path_summary.get("sink_symbol", ""))).split("::")[-1].strip()
    if hint:
        for seg_role, file_rel, lno, code in lines:
            if seg_role == "sink" and hint in code:
                sink_pos = (file_rel, lno)
                break
        if sink_pos is None:
            for _r, file_rel, lno, code in lines:
                if hint in code:
                    sink_pos = (file_rel, lno)
                    break
    if sink_pos is None:
        for seg_role, file_rel, lno, _code in lines:
            if seg_role == "sink":
                sink_pos = (file_rel, lno)
                break

    def _before_sink(file_rel: str, lno: int) -> bool:
        if sink_pos is None or file_rel != sink_pos[0]:
            return True  # cross-file order unproven; count it, note below
        return lno <= sink_pos[1]

    min_role = base_role
    saw_nonce = False
    saw_cap_gate = False
    for seg_role, file_rel, lno, code in lines:
        if not _before_sink(file_rel, lno):
            if _CAP_RE.search(code):
                notes.append(
                    f"capability check at {file_rel}:{lno} is after the sink line; not a gate"
                )
            continue
        const_caps = _resolve_slice_consts(lines)
        resolved_caps: list[str] = []
        for cm in _CAP_CONST_RE.finditer(code):
            lit = const_caps.get(cm.group(1).upper())
            if lit:
                resolved_caps.append(lit)
            else:
                unknowns.append(
                    f"unresolved capability constant '{cm.group(1)}' at {file_rel}:{lno}; "
                    "minimum role unproven"
                )
        for m in _CAP_RE.finditer(code):
            resolved_caps.append(m.group(2))
        for cap in resolved_caps:
            if cap in CAP_MIN_ROLE:
                role = CAP_MIN_ROLE[cap]
                saw_cap_gate = True
                detail = f"current_user_can('{cap}')"
                if cap in META_CAPS:
                    detail += " (meta cap, object-dependent; contributor floor)"
                gates.append(Gate("capability", detail, role, file_rel, lno, code))
                if min_role is not None:
                    min_role = max_role(min_role, role)
                else:
                    min_role = role
            else:
                unknowns.append(
                    f"custom/unknown capability '{cap}' at {file_rel}:{lno}; "
                    "minimum role unproven"
                )
        if _CAP_DYNAMIC_RE.search(code):
            unknowns.append(
                f"dynamic capability name in current_user_can($...) at {file_rel}:{lno}; "
                "minimum role unproven"
            )
        if _LOGGED_IN_RE.search(code) and entry_kind != "rest":
            gates.append(Gate("auth", "is_user_logged_in()", "subscriber", file_rel, lno, code))
            if min_role is not None:
                min_role = max_role(min_role, "subscriber")
            else:
                min_role = "subscriber"
        nonce_m = _NONCE_RE.search(code)
        if nonce_m:
            saw_nonce = True
            gates.append(Gate(
                "nonce", f"{nonce_m.group(1)}() (CSRF only, not authorization)",
                None, file_rel, lno, code,
            ))
    if annotations.get("has_custom_guard") and not saw_cap_gate:
        unknowns.append(
            "upstream annotation claims a custom guard but no capability check "
            "was traced in the slice; guard strength unproven"
        )
    nonce_only = saw_nonce and not saw_cap_gate and min_role in LOW_ROLES
    if nonce_only:
        notes.append("nonce check present without capability enforcement (nonce != authz)")

    if blocked:
        disposition = "BLOCKED"
        min_role = None
    elif unknowns or min_role is None:
        disposition = "REVIEW"
        if min_role is None and not unknowns:
            unknowns.append("minimum attacker role could not be determined")
    elif ROLE_RANK[min_role] >= ROLE_RANK["author"]:
        disposition = "HIGH_ROLE"
    else:
        disposition = "REACHABLE"

    return ReachabilityVerdict(
        entry_kind=entry_kind,
        entry_name=entry_name,
        base_role=base_role,
        min_role=min_role if disposition != "BLOCKED" else None,
        disposition=disposition,
        gates=tuple(gates),
        nonce_only=nonce_only,
        unknown_reasons=tuple(dict.fromkeys(unknowns)),
        notes=tuple(dict.fromkeys(notes)),
    )

