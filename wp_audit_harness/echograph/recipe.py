"""Recipe (quick-wins S8.10; formerly prover.py): request-recipe extraction + class canary oracles (§10).

Produces CONFIRMED. The differential runner (runner.py) executes requests
against the lab and provenance/oracles classify token effects; this module
decides *what* to replay (recipe), *which oracle family* applies per class,
and whether positive + negative controls jointly justify a verdict.
Exposure (a joiner / visible nonce) is a hint labelled exposure_only,
never CONFIRMED.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, asdict
from typing import Any, Iterable, Mapping

from .decision import _get

ROLES = ("unauthenticated", "subscriber", "customer", "contributor",
         "author", "editor", "shop_manager", "administrator")

# class family -> oracle kind consumed by runner/oracles
CLASS_ORACLE: dict[str, str] = {
    "sqli": "sql", "sql_injection": "sql",
    "xss": "html", "stored_xss": "html", "reflected_xss": "html", "dom_xss": "html",
    "options_update": "state", "option_update": "state", "auth_bypass": "state",
    "privilege_escalation": "state", "idor": "idor", "file_upload": "file",
    "arbitrary_file_upload": "file", "ssrf": "callback", "file_read": "file",
    "path_traversal": "file", "lfi": "file", "rfi": "callback",
    "object_injection": "canary", "rce": "canary", "file_delete": "state",
    "auth_session": "state",
}

BREAKOUT_STATES = {"quote_breakout", "comment_truncation", "boolean_injection",
                   "unquoted", "tag_breakout", "script_context"}


def oracle_for_class(vuln_class: str) -> str:
    return CLASS_ORACLE.get(str(vuln_class or "").lower(), "state")


# ---------------------------------------------------------------------------
# 10.1 Request-recipe extraction
# ---------------------------------------------------------------------------

_SUPERGLOBAL_RE = re.compile(r"\$_(POST|GET|REQUEST|COOKIE|FILES|SERVER)\s*\[\s*['\"]([^'\"]+)['\"]\s*\]")
_NONCE_RE = re.compile(r"(?:wp_verify_nonce|check_admin_referer|check_ajax_referer)\s*\(\s*([^,)]*)")
_ACTION_RE = re.compile(r"wp_ajax(?:_nopriv)?_([A-Za-z0-9_]+)|add_action\s*\(\s*['\"]([^'\"]+)['\"]")


@dataclass
class LabRequestRecipe:
    """Legacy lab replay recipe (see .recipes.RequestRecipe for the typed
    candidate recipe). Renamed: both modules had a LabRequestRecipe with
    incompatible fields, which made the type ambiguous by name."""
    method: str = "POST"
    endpoint: str = ""
    params: list[dict[str, Any]] = field(default_factory=list)
    nonce: dict[str, Any] = field(default_factory=dict)
    seed_object: str = ""
    roles_to_test: list[str] = field(default_factory=list)
    expected_effect: str = ""
    canary_marker: str = ""
    cleanup: str = ""
    oracle: str = "state"
    controls: dict[str, str] = field(default_factory=dict)

    def recipe_id(self) -> str:
        raw = f"{self.method}|{self.endpoint}|{','.join(p['name'] for p in self.params)}|{self.oracle}"
        return "rcp_" + hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["recipe_id"] = self.recipe_id()
        return d


def extract_recipe(finding: Any, *, hypothesis: Mapping[str, Any] | None = None) -> LabRequestRecipe:
    """Derive a replay recipe from survivor fields + code slice + hypothesis.

    Static extraction: superglobal reads -> params, nonce calls -> nonce
    action guess, entrypoint -> endpoint. Unknowns stay empty/unknown;
    nothing is invented.
    """
    hyp = dict(hypothesis or {})
    code = str(_get(finding, "code_slice", "") or "")
    params: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for src, name in _SUPERGLOBAL_RE.findall(code):
        if (src, name) in seen:
            continue
        seen.add((src, name))
        params.append({"name": name, "source": src.lower(), "type": "string"})
    for p in hyp.get("params") or []:
        if isinstance(p, Mapping) and str(p.get("name", "")) not in {x["name"] for x in params}:
            params.append({"name": str(p["name"]), "source": str(p.get("source", "request")),
                           "type": str(p.get("type", "string"))})
    nonce_m = _NONCE_RE.search(code)
    nonce = {"present_in_slice": bool(nonce_m),
             "action": (nonce_m.group(1).strip().strip("'\"") if nonce_m else "")}
    entry = str(_get(finding, "entrypoint", "") or _get(finding, "entry_point", "")
                or hyp.get("entrypoint_id", "") or "")
    method = str(hyp.get("method") or "POST").upper()
    endpoint = str(hyp.get("endpoint") or hyp.get("path") or "")
    if not endpoint and entry:
        if entry.startswith("wp_ajax"):
            endpoint = "/wp-admin/admin-ajax.php"
            action = entry.replace("wp_ajax_nopriv_", "").replace("wp_ajax_", "")
            if not any(p["name"] == "action" for p in params):
                params.insert(0, {"name": "action", "source": "implicit", "type": action})
            method = "POST"
        elif entry.startswith("/"):
            endpoint = "/wp-json" + entry
        else:
            endpoint = entry
    vuln = str(_get(finding, "vulnerability_type", "") or hyp.get("vuln_class", "") or "")
    marker = "EGCANARY_" + hashlib.sha256(f"{entry}|{vuln}".encode()).hexdigest()[:10]
    return LabRequestRecipe(
        method=method, endpoint=endpoint, params=params, nonce=nonce,
        seed_object=str(hyp.get("seed_object", "") or ""),
        roles_to_test=[r for r in ROLES if r != "administrator"] or list(ROLES),
        expected_effect=str(hyp.get("expected_effect", "") or f"canary {marker} observable by lower-privileged role"),
        canary_marker=marker,
        cleanup=str(hyp.get("cleanup", "") or "restore canary option/object; delete uploaded canary file"),
        oracle=oracle_for_class(vuln),
        controls={"positive": "unauthorised role replays request; canary effect observed",
                  "negative": "guarded variant (valid nonce/cap) replays; no canary effect"},
    )


# ---------------------------------------------------------------------------
# 10.2 / 10.4 Verdict state machine
# ---------------------------------------------------------------------------

@dataclass
class ProofResult:
    verdict: str = "INCONCLUSIVE"      # CONFIRMED|REFUTED|INCONCLUSIVE|EXPOSURE_ONLY
    oracle: str = "state"
    positive: dict[str, Any] = field(default_factory=dict)
    negative: dict[str, Any] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def judge(oracle: str, probe: Mapping[str, Any], benign_or_guarded: Mapping[str, Any],
          *, exposure_only: bool = False) -> ProofResult:
    """Decide CONFIRMED from differential evidence. Exposure alone never confirms."""
    if exposure_only:
        return ProofResult(verdict="EXPOSURE_ONLY", oracle=oracle,
                           reasons=["reachability hint only; no oracle effect proven"])
    p_states = set(probe.get("oracle_states") or [])
    n_states = set(benign_or_guarded.get("oracle_states") or [])
    # state oracle: explicit changed flag
    if oracle == "state":
        p_changed = bool(probe.get("changed"))
        n_changed = bool(benign_or_guarded.get("changed"))
        if p_changed and not n_changed:
            return ProofResult(verdict="CONFIRMED", oracle=oracle, positive=dict(probe),
                               negative=dict(benign_or_guarded),
                               reasons=["unauthorised role changed canary state; guarded control did not"])
        if not p_changed:
            return ProofResult(verdict="REFUTED", oracle=oracle, positive=dict(probe),
                               negative=dict(benign_or_guarded),
                               reasons=["no state change as unauthorised role"])
        return ProofResult(verdict="INCONCLUSIVE", oracle=oracle, positive=dict(probe),
                           negative=dict(benign_or_guarded),
                           reasons=["guarded control also changed state; cannot attribute"])
    breakout = bool(p_states & BREAKOUT_STATES)
    negative_clean = not bool(n_states & BREAKOUT_STATES)
    if breakout and negative_clean:
        return ProofResult(verdict="CONFIRMED", oracle=oracle, positive=dict(probe),
                           negative=dict(benign_or_guarded),
                           reasons=[f"breakout oracle {sorted(p_states & BREAKOUT_STATES)}; control clean"])
    if not breakout:
        return ProofResult(verdict="REFUTED", oracle=oracle, positive=dict(probe),
                           negative=dict(benign_or_guarded),
                           reasons=["no breakout oracle state in probe"])
    return ProofResult(verdict="INCONCLUSIVE", oracle=oracle, positive=dict(probe),
                       negative=dict(benign_or_guarded),
                       reasons=["control also broke out; differential invalid"])


# State-machine step names (§10.4); stored on the group, never skipped silently.
PROOF_STEPS = ("grouped", "ev_ranked", "known_checked", "routed",
               "exposed", "proven", "confirmed", "packet", "submitted", "labelled")


def advance_step(completed: Iterable[str], step: str) -> list[str]:
    if step not in PROOF_STEPS:
        raise ValueError(f"unknown proof step: {step}")
    done = [s for s in completed if s in PROOF_STEPS]
    idx = PROOF_STEPS.index(step)
    if idx > 0 and PROOF_STEPS[idx - 1] not in done:
        raise ValueError(f"cannot skip to {step}; {PROOF_STEPS[idx-1]} not done (no silent skips, §10.4)")
    return done + ([] if step in done else [step])


def build_obligations(recipe: LabRequestRecipe, vuln_class: str) -> list[dict[str, Any]]:
    """Obligation evidence a CONFIRMED result must bind (closure input)."""
    per_class = {
        "state": ["canary_before", "unauthorised_replay", "canary_after", "guarded_control_after"],
        "sql": ["baseline_response", "probe_response_x2", "guarded_control_response"],
        "html": ["canary_payload", "victim_context_render", "escaped_control_render"],
        "idor": ["owner_a_object", "cross_user_read", "owner_boundary_control"],
        "file": ["canary_file_absent_before", "upload_write_effect", "allowlist_control"],
        "callback": ["listener_log_before", "callback_hit", "allowlist_control"],
        "canary": ["marker_absent_before", "inert_marker_effect", "guarded_control"],
    }
    needs = per_class.get(recipe.oracle, per_class["state"])
    return [{"obligation": n, "oracle": recipe.oracle, "vuln_class": vuln_class,
             "recipe_id": recipe.recipe_id()} for n in needs]
