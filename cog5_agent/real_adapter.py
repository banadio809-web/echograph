"""Real Cog 5 triage adapter: reachability + dedupe + eligibility merge.

Unlike DeterministicMockAdapter (pattern hints for tests/dry runs),
this adapter decides from traced evidence:

1. Reachability: entry gate stack (AJAX nopriv/priv, REST
   permission_callback, shortcode) + handler capability/login/nonce
   gates -> minimum attacker role (see reachability.py).
2. Eligibility merge: Cog 2 decision + min role + class, and dedupe
   verdict when a checker is configured (see eligibility_merge.py).

Verdict mapping is fail-closed and honest about what a kill means:

- emit_finding only when reachability is REACHABLE at a low role and
  every configured leg passes (eligibility SURVIVOR, dedupe CLEAR).
- emit_kill only for a traced, citable gate that blocks the entry path.
- Sanitizer/type names and PHPStan/Psalm/graph witnesses do not kill here;
  Cog 4 owns context-specific deterministic disproofs.
- Anything unknown/parked/duplicate raises TriageReviewRequired and
  is recorded in ``review_queue``; the path stays OPEN (parked for a
  human), it is neither a survivor nor a false-positive receipt.
"""

from __future__ import annotations

import re
import threading
from typing import Any

from .contracts import DISPROOF_CHECKS
from .dedupe import DedupeChecker, DedupeQuery
from .eligibility_merge import MergedEligibility, merge_eligibility
from .llm import _iter_slice_lines
from .primitives import Cog5Primitives
from .reachability import ReachabilityVerdict, trace_reachability

_CLASS_NORMALIZE = {
    "sql_injection": "sqli",
    "stored_xss": "xss",
    "reflected_xss": "xss",
    "dom_xss": "xss",
    "object_injection": "obj_inj",
    "php_object_injection": "obj_inj",
    "deserialization": "obj_inj",
    "unserialize": "obj_inj",
    "local_file_inclusion": "lfi",
    "path_traversal": "lfi",
    "arbitrary_file_upload": "file_upload",
    "arbitrary_file_read": "file_read",
    "arbitrary_file_delete": "file_delete",
    "arbitrary_file_deletion": "file_delete",
    "arbitrary_options_update": "options_update",
    "command_injection": "cmdi",
    "remote_code_execution": "rce",
    "code_injection": "rce",
    "exec": "rce",
    "privilege_escalation": "priv_esc",
    "missing_authorization": "missing_auth",
    "broken_access_control": "authz",
    "auth_bypass_admin": "auth_session",
    "authentication_bypass": "auth_session",
    "auth_session_switch": "auth_session",
}
_KNOWN_CLASSES = {
    "sqli", "xss", "authz", "ssrf", "lfi", "obj_inj", "csrf", "file_upload",
    "file_read", "file_delete", "rce", "cmdi", "options_update",
    "missing_auth", "priv_esc", "idor", "auth_session",
}


def normalize_vuln_class(raw: str) -> str:
    low = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    low = _CLASS_NORMALIZE.get(low, low)
    return low if low in _KNOWN_CLASSES else "unknown"


class TriageReviewRequired(RuntimeError):
    """Path is parked for human review; neither survivor nor disproved."""

    def __init__(self, path_id: str, disposition: str, reasons: list[str]) -> None:
        super().__init__(f"{path_id}: {disposition}: {'; '.join(reasons)}")
        self.path_id = path_id
        self.disposition = disposition
        self.reasons = reasons


class RealTriageAdapter:
    """Evidence-traced triage adapter implementing the TriageAdapter protocol.

    ``eligibility`` is a Cog 2 eligibility_decision dict (or None).
    ``dedupe_checker``/``plugin_slug``/``plugin_version`` enable the
    dedupe leg.  ``require_eligibility``/``require_dedupe`` make a
    missing leg a REVIEW instead of a reachability-only survivor --
    the pipeline enables both in real mode so no packet-worthy
    survivor is emitted on partial evidence.
    """

    def __init__(
        self,
        *,
        eligibility: dict[str, Any] | None = None,
        dedupe_checker: DedupeChecker | None = None,
        plugin_slug: str = "",
        plugin_version: str = "",
        require_eligibility: bool = False,
        require_dedupe: bool = False,
    ) -> None:
        self.eligibility = eligibility
        self.dedupe_checker = dedupe_checker
        self.plugin_slug = plugin_slug
        self.plugin_version = plugin_version
        self.require_eligibility = require_eligibility
        self.require_dedupe = require_dedupe
        self.review_queue: list[dict[str, Any]] = []
        self.merged: dict[str, MergedEligibility] = {}
        self._symbol_evidence: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    # -- symbol resolution -------------------------------------------------
    def propose_symbols(
        self, helper_candidates: list[dict[str, Any]], contracts_digest: str  # noqa: ARG002
    ) -> list[dict[str, Any]]:
        proposals: list[dict[str, Any]] = []
        for cand in helper_candidates:
            snippet = str(cand.get("snippet", "")).strip()
            fqname = str(cand.get("fqname", "")).strip()
            file_rel = str(cand.get("file", "")).strip()
            line_no = int(cand.get("line", 0) or 0)
            if not (fqname and file_rel and line_no >= 1 and snippet):
                continue
            # Keep every candidate as reachability evidence (permission
            # callbacks resolve against it), propose only classifiable ones.
            with self._lock:
                self._symbol_evidence.append(
                    {"fqname": fqname, "file": file_rel, "line": line_no, "snippet": snippet}
                )
            low, name = snippet.lower(), fqname.lower()
            if "current_user_can" in low or "is_user_logged_in" in low or "permission" in name:
                role, confidence = "guard", 0.92
            elif "verify_nonce" in low or "check_ajax_referer" in low or "check_admin_referer" in low:
                role, confidence = "nonce_only", 0.90
            elif re.search(r"\b(absint|intval|esc_html|esc_attr|esc_url|wp_kses|sanitize_\w+)\s*\(", low):
                role, confidence = "sanitizer", 0.85
            else:
                continue
            proposals.append({
                "fqname": fqname,
                "role": role,
                "evidence_line": {"file": file_rel, "line": line_no, "snippet": snippet},
                "confidence": confidence,
            })
        return proposals

    # -- triage ------------------------------------------------------------
    def _park(self, path_id: str, disposition: str, reasons: list[str],
              reach: ReachabilityVerdict | None = None) -> TriageReviewRequired:
        with self._lock:
            self.review_queue.append({
                "path_id": path_id,
                "disposition": disposition,
                "reasons": reasons,
                "reachability": reach.to_dict() if reach else None,
            })
        return TriageReviewRequired(path_id, disposition, reasons)

    def deep_triage(
        self, path_summary: dict[str, Any], slice_result: dict[str, Any],
        contracts_digest: str, primitives: Cog5Primitives | None = None,
    ) -> dict[str, Any]:
        """Use the same bounded authority as standard triage; graph facts are witnesses only."""
        _ = primitives
        return self.triage_path(path_summary, slice_result, contracts_digest)

    def triage_path(
        self, path_summary: dict[str, Any], slice_result: dict[str, Any],
        contracts_digest: str,  # noqa: ARG002
    ) -> dict[str, Any]:
        path_id = str(path_summary["path_id"])
        vuln_class = normalize_vuln_class(str(path_summary.get("vuln_class", "")))
        lines = _iter_slice_lines(slice_result)
        with self._lock:
            evidence = list(self._symbol_evidence)
        reach = trace_reachability(
            path_summary, slice_result, symbol_evidence=evidence
        )

        # Genuine disproof 1: traced gate stack blocks / high-role only.
        if reach.disposition == "BLOCKED":
            gate = next(
                (g for g in reversed(reach.gates) if g.file and g.line),
                None,
            )
            if gate is not None:
                check = (
                    "permission_callback_inheritance"
                    if gate.kind in ("permission_callback", "blocked")
                    else "upstream_hook_conditions"
                )
                return {"tool": "emit_kill", "payload": {
                    "path_id": path_id,
                    "verdict": "DISPROVED",
                    "disproof_check": check,
                    "citation": {"file": gate.file, "line": gate.line, "verbatim": gate.verbatim},
                    "rationale": (
                        f"Traced {reach.entry_kind} gate stack ({gate.detail}) sets minimum "
                        f"attacker role to {reach.min_role or 'none (blocked)'}; "
                        "path is not reachable by an in-scope low-privilege attacker."
                    ),
                }}
            raise self._park(path_id, "REVIEW",
                             ["high-role/blocked disposition without a citable gate line"], reach)

        if reach.disposition not in ("REACHABLE", "HIGH_ROLE") or reach.min_role is None:
            raise self._park(
                path_id, "REVIEW",
                list(reach.unknown_reasons) or ["reachability unknown (fail-closed)"], reach,
            )

        # Eligibility + dedupe merge.
        dedupe_status: str | None = None
        dedupe_detail = ""
        if self.dedupe_checker is not None:
            verdict = self.dedupe_checker.check(DedupeQuery(
                slug=self.plugin_slug or str(path_summary.get("plugin_slug", "")),
                version=self.plugin_version,
                vuln_class=vuln_class,
                keywords=tuple(
                    str(k) for k in (path_summary.get("annotations") or {}).get("keywords", [])
                ) + (str(path_summary.get("sink_symbol", "")),),
            ))
            dedupe_status = verdict.status
            dedupe_detail = "; ".join(
                f"{s.source}={s.status}" + (f" ({s.detail})" if s.detail else "")
                for s in verdict.sources
            )
            if verdict.hits:
                dedupe_detail += "; hits: " + ", ".join(
                    f"{h.source}:{h.reference_id}" for h in verdict.hits
                )
        elif self.require_dedupe:
            raise self._park(path_id, "REVIEW",
                             ["dedupe leg required but no dedupe checker configured"], reach)
        if self.require_eligibility and self.eligibility is None:
            raise self._park(path_id, "REVIEW",
                             ["eligibility leg required but no Cog 2 decision supplied"], reach)

        merged = merge_eligibility(
            eligibility=self.eligibility,
            reachability=reach,
            vuln_class=vuln_class,
            dedupe_status=dedupe_status,
        )
        with self._lock:
            self.merged[path_id] = merged
        if merged.disposition != "SURVIVOR":
            reasons = list(merged.reasons)
            if dedupe_detail:
                reasons.append(f"dedupe: {dedupe_detail}")
            raise self._park(path_id, merged.disposition, reasons, reach)

        citations = self._citations(slice_result, lines)
        if not citations:
            raise self._park(path_id, "REVIEW", ["no citable entry/sink line in slice"], reach)
        disproof = {name: "failed_to_block" for name in DISPROOF_CHECKS}
        disproof["upstream_hook_conditions"] = (
            f"traced {reach.entry_kind} entry; min role {reach.min_role}"
        )
        disproof["permission_callback_inheritance"] = (
            "resolved" if reach.entry_kind == "rest" else "not_applicable"
        )
        disproof["wp_invariants"] = (
            "violated_nonce_not_authz" if reach.nonce_only else "no_invariant_block"
        )
        disproof["near_default_reachability"] = "reachable"
        gate_summary = "; ".join(
            f"{g.kind}:{g.detail}" + (f" -> {g.min_role}" if g.min_role else "")
            for g in reach.gates
        ) or "no gates traced"
        programs = ", ".join(merged.programs) or "unrouted (eligibility leg not supplied)"
        rationale = (
            f"Real triage: {reach.entry_kind} entry {reach.entry_name!r} reaches "
            f"{path_summary.get('sink_symbol', 'sink')} at minimum role {reach.min_role}. "
            f"Gates: {gate_summary}. Programs: {programs}. "
            f"Dedupe: {dedupe_status or 'not checked'}"
            + (f" ({dedupe_detail})" if dedupe_detail else "")
            + ". Static-only; local lab confirmation still required before any filing."
        )
        return {"tool": "emit_finding", "payload": {
            "path_id": path_id,
            "verdict": "SURVIVOR",
            "vuln_class": vuln_class,
            "auth_context": reach.min_role,
            "confidence": 0.85 if dedupe_status == "CLEAR" and merged.programs else 0.7,
            "disproof_checks": disproof,
            "citations": citations,
            "rationale": rationale,
        }}

    @staticmethod
    def _citations(
        slice_result: dict[str, Any], lines: list[tuple[str, int, str]]
    ) -> list[dict[str, Any]]:
        citations: list[dict[str, Any]] = []
        for seg in slice_result.get("segments", []):
            if seg.get("role") in ("entry_callback", "sink"):
                seg_lines = _iter_slice_lines({"segments": [seg]})
                chosen = next(
                    (it for it in seg_lines if any(
                        k in it[2] for k in
                        ("$_GET", "$_POST", "$_REQUEST", "$wpdb->", "echo ", "include",
                         "unserialize", "update_option", "wp_ajax", "register_rest_route",
                         "add_shortcode")
                    )),
                    seg_lines[0] if seg_lines else None,
                )
                if chosen is not None:
                    citations.append({"file": chosen[0], "line": chosen[1], "verbatim": chosen[2]})
        if not citations and lines:
            citations.append({"file": lines[0][0], "line": lines[0][1], "verbatim": lines[0][2]})
        # De-duplicate identical citations.
        seen: set[tuple[str, int]] = set()
        out = []
        for c in citations:
            key = (c["file"], c["line"])
            if key not in seen:
                seen.add(key)
                out.append(c)
        return out
