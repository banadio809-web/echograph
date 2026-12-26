"""Provider-agnostic LLM triage adapter interface + deterministic offline mock adapter."""

from __future__ import annotations

import re
from typing import Any, Protocol

from .contracts import DISPROOF_CHECKS


class TriageAdapter(Protocol):
    """Provider-agnostic interface for Cog 5 symbol resolution and disproof-first triage."""

    def propose_symbols(
        self,
        helper_candidates: list[dict[str, Any]],
        contracts_digest: str,
    ) -> list[dict[str, Any]]:
        """Return candidate `register_symbol` payloads for shared controllers/traits/helpers."""

    def triage_path(
        self,
        path_summary: dict[str, Any],
        slice_result: dict[str, Any],
        contracts_digest: str,
    ) -> dict[str, Any]:
        """Return {'tool': 'emit_finding' | 'emit_kill', 'payload': {...}} for a sliced path."""


def _iter_slice_lines(slice_result: dict[str, Any]) -> list[tuple[str, int, str]]:
    """Yield (file, line_no, code_text) tuples from a `slice_path` result."""
    items: list[tuple[str, int, str]] = []
    for seg in slice_result.get("segments", []):
        file_rel = str(seg["file"])
        for raw in str(seg.get("code", "")).splitlines():
            if "| " in raw:
                num_str, code_text = raw.split("| ", 1)
                if num_str.strip().isdigit():
                    items.append((file_rel, int(num_str.strip()), code_text.strip()))
    return items


class DeterministicMockAdapter:
    """Offline, zero-API-key deterministic triage adapter for tests and dry runs.

    Performs defensive static pattern inspection strictly over the provided slice text
    and always cites exact line numbers and verbatim code snippets from the slice.
    """

    def propose_symbols(
        self,
        helper_candidates: list[dict[str, Any]],
        contracts_digest: str,  # noqa: ARG002
    ) -> list[dict[str, Any]]:
        proposals: list[dict[str, Any]] = []
        for cand in helper_candidates:
            snippet = str(cand.get("snippet", "")).strip()
            fqname = str(cand.get("fqname", "")).strip()
            file_rel = str(cand.get("file", "")).strip()
            line_no = int(cand.get("line", 0))
            if not (fqname and file_rel and line_no >= 1 and snippet):
                continue

            lower_name = fqname.lower()
            lower_snip = snippet.lower()
            if "current_user_can" in lower_snip or "require_admin" in lower_name or "check_cap" in lower_name:
                role = "guard"
                confidence = 0.92
            elif "verify_nonce" in lower_snip or "check_ajax_referer" in lower_snip or "nonce" in lower_name:
                role = "nonce_only"
                confidence = 0.90
            elif "absint(" in lower_snip or "intval(" in lower_snip or "sanitize_" in lower_snip:
                role = "sanitizer"
                confidence = 0.85
            elif "$wpdb->query" in lower_snip or "db_fetch" in lower_name or "exec_sql" in lower_name:
                role = "sink"
                confidence = 0.88
            else:
                continue

            proposals.append(
                {
                    "fqname": fqname,
                    "role": role,
                    "evidence_line": {"file": file_rel, "line": line_no, "snippet": snippet},
                    "confidence": confidence,
                }
            )
        return proposals

    def triage_path(
        self,
        path_summary: dict[str, Any],
        slice_result: dict[str, Any],
        contracts_digest: str,  # noqa: ARG002
    ) -> dict[str, Any]:
        lines = _iter_slice_lines(slice_result)
        path_id = str(path_summary["path_id"])
        vuln_class = str(path_summary["vuln_class"])
        auth_context = str(path_summary["auth_context"])
        annotations = path_summary.get("annotations", {})

        # Disproof Check 2: Strict type casts / safe integer coercion
        if vuln_class == "sqli":
            for file_rel, lno, text in lines:
                if re.search(r"\b(absint|intval)\s*\(|\(\s*int\s*\)", text):
                    return {
                        "tool": "emit_kill",
                        "payload": {
                            "path_id": path_id,
                            "verdict": "DISPROVED",
                            "disproof_check": "strict_type_casts",
                            "citation": {"file": file_rel, "line": lno, "verbatim": text},
                            "rationale": "Untrusted value undergoes strict integer conversion before reaching the database sink.",
                        },
                    }
            # Disproof Check 5: Helper stub contract ($wpdb->prepare)
            for file_rel, lno, text in lines:
                if "$wpdb->prepare(" in text:
                    return {
                        "tool": "emit_kill",
                        "payload": {
                            "path_id": path_id,
                            "verdict": "DISPROVED",
                            "disproof_check": "helper_stub_contract",
                            "citation": {"file": file_rel, "line": lno, "verbatim": text},
                            "rationale": "Query uses $wpdb->prepare() parameterization per the WordPress helper stub contract.",
                        },
                    }

        # Disproof Check 1 / 3: Capability guard or inherited custom guard
        if annotations.get("has_custom_guard") or vuln_class in ("authz", "auth_session", "csrf", "sqli"):
            for file_rel, lno, text in lines:
                if "current_user_can(" in text and ("wp_die" in text or "return" in text or "if (" in text):
                    return {
                        "tool": "emit_kill",
                        "payload": {
                            "path_id": path_id,
                            "verdict": "DISPROVED",
                            "disproof_check": "upstream_hook_conditions",
                            "citation": {"file": file_rel, "line": lno, "verbatim": text},
                            "rationale": "Explicit current_user_can() capability guard gates the handler before sensitive execution.",
                        },
                    }
            if annotations.get("has_custom_guard") and lines:
                f_rel, lno, text = lines[0]
                return {
                    "tool": "emit_kill",
                    "payload": {
                        "path_id": path_id,
                        "verdict": "DISPROVED",
                        "disproof_check": "permission_callback_inheritance",
                        "citation": {"file": f_rel, "line": lno, "verbatim": text},
                        "rationale": "Adaptive symbol resolution confirmed a custom authorization guard protects this path.",
                    },
                }

        # Disproof Check 5: Output escaping for XSS
        if vuln_class == "xss":
            for file_rel, lno, text in lines:
                if re.search(r"\b(esc_html|esc_attr|esc_url|wp_kses)\s*\(", text):
                    return {
                        "tool": "emit_kill",
                        "payload": {
                            "path_id": path_id,
                            "verdict": "DISPROVED",
                            "disproof_check": "helper_stub_contract",
                            "citation": {"file": file_rel, "line": lno, "verbatim": text},
                            "rationale": "Output is properly encoded using a WordPress context-escaping helper prior to emission.",
                        },
                    }

        # No disproof check blocked the path -> SURVIVOR with verified citations
        has_nonce_check = any(
            kw in text for _, _, text in lines for kw in ("check_ajax_referer", "check_admin_referer", "wp_verify_nonce")
        ) or bool(annotations.get("has_nonce_only"))
        has_capability_check = any(
            re.search(r"\b(?:current_user_can|user_can)\s*\(", code)
            for _, _, code in lines
        )
        has_nonce_only = has_nonce_check and not has_capability_check

        citations: list[dict[str, Any]] = []
        for seg in slice_result.get("segments", []):
            if seg.get("role") in ("entry_callback", "sink"):
                seg_lines = _iter_slice_lines({"segments": [seg]})
                # Prefer lines containing input/sink keywords
                chosen = next(
                    (
                        item
                        for item in seg_lines
                        if any(k in item[2] for k in ("$_GET", "$_POST", "$_REQUEST", "$wpdb->query", "echo ", "include", "unserialize"))
                    ),
                    seg_lines[0] if seg_lines else None,
                )
                if chosen is not None:
                    citations.append({"file": chosen[0], "line": chosen[1], "verbatim": chosen[2]})

        if not citations and lines:
            citations.append({"file": lines[0][0], "line": lines[0][1], "verbatim": lines[0][2]})

        disproof_status = {name: "failed_to_block" for name in DISPROOF_CHECKS}
        disproof_status["permission_callback_inheritance"] = "absent"
        disproof_status["wp_invariants"] = (
            "violated_nonce_not_authz" if has_nonce_only
            else "capability_check_observed_dominance_unverified" if has_capability_check
            else "no_invariant_block"
        )
        disproof_status["helper_stub_contract"] = "unsafe_passthrough"
        disproof_status["near_default_reachability"] = "reachable"

        if has_nonce_only:
            rationale = "Nonce check present without capability enforcement (nonce != authz); path reaches sink unblocked."
        elif has_capability_check:
            rationale = (
                f"Capability check is present in the slice, but the mock does not prove it dominates "
                f"{path_summary['sink_symbol']}; treat this path as unverified."
            )
        else:
            rationale = (
                f"Path reaches {path_summary['sink_symbol']} under {auth_context} context "
                "with all 6 disproof checks failing to block."
            )

        return {
            "tool": "emit_finding",
            "payload": {
                "path_id": path_id,
                "verdict": "SURVIVOR",
                "vuln_class": vuln_class,
                "auth_context": auth_context,
                "confidence": 0.85,
                "disproof_checks": disproof_status,
                "citations": citations,
                "rationale": rationale,
            },
        }
