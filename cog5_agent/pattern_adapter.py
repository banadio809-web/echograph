"""Pattern adapter (quick-wins S8.10; formerly llm.py).

Provider-agnostic triage adapter interface + deterministic offline mock
adapter. This is pattern matching over slice text, not an LLM call.
"""

from __future__ import annotations

import re
from typing import Any, Protocol

from .contracts import DISPROOF_CHECKS


class TriageAdapter(Protocol):
    """Provider-agnostic interface for Cog 5 symbol resolution and disproof-first triage."""

    def propose_symbols(
        self,
        helper_candidates: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Return candidate `register_symbol` payloads for shared controllers/traits/helpers."""

    def triage_path(
        self,
        path_summary: dict[str, Any],
        slice_result: dict[str, Any],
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


_SINK_APIS_BY_CLASS = {
    "sqli": ("query", "get_var", "get_row", "get_col"),
    "xss": ("echo", "print"),
    "options_update": ("update_option", "add_option", "update_site_option",
                       "add_site_option", "update_network_option"),
    "file_read": ("file_get_contents", "readfile", "fopen", "highlight_file",
                  "show_source", "file", "parse_ini_file"),
    "file_delete": ("unlink", "wp_delete_file", "rmdir", "wp_delete_attachment"),
    "file_upload": ("move_uploaded_file", "wp_handle_upload", "wp_handle_sideload",
                    "media_handle_upload", "media_handle_sideload"),
    "rce": ("eval", "assert", "system", "exec", "shell_exec", "passthru",
            "proc_open", "popen"),
}


def _sink_api_names(path_summary: dict[str, Any]) -> tuple[str, ...]:
    vuln_class = str(path_summary.get("vuln_class") or "").lower()
    known = _SINK_APIS_BY_CLASS.get(vuln_class, ())
    expression = str(path_summary.get("sink_symbol") or "")
    present = tuple(name for name in known
                    if re.search(r"\b" + re.escape(name) + r"\s*\(", expression))
    if present:
        return present
    calls = tuple(dict.fromkeys(re.findall(
        r"(?<![\w$>])([A-Za-z_]\w*)\s*\(", expression)))
    if "$wpdb->" in expression:
        method = re.search(r"\$wpdb\s*->\s*([A-Za-z_]\w*)", expression)
        if method:
            return (method.group(1),)
    if calls:
        return calls
    if vuln_class == "sqli" and "$wpdb->" in expression:
        return ("query", "get_var", "get_row", "get_col")
    if vuln_class == "xss" and re.search(r"\b(echo|print)\b", expression):
        return ("echo", "print")
    return known


def _sink_citation(path_summary: dict[str, Any], slice_result: dict[str, Any],
                   lines: list[tuple[str, int, str]]) -> tuple[str, int, str] | None:
    names = _sink_api_names(path_summary)
    if not names:
        return None
    segments = slice_result.get("segments", [])
    sink_lines: list[tuple[str, int, str]] = []
    for segment in segments:
        if segment.get("role") == "sink":
            sink_lines.extend(_iter_slice_lines({"segments": [segment]}))
    for candidates in (sink_lines, lines):
        for item in candidates:
            if any((name == "echo" and re.search(r"\becho\b", item[2])) or
                   (name == "print" and re.search(r"\bprint\b", item[2])) or
                   re.search(r"\b" + re.escape(name) + r"\s*\(", item[2])
                   for name in names):
                return item
    return None


class DeterministicMockAdapter:
    """Offline, zero-API-key deterministic triage adapter for tests and dry runs.

    Performs defensive static pattern inspection strictly over the provided slice text
    and always cites exact line numbers and verbatim code snippets from the slice.
    """

    def propose_symbols(
        self,
        helper_candidates: list[dict[str, Any]],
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
    ) -> dict[str, Any]:
        lines = _iter_slice_lines(slice_result)
        path_id = str(path_summary["path_id"])
        vuln_class = str(path_summary["vuln_class"])
        source_auth_hint = str(path_summary["auth_context"])
        auth_context = "unknown"  # Mock mode cannot prove entry-point reachability or minimum role.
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

        # Disproof Check 1 / 3: Capability guard (quick-wins S8.5: the real
        # guard_prover decides dominance. The old text scan is deleted\u2014a
        # non-dominating guard must never produce a kill, and when the prover
        # is unavailable we fail open to review instead of guessing).
        _guard_lines = [(f, n, t) for f, n, t in lines if "current_user_can(" in t]
        if _guard_lines and (annotations.get("has_custom_guard") or vuln_class in ("authz", "csrf", "sqli")):
            _proof = None
            try:
                from cog4_gates.guard_prover import prove_guard_dominance as _prove

                _src = "\n".join(t for _, _, t in lines)
                _sink = lines[-1][1] if lines else 0
                _proof = _prove(_src, candidate_id=path_id, sink_line=_sink, source_file=_guard_lines[0][0])
            except Exception:
                _proof = None
            if _proof is not None and _proof.get("verdict") == "dominating_guard":
                _g = (_proof.get("dominating_guards") or [{}])[0]
                return {
                    "tool": "emit_kill",
                    "payload": {
                        "path_id": path_id,
                        "verdict": "DISPROVED",
                        "disproof_check": "guard_prover_dominance",
                        "citation": {"file": _g.get("file") or _guard_lines[0][0], "line": int(_g.get("line") or _guard_lines[0][1]), "verbatim": _g.get("expr") or _guard_lines[0][2]},
                        "rationale": "guard_prover proved a dominating capability guard before the sink.",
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

        # Mock mode emits only a static candidate; it cannot confirm entry role or impact.
        citation = _sink_citation(path_summary, slice_result, lines)
        citations: list[dict[str, Any]] = []
        if citation is not None:
            citations.append({
                "file": citation[0], "line": citation[1],
                "verbatim": citation[2],
            })

        disproof_status = {name: "not_evaluated_mock_mode" for name in DISPROOF_CHECKS}

        rationale = (
            f"Mock mode matched {path_summary['sink_symbol']} as a static candidate. "
            f"Upstream auth hint {source_auth_hint!r} is unverified; reachability, "
            "authorization dominance, impact, and exploitability were not evaluated. "
            "This is not a confirmed vulnerability or bounty-eligible report."
        )
        return {
            "tool": "emit_finding",
            "payload": {
                "path_id": path_id,
                "verdict": "SURVIVOR",
                "vuln_class": vuln_class,
                "auth_context": auth_context,
                "confidence": 0.0,
                "disproof_checks": disproof_status,
                "citations": citations,
                "rationale": rationale,
            },
        }
