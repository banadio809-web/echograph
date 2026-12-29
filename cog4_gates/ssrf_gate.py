"""SSRF sink detection (WordPress-specific).

Detects server-side request forgery via unsafe remote HTTP calls. Covers:
- wp_remote_get/post/request without host allowlisting or wp_safe_remote_* variant
- Direct file_get_contents on user input
- curl_exec with user-controlled URL
- SSRF through redirect following (wp_remote_* follows redirects by default)
- DNS rebinding / cloud metadata endpoint access (169.254.169.254, 127.0.0.1)

Complements taint_lattice.py's SSRF bit (0x0200) with concrete sink analysis.

Feature flag: ``ssrf_gate`` (env ``WP_AUDIT_SSRF_GATE=1``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "ssrf_gate"
FLAG_ENV = "WP_AUDIT_SSRF_GATE"

# Unsafe remote fetch functions
UNSAFE_REMOTE_FUNCS = {
    "wp_remote_get", "wp_remote_post", "wp_remote_request",
    "wp_safe_remote_get", "wp_safe_remote_post", "wp_safe_remote_request",
    "wp_remote_head", "wp_safe_remote_head",
}

# Dangerous: curl_exec, file_get_contents on network resources
DANGEROUS_RAW_FUNCS = {
    "curl_exec", "file_get_contents", "fsockopen", "stream_socket_client",
}

# Cloud metadata / loopback / link-local hosts that should be blocked
BLOCKED_HOST_PATTERNS = [
    r"^127\.0\.0\.1$",
    r"^localhost$",
    r"^169\.254\.169\.254$",           # AWS/GCP/Azure metadata
    r"^10\.0\.0\.0/8$",                # Private ranges
    r"^172\.16\.0\.0/12$",
    r"^192\.168\.0\.0/16$",
    r"^0\.0\.0\.0$",
    r"^::1$",                          # IPv6 loopback
    r"^fe80::/10$",                    # IPv6 link-local
    r"^100\.64\.0\.0/10$",             # CGNAT
]

# Safe alternative functions
SAFE_REMOTE_FUNCS = {
    "wp_safe_remote_get", "wp_safe_remote_post", "wp_safe_remote_request",
}


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _is_blocked_host(host: str) -> bool:
    """Check if host matches any blocked SSRF pattern."""
    host = host.strip().lower()
    for pattern in BLOCKED_HOST_PATTERNS:
        if re.match(pattern, host):
            return True
    return False


@dataclass
class SSRFSinkAnalysis:
    """Result of analyzing a potential SSRF sink."""
    file: str = ""
    line: int = 0
    function: str = ""
    variable: str = ""
    uses_safe_variant: bool = False
    host_allowlisted: bool = False
    host_pattern: str = ""
    redirects_followed: bool = True
    blocked_host_detected: bool = False
    blocked_host_value: str = ""
    verdict: str = "killed"
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = {
            "schema_version": SCHEMA_VERSION,
            "record_type": "ssrf_sink_analysis",
            "file": self.file,
            "line": self.line,
            "function": self.function,
            "variable": self.variable,
            "uses_safe_variant": self.uses_safe_variant,
            "host_allowlisted": self.host_allowlisted,
            "host_pattern": self.host_pattern,
            "redirects_followed": self.redirects_followed,
            "blocked_host_detected": self.blocked_host_detected,
            "blocked_host_value": self.blocked_host_value,
            "verdict": self.verdict,
            "reason": self.reason,
        }
        data["receipt"] = _sha256(json.dumps(data, sort_keys=True, separators=(",", ":")))
        return data


def analyze_ssrf_sink(
    file: str,
    line: int,
    function: str,
    url_expression: str,
    *,
    is_user_input: bool = True,
    uses_safe_variant: bool = False,
    allowlist_config: str | None = None,
    follows_redirects: bool = True,
) -> SSRFSinkAnalysis:
    """Analyze a potential SSRF sink.

    Args:
        file: source file path.
        line: source line number.
        function: PHP function name (wp_remote_get, curl_exec, etc.)
        url_expression: the URL expression string (may contain variable references)
        is_user_input: whether the URL comes from user input
        uses_safe_variant: whether wp_safe_remote_* is used instead of wp_remote_*
        allowlist_config: explicit allowlist string
        follows_redirects: whether redirects are followed (wp_remote_* default True)
    """
    is_safe_func = function in SAFE_REMOTE_FUNCS
    is_unsafe_func = function in UNSAFE_REMOTE_FUNCS or function in DANGEROUS_RAW_FUNCS

    # Extract URL host if it's a literal
    url_host = ""
    if url_expression and not any(v in url_expression for v in ["$", "array", "extract"]):
        # Try to extract a literal URL host (handle scheme://host:port/path)
        stripped = url_expression.strip().strip("'\"")
        # Remove scheme if present
        if "://" in stripped:
            after_scheme = stripped.split("://", 1)[1]
        else:
            after_scheme = stripped
        # Get host (up to first /, :, or end)
        host_match = re.match(r"^([a-zA-Z0-9.-]+)(?::\d+)?(?:/|$)", after_scheme)
        if host_match:
            url_host = host_match.group(1)

    blocked_host = bool(url_host and _is_blocked_host(url_host))

    # Determine verdict
    if not is_unsafe_func and not is_safe_func:
        verdict, reason = "killed", "not_remote_fetch"
    elif is_safe_func:
        # wp_safe_remote_* uses hostname allowlist internally, but still worth checking
        if blocked_host:
            verdict, reason = "vulnerable", f"blocked_host_in_safe_variant:{url_host}"
        else:
            verdict, reason = "killed", "safe_remote_variant_with_allowlist"
    elif blocked_host:
        verdict, reason = "vulnerable", f"blocked_cloud_metadata_host:{url_host}"
    elif is_user_input and not uses_safe_variant:
        verdict, reason = "vulnerable", "unsanitized_user_url_no_allowlist"
    elif is_user_input and uses_safe_variant:
        # wp_safe_remote_* still allows any host unless configured
        verdict, reason = "medium_risk", "safe_variant_but_no_allowlist_config"
    elif follows_redirects:
        verdict, reason = "medium_risk", "redirects_may_leak_to_internal"
    else:
        verdict, reason = "killed", "direct_safe_fetch"

    if not is_user_input and not blocked_host:
        verdict, reason = "killed", "fixed_or_internal_url"

    return SSRFSinkAnalysis(
        file=file, line=line, function=function, variable=url_expression,
        uses_safe_variant=uses_safe_variant or is_safe_func,
        host_allowlisted=bool(allowlist_config),
        host_pattern=url_host,
        redirects_followed=follows_redirects,
        blocked_host_detected=blocked_host,
        blocked_host_value=url_host if blocked_host else "",
        verdict=verdict, reason=reason,
    )


def analyze_ssrf_expression(
    candidate_id: str,
    file: str,
    line: int,
    function: str,
    url_expression: str,
    *,
    is_user_input: bool = True,
    allowlist_config: str | None = None,
    follows_redirects: bool = True,
) -> dict[str, Any]:
    """Full analysis record for an SSRF sink."""
    analysis = analyze_ssrf_sink(
        file, line, function, url_expression,
        is_user_input=is_user_input,
        uses_safe_variant=False,  # Will be set by caller or inferred
        allowlist_config=allowlist_config,
        follows_redirects=follows_redirects,
    )
    # Also check for wp_safe_remote_ variants
    if function.startswith("wp_safe_remote_"):
        analysis.uses_safe_variant = True
        analysis.verdict = "killed" if not analysis.blocked_host_detected else "vulnerable"
        analysis.reason = "safe_remote_variant" if not analysis.blocked_host_detected else "blocked_host_in_safe"

    record = analysis.to_dict()
    record["candidate_id"] = candidate_id
    return record


# ── Sinks by category ──────────────────────────────────────────────────

SINK_CLASSES = {
    "wp_remote_get": {"category": "GET", "redirects_followed": True},
    "wp_remote_post": {"category": "POST", "redirects_followed": True},
    "wp_remote_request": {"category": "ANY", "redirects_followed": True},
    "wp_remote_head": {"category": "HEAD", "redirects_followed": True},
    "wp_safe_remote_get": {"category": "GET_SAFE", "redirects_followed": True},
    "wp_safe_remote_post": {"category": "POST_SAFE", "redirects_followed": True},
    "wp_safe_remote_request": {"category": "ANY_SAFE", "redirects_followed": True},
    "curl_exec": {"category": "CURL", "redirects_followed": True},  # CURL can follow redirects
    "file_get_contents": {"category": "FILE_NET", "redirects_followed": False},  # file_get_contents on http URL
}


def classify_ssrf_sink(function: str) -> dict[str, str] | None:
    """Classify a function as SSRF sink or None."""
    return SINK_CLASSES.get(function)


# ── CLI ──────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-id", default="cand-test")
    parser.add_argument("--file", default="plugin.php")
    parser.add_argument("--line", type=int, default=1)
    parser.add_argument("--function", required=True, help="Remote fetch function name")
    parser.add_argument("--url", required=True, help="URL expression")
    parser.add_argument("--no-user-input", action="store_true", help="URL is not user-controlled")
    parser.add_argument("--allowlist", default=None, help="Allowlist config string")
    parser.add_argument("--no-redirects", action="store_true", help="Redirects not followed")
    args = parser.parse_args(argv)

    record = analyze_ssrf_expression(
        args.candidate_id, args.file, args.line, args.function, args.url,
        is_user_input=not args.no_user_input,
        allowlist_config=args.allowlist,
        follows_redirects=not args.no_redirects,
    )
    print(json.dumps(record, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
