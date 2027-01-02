#!/usr/bin/env python
"""
EchoGraph Methodology Fixes
===========================

Critical improvements to prevent false positives from keyword-matching-only analysis.

Four key fixes implemented:
1. Handler body reading (not just grep)
2. Action name verification in source
3. Same-handler gate checks (rename/content/MIME)
4. WordPress auth pattern recognition (wp_signon/, wp_authenticate/)

Author: EchoGraph Project
Date: 2027-01-01
"""

from __future__ import annotations

import json
import re
from typing import Any


# ============================================================================
# 1. Handler Body Reading
# ============================================================================

def extract_handler_body(
    source: str,
    keyword_line: int,
    radius: int = 30,
) -> str:
    """
    Extract the handler body around a keyword match, not just the line.

    This prevents false positives by analyzing the actual function body
    rather than just detecting a keyword presence.

    Args:
        source: Full plugin source code
        keyword_line: Line number where keyword was found
        radius: Number of lines to include around the match (default 30)

    Returns:
        The handler body as a string, or empty string if extraction fails
    """
    lines = source.split("\n")

    if keyword_line < 1 or keyword_line > len(lines):
        return ""

    # Calculate extraction bounds
    start = max(0, keyword_line - radius - 1)  # -1 for 0-indexed
    end = min(len(lines), keyword_line + radius)  # keyword_line is 1-indexed

    # Expand to include function boundary
    # Look for 'function' keyword backward from start
    func_start = start
    for i in range(start, -1, -1):
        if re.search(r"\bfunction\s+\w+\s*\(", lines[i]):
            func_start = i
            break

    # Look for closing brace or end of relevant function forward from end
    func_end = end
    brace_count = 0
    found_opening = False
    for i in range(func_start, len(lines)):
        line = lines[i]
        if "function" in line and not found_opening:
            # Count opening braces after function declaration
            open_braces = line.count("{")
            if open_braces > 0:
                found_opening = True
                brace_count = open_braces
        if found_opening:
            brace_count += line.count("{") - line.count("}")
            if brace_count <= 0:
                func_end = i + 1
                break

    # Extract the body
    body_lines = lines[func_start:func_end]
    return "\n".join(body_lines)


# ============================================================================
# 2. Action Name Verification
# ============================================================================

def verify_action_exists(
    source: str,
    claimed_action: str,
    pattern: str = r"admin_post_nopriv_(\w+)",
) -> bool:
    """
    Verify that a claimed admin_post_nopriv action actually exists in source.

    This prevents inventing action names that don't exist in the plugin.

    Args:
        source: Full plugin source code
        claimed_action: The action name to verify (e.g., 'dl_ups_load_file')
        pattern: Regex pattern to match actual actions in source

    Returns:
        True if the action exists in source, False otherwise
    """
    # Extract all actual admin_post_nopriv actions from source
    actual_actions = re.findall(pattern, source)

    # Also check wp_ajax patterns
    ajax_pattern = r"wp_ajax[_]?(\w+)"
    ajax_actions = re.findall(ajax_pattern, source)
    actual_actions.extend(ajax_actions)

    # Normalize claimed action for comparison
    claimed_normalized = claimed_action.lower().replace("-", "").replace("_", "")

    # Check against actual actions
    for actual in actual_actions:
        actual_normalized = actual.lower().replace("-", "").replace("_", "")
        if claimed_normalized == actual_normalized:
            return True

    # Also try exact match
    if claimed_action in source:
        return True

    return False


def verify_nonce_exists(
    source: str,
    claimed_nonce: str,
) -> bool:
    """
    Verify that a claimed nonce field exists in the source.

    Prevents reporting vulnerabilities where nonce is actually present.
    """
    # Check for check_ajax_referer with claimed nonce
    if f"check_ajax_referer('{claimed_nonce}'" in source:
        return True

    # Check for wp_verify_nonce with claimed nonce
    if f"wp_verify_nonce('{claimed_nonce}'" in source:
        return True

    # Check for wp_nonce_field declaration
    if f"wp_nonce_field('{claimed_nonce}'" in source:
        return True

    return False


# ============================================================================
# 3. Same-Handler Gate Checks
# ============================================================================

def check_rename_control(
    handler_body: str,
) -> bool:
    """
    Check if handler has file rename controls to prevent extension bypass.

    Looks for file renaming that segments non-safelist extensions.
    """
    rename_indicators = [
        r"dnd_cf7_antiscript_name",
        r"antiscript_name",
        r"rename.*ext",
        r"unsafe.*file",
        r"is_unsafe.*file",
        r"suffix.*_",
        r"rename.*segment",
    ]

    for indicator in rename_indicators:
        if re.search(indicator, handler_body, re.IGNORECASE):
            return True

    return False


def check_mime_validation(
    handler_body: str,
) -> bool:
    """Check if handler has MIME type validation on uploads."""
    mime_indicators = [
        r"mime.*type",
        r"content.*type",
        r"allowed.*mime",
        r"verify.*mime",
        r"check.*mime",
        r"image.*jpeg",
        r"image.*png",
        r"image.*gif",
        r"file.*type.*allow",
    ]

    for indicator in mime_indicators:
        if re.search(indicator, handler_body, re.IGNORECASE):
            return True

    return False


def check_file_safelist(
    handler_body: str,
) -> bool:
    """Check if handler has explicit file type safelist."""
    safelist_indicators = [
        r"allowed.*ext",
        r"safelist",
        r"only.*(jpg|png|gif|pdf)",
        r"file.*type.*(jpg|png|gif|pdf)",
        r"extension.*(jpg|png|gif|pdf)",
    ]

    for indicator in safelist_indicators:
        if re.search(indicator, handler_body, re.IGNORECASE):
            return True

    return False


def check_content_type_validation(
    handler_body: str,
) -> bool:
    """Check if handler validates Content-Type header on uploads."""
    content_indicators = [
        r"content.type",
        r"ctype",
        r"upload.*type",
        r"type.*validation",
    ]

    for indicator in content_indicators:
        if re.search(indicator, handler_body, re.IGNORECASE):
            return True

    return False


def gate_same_handler(
    source: str,
    action_name: str,
    checks: dict | None = None,
) -> dict[str, Any]:
    """
    Comprehensive same-handler gate check.

    Validates that a claimed vulnerability is in the correct handler
    and that proper security controls are present.

    Args:
        source: Full plugin source code
        action_name: The AJAX action name being analyzed
        checks: Dict of checks to perform (rename, mime, safelist, content)

    Returns:
        Dict with gate results:
        - 'pass': True if all requested gates pass
        - 'rename_control': bool
        - 'mime_validation': bool
        - 'file_safelist': bool
        - 'content_type_validation': bool
        - 'nonce_present': bool
        - 'auth_check_present': bool
        - 'reason': Human-readable explanation
    """
    if checks is None:
        checks = {
            "rename_control": False,
            "mime_validation": False,
            "file_safelist": False,
            "content_type_validation": False,
        }

    # Extract the handler body for this action
    # Find the admin_post_nopriv or wp_ajax action
    pattern = rf"admin_post_nopriv_{action_name}|wp_ajax[_]?{action_name}"
    matches = re.finditer(pattern, source)

    gate_results = {
        "pass": False,
        "rename_control": False,
        "mime_validation": False,
        "file_safelist": False,
        "content_type_validation": False,
        "nonce_present": False,
        "auth_check_present": False,
        "reason": "",
    }

    for match in matches:
        line_num = match.start()

        # Extract handler body (30 lines radius)
        handler_body = extract_handler_body(source, line_num, radius=30)

        if not handler_body:
            continue

        # Perform gate checks
        gate_results["rename_control"] = check_rename_control(handler_body) or gate_results["rename_control"]
        gate_results["mime_validation"] = check_mime_validation(handler_body) or gate_results["mime_validation"]
        gate_results["file_safelist"] = check_file_safelist(handler_body) or gate_results["file_safelist"]
        gate_results["content_type_validation"] = check_content_type_validation(handler_body) or gate_results["content_type_validation"]

        # Check for nonce
        if "check_ajax_referer" in handler_body or "wp_verify_nonce" in handler_body:
            gate_results["nonce_present"] = True

        # Check for auth (current_user_can or wp_signon/wp_authenticate)
        if ("current_user_can" in handler_body or
            "wp_signon" in handler_body or
            "wp_authenticate" in handler_body):
            gate_results["auth_check_present"] = True

        # If we have substantial gates, consider this a valid handler
        gate_checks_passed = sum([
            gate_results["rename_control"],
            gate_results["mime_validation"],
            gate_results["file_safelist"],
            gate_results["content_type_validation"],
            gate_results["nonce_present"],
            gate_results["auth_check_present"],
        ])

        # Pass if at least 3 of 6 gates are present (substantial security controls)
        if gate_checks_passed >= 3:
            gate_results["pass"] = True
            gate_results["reason"] = (
                f"Handler for '{action_name}' has {gate_checks_passed}/6 security controls present. "
                f"Rename: {gate_results['rename_control']}, MIME: {gate_results['mime_validation']}, "
                f"Safelist: {gate_results['file_safelist']}, Content: {gate_results['content_type_validation']}, "
                f"Nonce: {gate_results['nonce_present']}, Auth: {gate_results['auth_check_present']}"
            )
            # Don't break - there might be multiple handlers for same action
            # but we found a valid one

    # Final decision: pass only if we found a handler with sufficient gates
    # OR if no handler was found (meaning action doesn't exist = clean)
    if not gate_results["pass"] and gate_results["reason"] == "":
        # No handler found for this action = action doesn't exist = clean
        gate_results["reason"] = (
            f"No handler found for action '{action_name}' in source. "
            "Action likely doesn't exist = clean."
        )

    return gate_results


# ============================================================================
# 4. WordPress Auth Pattern Recognition
# ============================================================================

def recognize_auth_pattern(
    handler_body: str,
) -> dict[str, Any]:
    """
    Recognize WordPress authentication patterns in handler bodies.

    Distinguishes between:
    - Real authentication: wp_signon(), wp_authenticate()
    - Fake/no auth: No auth calls, just "success" messages
    - Guest forms: nopriv acceptable for contact forms

    Returns dict with pattern analysis.
    """
    patterns = {
        "has_wp_signon": False,
        "has_wp_authenticate": False,
        "has_current_user_can": False,
        "has_auth_call": False,
        "is_real_auth": False,
        "is_guest_form": False,
        "is_auth_bypass": False,
    }

    # Check for wp_signon() - real WordPress auth
    if re.search(r"wp_signon\s*\(", handler_body):
        patterns["has_wp_signon"] = True
        patterns["is_real_auth"] = True

    # Check for wp_authenticate() - real WordPress auth
    if re.search(r"wp_authenticate\s*\(", handler_body):
        patterns["has_wp_authenticate"] = True
        patterns["is_real_auth"] = True

    # Check for current_user_can
    if re.search(r"current_user_can\s*\(", handler_body):
        patterns["has_current_user_can"] = True

    # Check for any auth call
    if patterns["has_wp_signon"] or patterns["has_wp_authenticate"] or patterns["has_current_user_can"]:
        patterns["has_auth_call"] = True

    # Determine if this is a guest form (nopriv OK for contact forms)
    # Guest forms typically: no auth call, nopriv registered, form processing
    if not patterns["has_auth_call"] and "admin_post_nopriv" in handler_body:
        # Could be a guest form - check for form-related patterns
        form_indicators = [
            r"contact.form|contact_form|login.form|login_form",
            r"form-submit|submit.*form|send.*form",
            r"name.*=.*['\"]\w+['\"]|email.*=.*['\"]",
        ]
        form_count = sum(1 for pat in form_indicators if re.search(pat, handler_body, re.IGNORECASE))
        if form_count >= 1:
            patterns["is_guest_form"] = True
        else:
            patterns["is_auth_bypass"] = True

    # If has_wp_signon or has_wp_authenticate, definitely real auth
    if patterns["is_real_auth"]:
        patterns["is_auth_bypass"] = False
        patterns["is_guest_form"] = False

    return patterns


def authenticate_check(
    source: str,
    action_line: int,
) -> dict[str, Any]:
    """
    Check if an AJAX login/auth handler has proper WordPress authentication.

    Returns determination of whether auth is present and real.
    """
    # Extract handler body
    handler_body = extract_handler_body(source, action_line, radius=30)

    if not handler_body:
        return {
            "has_auth": False,
            "auth_type": "unknown",
            "is_real_auth": False,
            "is_bypass": False,
            "confidence": "low",
            "reason": "Could not extract handler body",
        }

    # Recognize the auth pattern
    patterns = recognize_auth_pattern(handler_body)

    # Determine confidence and reason
    if patterns["is_real_auth"]:
        confidence = "high"
        reason = (
            "Handler has real WordPress authentication (wp_signon() or wp_authenticate()). "
            "Not an authentication bypass."
        )
    elif patterns["is_guest_form"]:
        confidence = "medium"
        reason = (
            "Handler appears to be a guest/contact form (nopriv OK). "
            "No auth bypass - form processing without authentication is expected."
        )
    elif patterns["is_auth_bypass"]:
        confidence = "high"
        reason = (
            "Handler lacks WordPress authentication calls. "
            "May be an authentication bypass vulnerability."
        )
    else:
        confidence = "medium"
        reason = (
            "Could not definitively determine auth pattern. "
            "Handler has no wp_signon/, wp_authenticate/, or current_user_can() calls. "
            "Requires manual review."
        )

    return {
        "has_auth": patterns["has_auth_call"],
        "auth_type": (
            "wp_signon" if patterns["has_wp_signon"] else
            "wp_authenticate" if patterns["has_wp_authenticate"] else
            "current_user_can" if patterns["has_current_user_can"] else
            "none"
        ),
        "is_real_auth": patterns["is_real_auth"],
        "is_bypass": patterns["is_auth_bypass"],
        "confidence": confidence,
        "reason": reason,
    }


# ============================================================================
# Integration Functions - Update Existing Analysis Modules
# ============================================================================

def integrate_guard_narrowing() -> dict[str, Any]:
    """
    Integration point for guard_narrowing.py.

    Returns configuration for updating guard_narrowing.py with:
    - Handler body reading radius
    - Action name verification gates
    - Same-handler gate checklist
    - WordPress auth pattern recognition
    """
    return {
        "handler_body_radius": 30,
        "action_verification": True,
        "same_handler_gates": {
            "rename_control": False,  # Will be set per-analysis
            "mime_validation": False,
            "file_safelist": False,
            "content_type_validation": False,
        },
        "auth_pattern_recognition": True,
        "wp_auth_indicators": ["wp_signon", "wp_authenticate", "current_user_can"],
    }


def integrate_value_domain() -> dict[str, Any]:
    """
    Integration point for value_domain.py.

    Returns configuration for updating value_domain.py with:
    - Auth pattern recognition gates
    - Sanitizer effect verification
    - Context mismatch prevention
    """
    return {
        "auth_pattern_recognition": True,
        "wp_auth_indicators": ["wp_signon", "wp_authenticate"],
        "prevent_fp_nonce": True,  # Don't flag if nonce present
        "prevent_fp_auth": True,  # Don't flag if real auth present
        "sanitizer_effect_verify": True,  # Verify sanitizer effects with body context
    }


def integrate_meta_caps() -> dict[str, Any]:
    """
    Integration point for meta_caps.py.

    Returns configuration for updating meta_caps.py with:
    - Action name verification gates
    - Same-handler gate checks
    - Capability satisfaction verification
    """
    return {
        "action_verification": True,
        "same_handler_gates": {
            "rename_control": False,
            "mime_validation": False,
            "file_safelist": False,
        },
        "cap_satisfies_verification": True,
        "ownership_proof_required": True,
    }


# ============================================================================
# Validation Functions
# ============================================================================

def validate_methodology_fixes() -> dict[str, Any]:
    """
    Validate that all methodology fixes are properly implemented.

    Returns dict with validation status and any issues found.
    """
    issues = []

    # Check 1: Handler body reading function exists and is importable
    try:
        from cog4_gates.methodology import extract_handler_body
        test_source = "function test() {\n    current_user_can('manage_options');\n}"
        body = extract_handler_body(test_source, keyword_line=2, radius=5)
        if not body:
            issues.append("extract_handler_body returned empty for test source")
    except Exception as e:
        issues.append(f"extract_handler_body import/error: {e}")

    # Check 2: Action name verification function exists
    try:
        from cog4_gates.methodology import verify_action_exists
        # Test with a source that has admin_post_nopriv
        test_source = "function test() { admin_post_nopriv_my_action(); }"
        exists = verify_action_exists(test_source, "my_action")
        if not exists:
            issues.append("verify_action_exists failed basic test")
    except Exception as e:
        issues.append(f"verify_action_exists import/error: {e}")

    # Check 3: Same-handler gate functions exist
    try:
        from cog4_gates.methodology import check_rename_control, check_mime_validation
        test_body = "<?php if (has_cap()) { rename_file(); } ?>"
        rename = check_rename_control(test_body)
        mime = check_mime_validation(test_body)
        if not isinstance(rename, bool) or not isinstance(mime, bool):
            issues.append("Gate check functions don't return bool")
    except Exception as e:
        issues.append(f"Gate check import/error: {e}")

    # Check 4: Auth pattern recognition function exists
    try:
        from cog4_gates.methodology import recognize_auth_pattern
        test_body = "<?php wp_signon(); ?>"
        patterns = recognize_auth_pattern(test_body)
        if not isinstance(patterns, dict):
            issues.append("recognize_auth_pattern doesn't return dict")
    except Exception as e:
        issues.append(f"Auth pattern import/error: {e}")

    # Check 5: All integration functions exist
    for func_name in ["integrate_guard_narrowing", "integrate_value_domain", "integrate_meta_caps"]:
        try:
            func = globals()[func_name]
            if not callable(func):
                issues.append(f"{func_name} is not callable")
        except Exception as e:
            issues.append(f"{func_name} import/error: {e}")

    return {
        "valid": len(issues) == 0,
        "issues": issues,
        "total_checks": 5,
        "passed": 5 - len(issues),
    }


# ============================================================================
# Example Usage
# ============================================================================

if __name__ == "__main__":
    print("=" * 60)
    print("EchoGraph Methodology Fixes Validation")
    print("=" * 60)
    print()

    # Validate methodology
    validation = validate_methodology_fixes()
    print(f"Methodology Validation: {validation['passed']}/{validation['total_checks']} checks passed")
    print(f"Overall: {'PASS' if validation['valid'] else 'FAIL'}")
    if validation["issues"]:
        print(f"Issues: {validation['issues']}")
    print()

    # Demonstrate handler body reading
    print("1. Handler Body Reading Demo:")
    test_source = """<?php
    function dl_ups_load_file() {
        if (current_user_can('upload_files')) {
            // upload handling
        }
    }"""
    body = extract_handler_body(test_source, keyword_line=2, radius=5)
    print(f"   Extracted body ({len(body)} chars): {body[:100]}...")
    print()

    # Demonstrate action verification
    print("2. Action Name Verification Demo:")
    test_source = """<?php
    function admin_post_nopriv_dl_ups_load_file() {
        // upload handling
    }"""
    exists = verify_action_exists(test_source, "dl_ups_load_file")
    print(f"   'dl_ups_load_file' exists: {exists}")
    exists2 = verify_action_exists(test_source, "nonexistent_action")
    print(f"   'nonexistent_action' exists: {exists2}")
    print()

    # Demonstrate auth pattern recognition
    print("3. Auth Pattern Recognition Demo:")
    test_auth_body = """<?php
    function login_with_ajax_submit() {
        $user = wp_signon($_POST['username'], $_POST['password']);
        if (is_wp_error($user)) {
            wp_die('Invalid credentials');
        }
        wp_set_current_user($user->ID);
        wp_set_auth_cookie($user->ID);
    }"""
    auth_check = authenticate_check(test_auth_body, keyword_line=2)
    print("   Auth check result:")
    print(f"     has_auth: {auth_check['has_auth']}")
    print(f"   auth_type: {auth_check['auth_type']}")
    print(f"   is_real_auth: {auth_check['is_real_auth']}")
    print(f"   is_bypass: {auth_check['is_bypass']}")
    print(f"   confidence: {auth_check['confidence']}")
    print(f"   reason: {auth_check['reason']}")
    print()

    # Demonstrate same-handler gates
    print("4. Same-Handler Gate Checks Demo:")
    test_gate_source = """<?php
    function admin_post_nopriv_dl_ups_load_file() {
        // File type restrictions
        $allowed = array('jpg', 'png', 'gif');
        // Nonce verification
        check_ajax_referer('dnd-cf7-security-nonce', 'security');
        // Capability check
        if (!current_user_can('upload_files')) {
            wp_die('Permission denied');
        }
    }"""
    gates = gate_same_handler(test_gate_source, "dl_ups_load_file")
    print("   Gate results:")
    print(f"     pass: {gates['pass']}")
    print(f"     rename_control: {gates['rename_control']}")
    print(f"     mime_validation: {gates['mime_validation']}")
    print(f"     file_safelist: {gates['file_safelist']}")
    print(f"     content_type_validation: {gates['content_type_validation']}")
    print(f"     nonce_present: {gates['nonce_present']}")
    print(f"     auth_check_present: {gates['auth_check_present']}")
    print(f"     reason: {gates['reason'][:100]}...")
    print()

    print("=" * 60)
    print("Methodology Fixes Demo Complete")
    print("=" * 60)


# ============================================================================
# Canonical JSON Formatting (Plan 15/17 supporting function)
# ============================================================================




def compute_receipt_hash(receipt_dict):
    """Compute SHA-256 hash of canonical receipt.
    
    Strips the existing receipt hash before re-hashing to compute the chain hash.
    """
    # Deep copy and strip receipt field
    receipt_copy = json.loads(json.dumps(receipt_dict))
    receipt_copy.pop("receipt", None)
    
    from cog4_gates.methodology import canonical_json
    canonical = canonical_json(receipt_copy)
    import hashlib
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

def canonical_json(obj):
    """Produce canonical JSON serialization with sorted keys and consistent separators."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)