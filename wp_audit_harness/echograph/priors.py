"""Prior scoring for EchoGraph hypotheses (EG-107).

Score is risk x uncertainty x novelty, shaped so a certain,
low-risk hypothesis does not crowd out an uncertain, high-risk
one. Priors rank work. They never decide verdicts.
"""
from __future__ import annotations

import math

CLASS_RISK = {
    "sqli": 1.0, "command_injection": 1.0, "file_inclusion": 0.95,
    "unsafe_deserialization": 0.95, "ssrf": 0.9,
    "unauthorized_state_write": 0.9, "path_traversal": 0.85,
    "xss": 0.8, "csrf": 0.7, "open_redirect": 0.5,
    "header_injection": 0.5,
}

ACTOR_EXPOSURE = {
    "anonymous": 1.0, "subscriber": 0.85, "contributor": 0.7,
    "author": 0.55, "editor": 0.4, "administrator": 0.2,
    "cron": 0.5, "cli": 0.1,
}


def risk(vuln_class: str, actor: str) -> float:
    return round(CLASS_RISK.get(vuln_class, 0.6)
                 * ACTOR_EXPOSURE.get(actor, 0.5), 4)


def uncertainty(callback_state: str = "resolved",
                guard_expectation: str = "unknown",
                sanitizer_effect: str = "unknown",
                storage_hops: int = 0) -> float:
    value = 0.35
    if callback_state in ("dynamic", "unknown"):
        value += 0.25
    if guard_expectation == "unknown":
        value += 0.15
    if sanitizer_effect in ("unknown", "none"):
        value += 0.15
    if storage_hops:
        value += 0.1
    return round(min(value, 1.0), 4)


def score(risk_value: float, uncertainty_value: float,
          novelty: float = 0.5) -> float:
    novelty = max(0.0, min(float(novelty), 1.0))
    return round(risk_value * (0.35 + 0.65 * uncertainty_value)
                 * (0.5 + 0.5 * novelty), 4)


def expected_value(inputs: dict) -> dict:
    """Compute an explainable payout-per-effort score when inputs are known.

    Missing inputs stay explicit and produce no monetary score. A static
    confidence may be used as a clearly labeled uncalibrated proxy, but never
    as eligibility, evidence, or proof.
    """
    route = inputs.get("program_decision")
    route_allowed = route in {
        "ROUTE_PATCHSTACK", "ROUTE_WORDFENCE", "ROUTE_OWN_PROGRAM",
        "ROUTE_HACKERONE",
    }
    scope = inputs.get("research_scope")
    scope_factor = {"in_scope": 1.0, "in_scope_weak": 0.5}.get(scope)
    payout = inputs.get("payout_band")
    payout_low = payout_high = None
    if isinstance(payout, dict):
        try:
            payout_low = float(payout["low"])
            payout_high = float(payout["high"])
        except (KeyError, TypeError, ValueError):
            payout_low = payout_high = None
        if payout_low is not None and (
                not math.isfinite(payout_low)
                or not math.isfinite(payout_high)
                or payout_low < 0 or payout_high < payout_low):
            raise ValueError("payout band must be non-negative and ordered")

    probability = inputs.get("detector_reliability")
    probability_source = "held_out_calibration"
    calibration_ref = inputs.get("calibration_ref")
    calibration_split = inputs.get("calibration_split")
    calibrated = bool(
        probability is not None and calibration_ref
        and calibration_split == "held_out")
    if probability is None:
        probability = inputs.get("static_confidence")
        probability_source = "uncalibrated_static_confidence"
    elif not calibrated:
        probability_source = "unverified_detector_reliability"
    else:
        probability_source = str(calibration_ref)
    if probability is not None:
        probability = float(probability)
        if not math.isfinite(probability) or not 0 <= probability <= 1:
            raise ValueError("probability inputs must be between 0 and 1")

    duplicate = inputs.get("duplicate_probability")
    rejection = inputs.get("rejection_probability")
    if duplicate is not None:
        duplicate = float(duplicate)
        if not math.isfinite(duplicate) or not 0 <= duplicate <= 1:
            raise ValueError("duplicate_probability must be between 0 and 1")
    if rejection is not None:
        rejection = float(rejection)
        if not math.isfinite(rejection) or not 0 <= rejection <= 1:
            raise ValueError("rejection_probability must be between 0 and 1")

    proof_minutes = inputs.get("proof_minutes")
    package_minutes = inputs.get("package_minutes")
    effort_minutes = None
    if proof_minutes is not None and package_minutes is not None:
        proof_minutes = float(proof_minutes)
        package_minutes = float(package_minutes)
        if (not math.isfinite(proof_minutes)
                or not math.isfinite(package_minutes)
                or proof_minutes < 0 or package_minutes < 0):
            raise ValueError("effort minutes cannot be negative")
        effort_minutes = proof_minutes + package_minutes

    pending = inputs.get("pending_report_slots")
    capacity = inputs.get("pending_report_capacity")
    capacity_multiplier = None
    if pending is not None and capacity is not None:
        pending, capacity = float(pending), float(capacity)
        if (not math.isfinite(pending) or not math.isfinite(capacity)
                or pending < 0 or capacity <= 0):
            raise ValueError("pending slots must be non-negative and capacity positive")
        capacity_multiplier = 1.0 + pending / capacity

    unknowns = []
    required = {
        "program_decision": route is not None,
        "research_scope": scope is not None,
        "payout_band": payout_low is not None and payout_high is not None,
        "payout_currency": bool(isinstance(payout, dict)
                                and payout.get("currency")),
        "probability_real": probability is not None,
        "duplicate_probability": duplicate is not None,
        "rejection_probability": rejection is not None,
        "proof_and_package_minutes": effort_minutes is not None,
        "pending_report_capacity": capacity_multiplier is not None,
    }
    unknowns.extend(name for name, known in required.items() if not known)
    unknown_provenance = [
        key for key in (
            "duplicate_probability_source", "rejection_probability_source",
            "payout_source", "effort_source", "capacity_source")
        if not inputs.get(key)]
    hold_reasons = []
    if route in ("PARK", "NEITHER", "ROUTE_NONE"):
        hold_reasons.append("Cog 2 has no eligible route; ranking cannot override it")
    elif route is None:
        hold_reasons.append("Cog 2 route is unknown")
    elif not route_allowed:
        hold_reasons.append("Cog 2 route value is unrecognized")
    if scope is not None and scope_factor is None:
        hold_reasons.append("research scope does not admit this candidate")
    elif scope is None:
        hold_reasons.append("research-scope gate is unknown")
    if not calibrated and probability is not None:
        hold_reasons.append(
            "realness probability lacks a held-out calibration reference")
    if effort_minutes == 0:
        hold_reasons.append("proof and package effort is zero; score is undefined")

    score_value = None
    expected_value_low = expected_value_high = None
    if (not unknowns and route_allowed and effort_minutes > 0
            and scope_factor is not None and scope_factor > 0):
        survival = probability * (1.0 - duplicate) * (1.0 - rejection)
        expected_value_low = payout_low * survival
        expected_value_high = payout_high * survival
        payout_midpoint = (payout_low + payout_high) / 2.0
        score_value = (payout_midpoint * survival * scope_factor
                       / effort_minutes / capacity_multiplier)

    return {
        "model_version": "expected-value-v1",
        "vuln_class": inputs.get("vuln_class"),
        "attacker_role": inputs.get("attacker_role"),
        "eligible_install_band": inputs.get("eligible_install_band"),
        "score": round(score_value, 6) if score_value is not None else None,
        "expected_value_low": (round(expected_value_low, 2)
                               if expected_value_low is not None else None),
        "expected_value_high": (round(expected_value_high, 2)
                                if expected_value_high is not None else None),
        "currency": payout.get("currency") if isinstance(payout, dict) else None,
        "program_decision": route,
        "research_scope": scope,
        "scope_factor": scope_factor,
        "probability_real": probability,
        "probability_source": probability_source,
        "calibrated": calibrated,
        "calibration_ref": calibration_ref,
        "calibration_split": calibration_split,
        "duplicate_probability": duplicate,
        "rejection_probability": rejection,
        "payout_band": payout if isinstance(payout, dict) else None,
        "proof_minutes": proof_minutes,
        "package_minutes": package_minutes,
        "effort_minutes": effort_minutes,
        "pending_report_slots": pending,
        "pending_report_capacity": capacity,
        "capacity_multiplier": capacity_multiplier,
        "unknown_inputs": unknowns,
        "unknown_provenance": unknown_provenance,
        "hold_reasons": hold_reasons,
        "verdict_authority": "ranking only; Cog 2 eligibility and lab proof are separate",
    }
