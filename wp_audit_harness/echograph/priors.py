"""Prior scoring for EchoGraph hypotheses (EG-107).

Score is risk x uncertainty x novelty, shaped so a certain,
low-risk hypothesis does not crowd out an uncertain, high-risk
one. Priors rank work. They never decide verdicts.
"""
from __future__ import annotations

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
