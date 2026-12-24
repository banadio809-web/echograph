"""Echo tokens (Phase 3, EG-301).

A token is a deterministic, unguessable-enough marker bound to one
hypothesis, parameter, and variant. The benign variant is the token
alone. Probe variants append grammar payloads after the token so a
sink observation containing the token proves actor control, and the
text after the token proves grammar effect.
"""
from __future__ import annotations

import hashlib
from typing import Any

VARIANTS = ("benign", "quote", "comment", "boolean", "html")

_PROBE_SUFFIX = {
    "benign": "",
    "quote": "'",
    "comment": "'-- -",
    "boolean": "' OR '1'='1",
    "html": '"><svg onload=alert(1)>',
}


def make_token(hypothesis_id: str, parameter: str,
               variant: str = "benign",
               execution_id: str = "") -> str:
    if variant not in VARIANTS:
        raise ValueError("unknown token variant: " + variant)
    material = "|".join([hypothesis_id, parameter, variant,
                         execution_id])
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
    return "eg_" + digest[:16]


def probe_value(token: str, variant: str) -> str:
    if variant not in _PROBE_SUFFIX:
        raise ValueError("unknown token variant: " + variant)
    return token + _PROBE_SUFFIX[variant]


def token_set(hypothesis_id: str,
              parameters: list[str]) -> list[dict[str, Any]]:
    """Manifest echo_tokens: one entry per parameter and variant."""
    entries = []
    for parameter in parameters:
        for variant in VARIANTS:
            token = make_token(hypothesis_id, parameter, variant)
            entries.append({
                "token": token,
                "parameter": parameter,
                "variant": variant,
                "value": probe_value(token, variant),
            })
    return entries
