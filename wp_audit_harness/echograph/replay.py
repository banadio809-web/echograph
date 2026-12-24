"""Minimized replay (Phase 5, EG-501 to EG-504). O6.

Chooses the shortest probe variant that already produced a
breakout oracle state, replays benign control plus that probe
fresh, then greedily trims suffix characters after the token
while the live sink observation stays in a breakout state.
The token itself is never trimmed: provenance is the point.

Emits a replay bundle with exact request parameters and curl
commands against the local sandbox only.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .provenance import ProvenanceLedger
from .runner import (BREAKOUT_STATES, CONTAINED_STATES,
                     _events_since, default_transport,
                     derive_template, token_entries)
from .safety import SafetyGovernor


def _ps_quote(text: str) -> str:
    """PowerShell-safe double quoting for curl.exe arguments."""
    return '"' + text.replace("`", "``").replace('"', '`"') \
        .replace("$", "`$") + '"'


def build_curl(base_url: str, template: dict[str, Any],
               params: dict[str, str]) -> str:
    url = base_url.rstrip("/") + str(template["path"])
    parts = ["curl.exe -s -X", str(template.get("method", "POST")),
             _ps_quote(url)]
    for key in sorted(params):
        parts.append("--data-urlencode")
        parts.append(_ps_quote(key + "=" + params[key]))
    return " ".join(parts)


def choose_minimized_variant(run_result: dict[str, Any],
                             entries: dict[str, dict[str, Any]]
                             ) -> str:
    candidates = []
    for run in run_result.get("runs") or []:
        variant = run.get("variant")
        if variant == "benign" or variant not in entries:
            continue
        if set(run.get("oracle_states") or []) & BREAKOUT_STATES:
            candidates.append(
                (len(str(entries[variant]["value"])), variant))
    if not candidates:
        raise ValueError(
            "no breakout probe in prior run; nothing to replay")
    return sorted(candidates)[0][1]


def _single(hypothesis, base_url, events_file, transport, ledger,
            template, entry, value, offset):
    params = dict(template.get("params") or {})
    params[str(entry["parameter"])] = value
    url = base_url.rstrip("/") + str(template["path"])
    status, body = transport(str(template.get("method", "POST")),
                             url, params, 15.0)
    events, offset = _events_since(events_file, offset)
    observations = ledger.observe_events(
        events, plugin_slug=hypothesis.get("plugin_slug"))
    plugin_obs = [o for o in observations
                  if o.detail.get("site_scope") == "plugin"
                  and o.variant == entry["variant"]]
    states = [(o.detail.get("oracle") or {}).get("state")
              for o in plugin_obs]
    return {"status": status, "params": params,
            "oracle_states": states,
            "agent_degraded": [e.get("reason") for e in events
                               if e.get("kind") == "agent_degraded"]}, offset


def replay_minimized(hypothesis: dict[str, Any],
                     run_result: dict[str, Any], base_url: str,
                     events_path: str | Path,
                     transport=None,
                     ledger_path: str | Path | None = None,
                     max_trim_attempts: int = 12) -> dict[str, Any]:
    SafetyGovernor().check_target(base_url)
    transport = transport or default_transport
    template = derive_template(hypothesis)
    entries = {e["variant"]: e for e in token_entries(hypothesis)}
    variant = choose_minimized_variant(run_result, entries)
    ledger = ProvenanceLedger(ledger_path)
    for entry in entries.values():
        ledger.issue(str(hypothesis.get("hypothesis_id")), entry)
    events_file = Path(events_path)
    offset = events_file.stat().st_size if events_file.exists() else 0

    benign_entry = entries["benign"]
    benign, offset = _single(
        hypothesis, base_url, events_file, transport, ledger,
        template, benign_entry, str(benign_entry["value"]), offset)

    probe_entry = entries[variant]
    token = str(probe_entry["token"])
    value = str(probe_entry["value"])
    probe, offset = _single(
        hypothesis, base_url, events_file, transport, ledger,
        template, probe_entry, value, offset)
    reproduced = bool(set(probe["oracle_states"]) & BREAKOUT_STATES)

    trim_attempts = []
    while reproduced and len(trim_attempts) < max_trim_attempts:
        if not value.startswith(token) or len(value) <= len(token):
            break
        candidate = value[:-1]
        attempt, offset = _single(
            hypothesis, base_url, events_file, transport, ledger,
            template, probe_entry, candidate, offset)
        accepted = bool(set(attempt["oracle_states"])
                        & BREAKOUT_STATES)
        trim_attempts.append({"value": candidate,
                              "oracle_states":
                                  attempt["oracle_states"],
                              "accepted": accepted})
        if not accepted:
            break
        value = candidate
        probe = attempt

    benign_contained = bool(
        set(benign["oracle_states"]) & CONTAINED_STATES)
    final_breakout = bool(set(probe["oracle_states"])
                          & BREAKOUT_STATES)
    o6_supported = benign_contained and reproduced and final_breakout
    prior = run_result.get("obligations") or {}
    prior_supported = all(
        (prior.get(code) or {}).get("status") == "supported"
        for code in ("O1", "O2", "O3", "O4", "O5"))
    return {
        "hypothesis_id": hypothesis.get("hypothesis_id"),
        "plugin_slug": hypothesis.get("plugin_slug"),
        "template": template,
        "benign": {"parameter": benign_entry["parameter"],
                   "value": benign_entry["value"],
                   "oracle_states": benign["oracle_states"],
                   "curl": build_curl(base_url, template,
                                      benign["params"])},
        "minimized_probe": {
            "variant": variant,
            "parameter": probe_entry["parameter"],
            "token": token,
            "value": value,
            "oracle_states": probe["oracle_states"],
            "trim_attempts": trim_attempts,
            "curl": build_curl(base_url, template, probe["params"]),
        },
        "O6": {"status": "supported" if o6_supported
               else "unsupported",
               "evidence": (
                   "benign contained and minimized probe "
                   + repr(value) + " reproduced breakout "
                   + ",".join(probe["oracle_states"])
                   if o6_supported else
                   "replay did not reproduce contained benign "
                   "plus breakout probe")},
        "verdict": ("confirmed" if o6_supported and prior_supported
                    else run_result.get("verdict", "inconclusive")),
    }
