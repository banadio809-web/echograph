"""Per-plugin coverage report for Cog7 runs (gap #6).

A plugin that never activated (missing WooCommerce/Elementor/...,
license or setup gate, fatal) must never be reported as "complete":
this module folds the activation outcome, hard dependencies declared
in the plugin header / code cues, the static contracts extracted,
and the runtime roles actually reached into one honest record.

Verdicts:
* ``complete``       - activated, dependencies present, every static
                       contract was probed as at least one privileged
                       low role (or anonymous for nopriv routes);
* ``partial``        - activated but some contracts unprobed or a
                       role account missing;
* ``not_exercised``  - never activated / dependency absent / setup
                       or license gate. The plugin's real surface was
                       NOT tested; downstream must not treat the empty
                       event stream as a clean bill of health.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence


def _normalise(slug: str) -> str:
    return slug.strip().lower().replace("_", "-")


def build_coverage_report(slug: str, version: str, *,
                          activation_status: str,
                          contracts: Sequence[Mapping[str, Any]] = (),
                          probed_actions: Sequence[str] = (),
                          roles_ok: Sequence[str] = (),
                          roles_login_failed: Sequence[str] = (),
                          active_plugins: Sequence[str] = (),
                          dependencies: Mapping[str, Any] | None = None,
                          oracle_hits: int = 0,
                          requests: int = 0) -> dict[str, Any]:
    deps = dict(dependencies or {})
    hard = sorted(str(d) for d in (deps.get("hard_dependencies") or []))
    active = {_normalise(a) for a in active_plugins}
    missing = [d for d in hard if _normalise(d) not in active]
    probed = set(probed_actions)
    contract_actions = [f"{c.get('entry_kind')}:{c.get('action')}"
                        for c in contracts if c.get("action")]
    unprobed = [a for a in contract_actions
                if a.split(":", 1)[1] not in probed
                and a not in probed]
    reasons: list[str] = []
    if activation_status != "ok":
        reasons.append(f"activation:{activation_status}")
    if missing:
        reasons.append("missing_dependencies:" + ",".join(missing))
    if roles_login_failed:
        reasons.append("role_login_failed:" + ",".join(sorted(roles_login_failed)))
    if unprobed:
        reasons.append(f"unprobed_routes:{len(unprobed)}")

    if activation_status != "ok" or missing:
        verdict = "not_exercised"
    elif unprobed or roles_login_failed:
        verdict = "partial"
    else:
        verdict = "complete"

    return {
        "schema_version": "1.0.0",
        "record_type": "echospider_coverage",
        "plugin_slug": slug,
        "plugin_version": version,
        "verdict": verdict,
        "reasons": reasons,
        "activation_status": activation_status,
        "hard_dependencies": hard,
        "missing_dependencies": missing,
        "requires_plugins_header": list(deps.get("requires_plugins") or []),
        "contracts_extracted": len(contract_actions),
        "unprobed_routes": unprobed,
        "roles_ok": sorted(set(roles_ok)),
        "roles_login_failed": sorted(set(roles_login_failed)),
        "requests_sent": requests,
        "oracle_hits": oracle_hits,
        "silent_complete": False,  # invariant: never True (see module doc)
    }