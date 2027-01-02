# -*- coding: utf-8 -*-
"""Generate the single policy plane artifacts from current Python sources.

Run once to migrate hand-duplicated sanitizer/sink/guard lists into JSON
(policies/echograph/pattern_policies.json + taint_lattice.json), extend
sanitizers.json with the enhanced evidence map, and (re)generate
policies/constants.py from the JSON policies.

After migration this script is the constants generator: edit JSON, then run
    python scripts/generate_policy_constants.py
"""
from __future__ import annotations
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

def dump(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, sort_keys=False) + chr(10), encoding="utf-8")

def main():
    from cog4_gates.gates import SANITIZERS_BY_CLASS, SANITIZER_EVIDENCE
    from cog4_gates.semantic_evidence import ENHANCED_SANITIZERS_BY_CLASS
    from cog3_graph.cpg_analyzer import (_SINK_PATTERNS, _SANITIZERS_BY_CLASS,
        SERVER_LOW_SOURCES, CLIENT_LOW_SOURCES, NON_AUTH_GATE_FUNCTIONS, IDOR_CLASSES)
    import cog4_gates.engines.cpg_scanner as cs
    from wp_audit_harness.echograph.candidates import OPTION_SINKS, SANITIZERS
    from wp_audit_harness.triage import _SANITIZERS as TRIAGE_SANITIZERS, _NONCE_MINT_RE, _NONCE_VERIFY_RE
    from cog3_graph.summaries import (
        _SINK_PATTERNS as SUM_SINKS,
        _GUARD_PATTERNS as SUM_GUARDS,
        _SANITIZER_RE as SUM_SAN_RE,
    )
    from wp_audit_harness.variant_miner import _ECHOGRAPH_GUARD_PATTERNS as VAR_GUARDS
    from cog4_gates.gates import PRIVESC_SINKS_RE
    from cog4_gates.taint_lattice import MASK_BITS, SANITIZER_STRIPS, SINK_MASKS, SOURCE_EXPRS

    def bits(mask):
        return [name for name, bit in sorted(MASK_BITS.items(), key=lambda kv: kv[1]) if mask & bit]

    guard_patterns = {}
    for name, rx in VAR_GUARDS:
        guard_patterns[f"variant_{name}"] = rx.pattern
    for name, rx in SUM_GUARDS:
        guard_patterns[f"summary_{name}"] = rx.pattern
    guard_patterns["triage_nonce_mint"] = _NONCE_MINT_RE.pattern
    guard_patterns["triage_nonce_verify"] = _NONCE_VERIFY_RE.pattern

    pattern_policies = {
        "schema_version": "1.0.0",
        "sources": {
            "server_low": sorted(SERVER_LOW_SOURCES),
            "client_low": sorted(CLIENT_LOW_SOURCES),
            "non_auth_gate_functions": sorted(NON_AUTH_GATE_FUNCTIONS),
            "idor_classes": sorted(IDOR_CLASSES),
        },
        "sinks_by_class": {
            "cpg_analyzer": {k: v.pattern for k, v in _SINK_PATTERNS.items()},
            "cpg_scanner": {k: [p.pattern for p in v] for k, v in cs._SINKS.items()},
        },
        "sanitizers_by_class": {
            "gates": {k: {"pattern": v[0], "evidence": v[1]} for k, v in SANITIZERS_BY_CLASS.items()},
            "cpg_analyzer": {
                k: {"pattern": v.pattern, "evidence": "cpg_sanitizer_evidence"}
                for k, v in _SANITIZERS_BY_CLASS.items()
            },
            "cpg_scanner": {
                k: {"pattern": v.pattern, "evidence": "cpg_sanitizer_evidence"}
                for k, v in cs._SANITIZER_BY_CLASS.items()
            },
        },
        "sanitizer_evidence": SANITIZER_EVIDENCE,
        "enhanced_sanitizers_by_class": ENHANCED_SANITIZERS_BY_CLASS,
        "guard_patterns": guard_patterns,
        "option_sinks": list(OPTION_SINKS),
        "sanitizer_names": {"candidates": list(SANITIZERS), "triage": list(TRIAGE_SANITIZERS)},
        "summaries_sinks": [{"kind": k, "pattern": v.pattern} for k, v in SUM_SINKS],
        "summaries_sanitizer_pattern": SUM_SAN_RE.pattern,
        "cpg_scanner_sanitizer_pattern": cs.SANITIZER_RE.pattern,
        "sink_prefilter_pattern": cs._SINK_PREFILTER_RE.pattern,
        "privilege_sink_pattern": PRIVESC_SINKS_RE.pattern,
    }
    dump(ROOT / "policies/echograph/pattern_policies.json", pattern_policies)

    dump(ROOT / "policies/echograph/taint_lattice.json", {
        "schema_version": "1.0.0",
        "mask_bits": MASK_BITS,
        "sanitizer_strips": {k: bits(v) for k, v in SANITIZER_STRIPS.items()},
        "sink_masks": {k: bits(v) for k, v in SINK_MASKS.items()},
        "source_expressions": list(SOURCE_EXPRS),
    })

    san_path = ROOT / "policies/echograph/sanitizers.json"
    san = json.loads(san_path.read_text(encoding="utf-8"))
    san["evidence_by_class"] = ENHANCED_SANITIZERS_BY_CLASS
    san.pop("evidence_by_sanitizer", None)
    dump(san_path, san)

    # --- rewrite pattern_policies + sanitizers schemas to match ---
    S = {"type": "string", "minLength": 1}
    def base(id_, title, props, req):
        return {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": id_, "title": title,
                "type": "object", "additionalProperties": False, "required": req, "properties": props}
    entry = {"type": "object", "additionalProperties": False, "required": ["pattern"],
             "properties": {"pattern": S, "evidence": {"type": "string"}}}
    pat_schema = base("https://wp-audit-harness.invalid/schemas/policies/pattern_policies.schema.json",
        "Pattern-based sanitizer/sink/guard matching policy", {
        "schema_version": {"const": "1.0.0"},
        "sources": {"type": "object", "additionalProperties": False,
            "required": ["server_low", "client_low", "non_auth_gate_functions", "idor_classes"],
            "properties": {k: {"type": "array", "items": S} for k in
                           ("server_low", "client_low", "non_auth_gate_functions", "idor_classes")}},
        "sinks_by_class": {"type": "object", "minProperties": 1, "additionalProperties": {
            "type": "object", "additionalProperties": {
                "oneOf": [S, {"type": "array", "minItems": 1, "items": S}]}}},
        "sanitizers_by_class": {
            "type": "object",
            "minProperties": 1,
            "additionalProperties": {
                "type": "object",
                "minProperties": 1,
                "additionalProperties": entry,
            },
        },
        "sanitizer_evidence": {"type": "object", "minProperties": 1, "additionalProperties": {
            "type": "object", "minProperties": 1, "additionalProperties": S}},
        "enhanced_sanitizers_by_class": {"type": "object", "minProperties": 1, "additionalProperties": {
            "type": "object", "additionalProperties": {"type": "string", "enum":
                ["clears", "does_not_clear", "basename_partial_evidence", "option_key_evidence"]}}},
        "guard_patterns": {"type": "object", "minProperties": 1, "additionalProperties": S},
        "option_sinks": {"type": "array", "minItems": 1, "items": S},
        "sanitizer_names": {"type": "object", "minProperties": 1, "additionalProperties":
            {"type": "array", "minItems": 1, "items": S}},
        "summaries_sinks": {"type": "array", "minItems": 1, "items": {
            "type": "object", "additionalProperties": False, "required": ["kind", "pattern"],
            "properties": {"kind": S, "pattern": S}}},
        "summaries_sanitizer_pattern": S,
        "cpg_scanner_sanitizer_pattern": S,
        "sink_prefilter_pattern": S,
        "privilege_sink_pattern": S,
    }, ["schema_version", "sources", "sinks_by_class", "sanitizers_by_class", "sanitizer_evidence",
        "enhanced_sanitizers_by_class", "guard_patterns", "option_sinks", "sanitizer_names",
        "summaries_sinks", "summaries_sanitizer_pattern", "cpg_scanner_sanitizer_pattern",
        "sink_prefilter_pattern", "privilege_sink_pattern"])
    dump(ROOT / "schema/policies/pattern_policies.schema.json", pat_schema)

    san_schema_path = ROOT / "schema/policies/sanitizers.schema.json"
    s = json.loads(san_schema_path.read_text(encoding="utf-8"))
    s["required"] = ["policy", "version", "sanitizers", "evidence_by_class"]
    s["properties"].pop("evidence_by_sanitizer", None)
    dump(san_schema_path, s)

    # --- manifest ---
    elig = "schema/policies/eligibility_policy.schema.json"
    manifest = {
        "schema_version": "1.0.0",
        "policies": {
            "wordfence-normal": {
                "file": "policies/wordfence-normal.json",
                "schema": elig,
                "loader": "cog2_eligibility.policy_loader:load_policy_bundle",
            },
            "wordfence-slowdown": {
                "file": "policies/wordfence-slowdown.json",
                "schema": elig,
                "loader": "cog2_eligibility.policy_loader:load_policy_bundle",
            },
            "patchstack-standard": {
                "file": "policies/patchstack-standard.json",
                "schema": elig,
                "loader": "cog2_eligibility.policy_loader:load_policy_bundle",
            },
            "patchstack-mvdp": {
                "file": "policies/patchstack-mvdp.json",
                "schema": elig,
                "loader": "cog2_eligibility.policy_loader:load_policy_bundle",
            },
            "own-bounty": {
                "file": "policies/own-bounty.json",
                "schema": "schema/policies/own_bounty.schema.json",
                "loader": "cog2_eligibility.policy_loader:load_policy_bundle",
            },
            "automattic-prefixes": {
                "file": "policies/automattic-prefixes.json",
                "schema": "schema/policies/automattic_prefixes.schema.json",
                "loader": "cog2_eligibility.policy_loader:load_policy_bundle",
            },
            "npm-scope-v2-stub": {
                "file": "policies/npm-scope-v2-stub.json",
                "schema": "schema/policies/npm_stub.schema.json",
                "loader": "cog2_eligibility.policy_loader:load_policy_bundle",
            },
            "patchstack-npm-packages": {
                "file": "policies/patchstack-npm-packages-2026-12-01.json",
                "schema": "schema/policies/npm_packages.schema.json",
                "loader": "npm_leg.scope:load_npm_scope",
            },
            "mvdp-index": {
                "file": "policies/mvdp-index.json",
                "schema": "schema/policies/mvdp_index.schema.json",
                "loader": "cog2_eligibility.policy_loader:load_mvdp_cache",
            },
            "echograph/sources": {
                "file": "policies/echograph/sources.json",
                "schema": "schema/policies/sources.schema.json",
                "loader": "policies.loader:load_echograph_policies",
            },
            "echograph/sanitizers": {
                "file": "policies/echograph/sanitizers.json",
                "schema": "schema/policies/sanitizers.schema.json",
                "loader": "policies.loader:load_echograph_policies",
            },
            "echograph/sinks": {
                "file": "policies/echograph/sinks.json",
                "schema": "schema/policies/sinks.schema.json",
                "loader": "policies.loader:load_echograph_policies",
            },
            "echograph/scope_sinks": {
                "file": "policies/echograph/scope_sinks.json",
                "schema": "schema/policies/scope_sinks.schema.json",
                "loader": "policies.loader:load_echograph_policies",
            },
            "echograph/guard_models": {
                "file": "policies/echograph/guard_models.json",
                "schema": "schema/policies/guard_models.schema.json",
                "loader": "policies.loader:load_echograph_policies",
            },
            "echograph/payload_families": {
                "file": "policies/echograph/payload_families.json",
                "schema": "schema/policies/payload_families.schema.json",
                "loader": "policies.loader:load_echograph_policies",
            },
            "echograph/pattern_policies": {
                "file": "policies/echograph/pattern_policies.json",
                "schema": "schema/policies/pattern_policies.schema.json",
                "loader": "policies.loader:load_echograph_policies",
            },
            "echograph/taint_lattice": {
                "file": "policies/echograph/taint_lattice.json",
                "schema": "schema/policies/taint_lattice.schema.json",
                "loader": "policies.loader:load_echograph_policies",
            },
        },
    }
    dump(ROOT / "policies/manifest.json", manifest)
    print("migrated pattern_policies.json, taint_lattice.json, sanitizers.json, manifest.json")

if __name__ == "__main__":
    main()
