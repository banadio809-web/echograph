"""Hypothesis compiler (Phase 1, EG-101 to EG-108).

Input is a normalized candidate record: one static source-to-sink
path, as produced by mapping cog3 graph output or cog4 gate
findings into schema/echograph/candidate.schema.json. The mapping
adapters are deliberately separate from this compiler so cog3 and
cog4 internals can change without touching compilation logic.

Compilation proposes hypotheses. It never refutes them. A
candidate with a context-correct sanitizer or a dominating guard
still compiles, with a lower prior, because refutation requires
dynamic reach plus control plus no effect.
"""
from __future__ import annotations

import argparse
import copy
import json
import math
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import priors
from .models import CLASSES, Hypothesis
from .recipes import build_request_recipe
from ..source_evidence import extract_source_evidence
from .receipts import hash_input, make_receipt
from .tokens import token_set

COMPILER_VERSION = "0.1.0"

SINK_KIND_TO_CLASS = {
    "sql": "sqli", "html": "xss", "state_write": "unauthorized_state_write",
    "ssrf": "ssrf", "deserialization": "unsafe_deserialization",
    "command": "command_injection", "path": "path_traversal",
    "redirect": "open_redirect", "header": "header_injection",
}

STORAGE_WRITERS = ("update_option", "update_user_meta", "update_post_meta",
                   "set_transient", "add_option", "add_user_meta")

OBLIGATION_TEXT = {
    "O1": "Entrypoint reachable by actor",
    "O2": "Source controlled by actor",
    "O3": "Sink reached with provenance",
    "O4": "Context grammar or state effect",
    "O5": "Differential causality",
    "O6": "Minimized replay",
}

DIFFERENTIALS = {
    "sqli": ["benign_vs_probe"],
    "xss": ["benign_vs_probe", "writer_vs_reader"],
    "unauthorized_state_write": ["benign_vs_probe", "actor", "nonce"],
    "csrf": ["nonce_valid_vs_absent_vs_invalid", "actor"],
}


@dataclass
class CompileResult:
    hypotheses: list[Hypothesis] = field(default_factory=list)
    obligations: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    stats: dict[str, Any] = field(default_factory=dict)
    receipt: dict[str, Any] = field(default_factory=dict)
    output_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "obligations": self.obligations,
            "stats": self.stats,
            "output_hash": self.output_hash,
            "receipt": self.receipt,
        }


def load_policies(policy_dir: str | Path) -> dict[str, Any]:
    """Load EchoGraph policies fail-closed via the single policy plane.

    Delegates to policies.loader.load_echograph_policies, which validates
    every file against schema/policies/*.schema.json; a typo'd key or a
    missing required key raises PolicyValidationError instead of being
    silently ignored. Legacy keys (versions, sink_by_target,
    sanitizer_by_fn, family_by_context) are preserved.
    """
    from policies.loader import PolicyLoadError, PolicyValidationError
    from policies.loader import load_echograph_policies

    try:
        return load_echograph_policies(policy_dir)
    except (PolicyLoadError, PolicyValidationError):
        raise
    except Exception as exc:
        raise PolicyLoadError(
            "Failed to load EchoGraph policies from " + str(policy_dir) + ": " + str(exc)
        ) from exc


def validate_candidate(candidate: dict[str, Any], index: int) -> None:
    problems = []
    if not candidate.get("plugin_slug"):
        problems.append("plugin_slug")
    entry = candidate.get("entrypoint") or {}
    if not entry.get("kind") or not entry.get("id"):
        problems.append("entrypoint.kind/id")
    source = candidate.get("source") or {}
    if not source.get("path"):
        problems.append("source.path")
    sink = candidate.get("sink") or {}
    if not sink.get("target") or not sink.get("site"):
        problems.append("sink.target/site")
    if problems:
        raise ValueError(
            f"candidate {index} missing: " + ", ".join(problems[:8]))


def infer_actor(candidate: dict[str, Any]) -> str:
    if candidate.get("actor"):
        return candidate["actor"]
    entry = candidate.get("entrypoint") or {}
    entry_id = str(entry.get("id", ""))
    if "nopriv" in entry_id:
        return "anonymous"
    if entry.get("kind") in ("ajax", "admin_post"):
        return "subscriber"
    if entry.get("kind") == "rest":
        callback = str(entry.get("permission_callback", ""))
        if callback in ("__return_true", "true", ""):
            return "anonymous"
        return "subscriber"
    if entry.get("kind") == "cron":
        return "cron"
    return "anonymous"


# Guard kind constants
GUARD_KIND = {
    "capability": "capability",
    "nonce": "nonce",
    "token": "token",
    "permission_callback": "permission_callback",
}


def classify_guard(candidate: dict[str, Any]) -> tuple[str, str]:
    """Return (guard_expectation, note). EG-103.

    A guard that does not dominate the sink is not a guard for
    this path. It is recorded in the note and the expectation
    stays none_observed.
    """
    guards = candidate.get("guards_observed") or []
    dominating = {g.get("kind") for g in guards if g.get("dominates")}
    nondominating = {g.get("kind") for g in guards if not g.get("dominates")}
    note = ""
    if nondominating:
        note = "nondominating_guard:" + ",".join(sorted(nondominating))

    # Use a prioritized lookup for guard expectations.
    # Order matters: more specific combos first, then individuals.
    expectation_order = [
        ("capability_and_nonce", lambda: "capability" in dominating and "nonce" in dominating),
        ("capability", lambda: "capability" in dominating),
        ("token", lambda: any(
            g.get("kind") == "token" and g.get("dominates")
            and g.get("fails_closed") is not False
            for g in guards)),
        ("nonce_admin_only", lambda: any(
            g.get("kind") == "nonce" and g.get("dominates")
            and g.get("exposure") == "admin_only"
            for g in guards)),
        ("permission_callback", lambda: "permission_callback" in dominating),
        ("nonce_only", lambda: "nonce" in dominating),
    ]

    for expectation, check_fn in expectation_order:
        if check_fn():
            return expectation, note

    if guards:
        return "none_observed", note
    return "none_observed", note


def sanitizer_effect(candidate: dict[str, Any], context: str,
                     policies: dict[str, Any]) -> tuple[str, list[str]]:
    """Context-scoped sanitizer effect. Unlisted context is unknown,
    never safe. A sanitizer with no effect in this context is
    reported as none, which is evidence, not safety."""
    observed = candidate.get("sanitizers_observed") or []
    if not observed:
        return "none_observed", []
    effects = []
    for fn in observed:
        policy = policies["sanitizer_by_fn"].get(fn)
        if policy is None:
            effects.append("unknown")
        elif context in (policy.get("effects") or {}):
            effects.append(policy["effects"][context])
        else:
            effects.append("none")
    for strong in ("bound", "cast", "escaped"):
        if strong in effects:
            return strong, observed
    if "unknown" in effects:
        return "unknown", observed
    return "none", observed


def join_storage(candidates: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """EG-104: join a storage write to a stored read on container.

    Writer entrypoint, actor, and source win. Reader sink and
    context win. The container becomes the storage chain.
    """
    writes = {}
    for cand in candidates:
        sink = cand.get("sink") or {}
        container = cand.get("storage_container")
        if container and sink.get("target") in STORAGE_WRITERS:
            writes.setdefault((cand.get("plugin_slug"), container),
                              []).append(cand)
    consumed: set[int] = set()
    joined: list[dict[str, Any]] = []
    joins = 0
    for cand in candidates:
        source = cand.get("source") or {}
        container = cand.get("storage_container")
        key = (cand.get("plugin_slug"), container)
        if (source.get("kind") == "stored" and container
                and writes.get(key)):
            write = writes[key][0]
            consumed.add(id(write))
            merged = copy.deepcopy(cand)
            merged["entrypoint"] = copy.deepcopy(write.get("entrypoint"))
            merged["source"] = copy.deepcopy(write.get("source"))
            merged["actor"] = write.get("actor") or infer_actor(write)
            merged["guards_observed"] = copy.deepcopy(
                write.get("guards_observed") or [])
            merged["storage_chain"] = [container]
            merged["static_path"] = (
                list(write.get("static_path") or [])
                + [f"storage:{container}"]
                + list(cand.get("static_path") or []))
            merged["origins"] = sorted({
                write.get("origin", "unknown"), cand.get("origin", "unknown")})
            merged["evidence_refs"] = sorted({
                *(write.get("evidence_refs") or []),
                *(cand.get("evidence_refs") or [])})
            merged["writer_sanitizers"] = list(
                write.get("sanitizers_observed") or [])
            merged["literals"] = {
                **(cand.get("literals") or {}),
                **(write.get("literals") or {})}
            if write.get("parameters"):
                merged["parameters"] = copy.deepcopy(write["parameters"])
            joined.append(merged)
            joins += 1
        else:
            joined.append(cand)
    result = [c for c in joined if id(c) not in consumed]
    return result, joins


def payload_family(context: str, vuln_class: str,
                   policies: dict[str, Any]) -> dict[str, Any]:
    key = context
    if context in ("option_value", "usermeta_value", "postmeta_value"):
        key = "state_write"
    family = policies["family_by_context"].get(key)
    if family is None:
        return {"context": key, "min_variants": 3, "probes": []}
    return {"context": key,
            "min_variants": family.get("min_variants", 3),
            "probes": list(family.get("probes") or [])}


def build_manifest(hypothesis: Hypothesis, sink_policy: dict[str, Any] | None,
                   candidate: dict[str, Any]) -> dict[str, Any]:
    """EG-106: hook only the relevant sink, containers, and hook."""
    sink = candidate.get("sink") or {}
    hook = {
        "target": sink.get("target"),
        "arg": (sink_policy or {}).get("arg", sink.get("arg", 0)),
        "oracle": (sink_policy or {}).get("oracle", "unknown"),
    }
    return {
        "manifest_id": "man_" + hypothesis.canonical_key[:16],
        "hypothesis_id": hypothesis.hypothesis_id,
        "profile": "native_instrumented",
        "guard_mode": "enforced",
        "sink_hooks": [hook],
        "storage_observe": list(hypothesis.storage_chain),
        "dispatch_observe": [hypothesis.entrypoint_id],
        "echo_tokens": token_set(
            hypothesis.hypothesis_id,
            [str((candidate.get("source") or {}).get("path")
                 or "value")]),
        "event_caps": {"max_events": 5000, "max_value_bytes": 8192},
    }


def compile_one(candidate: dict[str, Any],
                policies: dict[str, Any]) -> tuple[Hypothesis, list[str]]:
    warnings: list[str] = []
    sink = candidate.get("sink") or {}
    sink_policy = policies["sink_by_target"].get(sink.get("target"))
    if sink_policy is None:
        warnings.append(f"unknown_sink:{sink.get('target')}")
        sink_kind = sink.get("kind", "unknown")
        context = sink.get("context_hint", "unknown")
    else:
        sink_kind = sink_policy["kind"]
        context = sink.get("context_hint") or sink_policy["contexts"][0]
        if context not in sink_policy["contexts"]:
            warnings.append(
                f"context_not_in_sink_policy:{sink.get('target')}:{context}")
    # Echograph hints name the WP state-write class directly; the
    # hypothesis vocabulary calls it unauthorized_state_write. Any
    # hint outside CLASSES falls back to the sink-kind mapping
    # instead of failing validation (wire-up of the Cog4.5 feed).
    _hint = str(candidate.get("vuln_class_hint") or "").strip().lower()
    _hint = {
        "arbitrary_options_update": "unauthorized_state_write",
        "arbitrary_option_update": "unauthorized_state_write",
        "options_update": "unauthorized_state_write",
        "state_write": "unauthorized_state_write",
        "sql_injection": "sqli",
        "remote_code_execution": "command_injection",
        "rce": "command_injection",
    }.get(_hint, _hint)
    vuln_class = (_hint if _hint in CLASSES
                  else SINK_KIND_TO_CLASS.get(sink_kind, "xss"))
    actor = infer_actor(candidate)
    guard_expectation, guard_note = classify_guard(candidate)
    effect, observed_sanitizers = sanitizer_effect(
        candidate, context, policies)
    entry = candidate.get("entrypoint") or {}
    source = candidate.get("source") or {}
    storage_chain = tuple(candidate.get("storage_chain") or [])
    if not storage_chain:
        # Unjoined storage writer (no reader candidate to join
        # with, e.g. unauthorized option write): the container is
        # still the state-effect chain and must reach the
        # manifest storage_observe, or the agent never emits
        # storage_write events for it.
        container = candidate.get("storage_container")
        if container and sink.get("target") in STORAGE_WRITERS:
            storage_chain = (str(container),)

    confidence = float(candidate.get("static_confidence", 0.5))
    confidence = max(0.01, min(confidence, 0.99))
    log_odds = math.log(confidence / (1.0 - confidence))
    if effect in ("bound", "cast", "escaped"):
        log_odds -= 2.0
    elif effect == "none" and observed_sanitizers:
        log_odds += 0.3
    if vuln_class == "unauthorized_state_write":
        if guard_expectation in ("capability", "capability_and_nonce",
                                 "permission_callback", "token",
                                 "nonce_admin_only"):
            log_odds -= 1.5
        elif guard_expectation == "none_observed":
            log_odds += 0.8
    if entry.get("callback_state") in ("dynamic", "unknown"):
        log_odds -= 0.3

    risk_value = priors.risk(vuln_class, actor)
    uncertainty_value = priors.uncertainty(
        callback_state=entry.get("callback_state", "resolved"),
        guard_expectation=guard_expectation,
        sanitizer_effect=effect,
        storage_hops=len(storage_chain))
    novelty = float(candidate.get("novelty", 0.5))
    request_recipe = build_request_recipe(candidate)
    source_evidence = extract_source_evidence(candidate)

    hypothesis = Hypothesis(
        hypothesis_id="H-pending",
        plugin_slug=candidate["plugin_slug"],
        plugin_version=str(candidate.get("plugin_version", "unknown")),
        source_sha256=str(candidate.get("source_sha256", "")),
        vuln_class=vuln_class,
        entrypoint_kind=entry.get("kind", "unknown"),
        entrypoint_id=entry.get("id", "unknown"),
        source_path=source.get("path", "unknown"),
        actor=actor,
        sink_kind=sink_kind,
        sink_site=sink.get("site", "unknown"),
        context=context,
        guard_expectation=guard_expectation,
        state="proposed",
        log_odds=round(log_odds, 4),
        prior={
            "risk": risk_value,
            "uncertainty": uncertainty_value,
            "novelty": novelty,
            "score": priors.score(risk_value, uncertainty_value, novelty),
            "static_confidence": confidence,
            "sanitizer_effect": effect,
            "sanitizers_observed": observed_sanitizers,
            "guard_note": guard_note,
            "origins": candidate.get("origins")
                       or [candidate.get("origin", "unknown")],
            "evidence_refs": list(candidate.get("evidence_refs") or []),
        },
        static_path=tuple(candidate.get("static_path") or []),
        storage_chain=storage_chain,
        genome_constraints={
            "parameters": candidate.get("parameters") or [
                {"name": source.get("path"), "required": True,
                 "type": source.get("type", "string")}],
            "nonce_action": (candidate.get("literals") or {}).get(
                "nonce_action"),
            "payload_family": payload_family(context, vuln_class, policies),
            "benign_baseline_required": True,
            "request_recipe": request_recipe,
            "source_evidence": source_evidence,
            "differentials": DIFFERENTIALS.get(
                vuln_class, ["benign_vs_probe"]),
            "writer_sanitizers": candidate.get("writer_sanitizers") or [],
            "source_evidence_refs": [
                item["evidence_id"] for item in source_evidence],
        },
    )
    hypothesis.hypothesis_id = "H-" + hypothesis.canonical_key[:12]
    hypothesis.manifest = build_manifest(hypothesis, sink_policy, candidate)
    hypothesis.manifest["request_recipe"] = request_recipe
    hypothesis.manifest["source_evidence"] = source_evidence
    hypothesis.validate()
    return hypothesis, warnings


def obligations_for(hypothesis: Hypothesis) -> list[dict[str, Any]]:
    oracle = "unknown"
    hooks = hypothesis.manifest.get("sink_hooks") or []
    if hooks:
        oracle = hooks[0].get("oracle", "unknown")
    return [{
        "obligation_id": f"{hypothesis.hypothesis_id}:{code}",
        "code": code,
        "description": OBLIGATION_TEXT[code],
        "status": "pending",
        "oracle": oracle if code == "O4" else None,
        "differentials": hypothesis.genome_constraints.get(
            "differentials", []) if code == "O5" else [],
    } for code in ("O1", "O2", "O3", "O4", "O5", "O6")]


def compile_candidates(candidates: list[dict[str, Any]],
                       policies: dict[str, Any]) -> CompileResult:
    started = time.time()
    for index, candidate in enumerate(candidates):
        validate_candidate(candidate, index)
    joined, joins = join_storage(candidates)

    by_key: dict[str, Hypothesis] = {}
    warnings: list[str] = []
    merged_duplicates = 0
    for candidate in joined:
        hypothesis, cand_warnings = compile_one(candidate, policies)
        warnings.extend(cand_warnings)
        existing = by_key.get(hypothesis.canonical_key)
        if existing is None:
            by_key[hypothesis.canonical_key] = hypothesis
            continue
        merged_duplicates += 1
        existing.prior["origins"] = sorted({
            *existing.prior.get("origins", []),
            *hypothesis.prior.get("origins", [])})
        existing.prior["evidence_refs"] = sorted({
            *existing.prior.get("evidence_refs", []),
            *hypothesis.prior.get("evidence_refs", [])})
        paths = list(existing.static_path)
        for step in hypothesis.static_path:
            if step not in paths:
                paths.append(step)
        existing.static_path = tuple(paths)
        existing.log_odds = round(
            max(existing.log_odds, hypothesis.log_odds), 4)

    hypotheses = sorted(
        by_key.values(),
        key=lambda h: (-h.prior.get("score", 0), h.canonical_key))
    obligations = {h.hypothesis_id: obligations_for(h) for h in hypotheses}
    stats = {
        "input_candidates": len(candidates),
        "storage_joins": joins,
        "merged_duplicates": merged_duplicates,
        "emitted_hypotheses": len(hypotheses),
        "warnings": sorted(set(warnings)),
    }
    output_hash = hash_input({
        "hypotheses": [h.to_dict() for h in hypotheses],
        "obligations": obligations,
    })
    receipt = make_receipt(
        "echograph.compiler", COMPILER_VERSION, candidates,
        status="degraded" if warnings else "ok",
        duration_ms=int((time.time() - started) * 1000),
        artifacts=[{"kind": "hypotheses", "ref": output_hash}],
        errors=[{"code": "fallback", "message": w} for w in sorted(set(warnings))],
        evidence_refs=[h.hypothesis_id for h in hypotheses],
        policy_versions=policies.get("versions", {}))
    return CompileResult(hypotheses=hypotheses, obligations=obligations,
                         stats=stats, receipt=receipt,
                         output_hash=output_hash)


def load_candidates(path: str | Path) -> list[dict[str, Any]]:
    text = Path(path).read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("["):
        return json.loads(text)
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="echograph-compile")
    parser.add_argument("candidates", help="candidate JSON or JSONL file")
    parser.add_argument("--policies", default="policies/echograph")
    parser.add_argument("--out", default=None,
                        help="write full compile result JSON here")
    args = parser.parse_args(argv)
    policies = load_policies(args.policies)
    result = compile_candidates(load_candidates(args.candidates), policies)
    payload = result.to_dict()
    if args.out:
        Path(args.out).write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
    print(json.dumps({"stats": result.stats,
                      "output_hash": result.output_hash,
                      "receipt_status": result.receipt["status"]},
                     indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
