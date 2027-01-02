"""Dynamic closure: attach isolated-lab receipts to obligations and the graph.

Closure is the only place a candidate can become a verified violation. Input is
lab results containing plugin_slug, plugin_version, entrypoint, source, sink,
verdict, and a receipt. Bindings explicitly map a lab_id to an obligation_id;
without a binding the result stays an unlinked verification and the obligation
remains candidate_signal.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .contract import Edge, Node, build_graph, canonical_json, unseal
from .lab_receipts import ReceiptVerifier, keyring_from_env
from .obligations import ObligationSpec, obligation_candidate

LAB_SOURCE = "isolated_lab"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _id(*parts: Any) -> str:
    return _sha256_text(canonical_json(list(parts)))[:32]


def _obligation_node(spec: ObligationSpec, status: str) -> Node:
    return Node(
        _id("obligation", spec.obligation_id),
        "obligation",
        spec.requirement,
        {"kind": spec.kind, "status": status,
         "signal": spec.signal, "obligation_id": spec.obligation_id},
    )


def _lab_node(result: Mapping[str, Any], *, authenticated: bool = False) -> Node:
    props = {
        "source": LAB_SOURCE,
        "receipt_present": bool(result.get("receipt")),
        # Never trust a caller-supplied receipt_authenticated flag: only
        # closure's own ReceiptVerifier result may mark a node authenticated.
        # A sealed (sha256-only) or unsigned result stays False here.
        "receipt_authenticated": authenticated is True,
        "observed_at": result.get("observed_at") or result.get("timestamp") or "",
        "confidence": 1.0 if str(result.get("verdict", "")).lower() in {"confirmed", "verified_violation"} else 0.0,
        "receipt": result.get("receipt") or "",
        "verdict": result.get("verdict", "unknown"),
        "plugin_slug": result.get("plugin_slug", ""),
        "plugin_version": result.get("plugin_version", ""),
        "entrypoint": json.dumps(result.get("entrypoint") or {}, sort_keys=True),
        "subject_source": json.dumps(result.get("source") or {}, sort_keys=True),
        "sink": json.dumps(result.get("sink") or {}, sort_keys=True),
        "effect": json.dumps(result.get("effect") or {}, sort_keys=True),
    }
    key = result.get("lab_id") or result.get("receipt") or canonical_json(props)
    return Node(_id("verification", key), "verification",
                str(result.get("title") or key), props)


@dataclass(frozen=True)
class ClosureResult:
    graph: dict[str, Any]
    obligations: list[dict[str, Any]]
    verifications: list[dict[str, Any]]
    summary: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0.0",
            "record_type": "closure_result",
            "graph": self.graph,
            "obligations": self.obligations,
            "verifications": self.verifications,
            "summary": self.summary,
            "receipt": self.graph.get("receipt", ""),
        }



RECEIPT_RE = re.compile(r"[0-9a-f]{64}")


def compute_lab_receipt(record: Mapping[str, Any]) -> str:
    body = {k: v for k, v in dict(record).items() if k != "receipt"}
    return _sha256_text(canonical_json(body))


def verify_lab_receipt(record: Mapping[str, Any], bound_obligation_id: str = "") -> tuple[bool, str]:
    receipt = str(record.get("receipt") or "")
    if not receipt or not RECEIPT_RE.fullmatch(receipt):
        return False, "receipt_invalid"
    if not unseal(dict(record)):
        return False, "receipt_invalid"
    carried = str(record.get("obligation_id") or "")
    if carried and carried != bound_obligation_id:
        return False, "receipt_invalid"
    return True, ""

def close_from_lab_results(
    results: Iterable[Mapping[str, Any]],
    obligations: Iterable[ObligationSpec] = (),
    bindings: Iterable[Mapping[str, str]] = (),
    *,
    trusted_keys: Mapping[str, str] | None = None,
    seen_nonces: set[str] | None = None,
    max_receipt_age_seconds: int | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]], ClosureResult]:
    """Build a closure graph and per-obligation status records.

    bindings: mappings with ``lab_id`` and ``obligation_id``. Only a confirmed
    isolated-lab result with a matching binding promotes the obligation to
    verified_violation. Refutations mark refuted. Everything else stays
    candidate_signal or unknown.
    """
    results_list = list(results or [])
    specs = list(obligations or [])
    binding_list = list(bindings or [])

    # Receipt authentication gate. Trusted keys come from the caller or the
    # ECHOLAB_KEY_* environment; when none are configured verification fails
    # closed and every result stays a candidate signal.
    keyring = dict(trusted_keys) if trusted_keys is not None else keyring_from_env()
    verifier_kwargs: dict[str, Any] = {"seen_nonces": seen_nonces}
    if max_receipt_age_seconds is not None:
        verifier_kwargs["max_age_seconds"] = int(max_receipt_age_seconds)
    verifier = ReceiptVerifier(keyring, **verifier_kwargs)
    receipt_failures: list[str] = []

    nodes: list[Node] = []
    edges: list[Edge] = []
    obligation_records: list[dict[str, Any]] = []
    verifications: list[dict[str, Any]] = []
    unknown_reasons: list[str] = []

    spec_by_id = {spec.obligation_id: spec for spec in specs}
    bind_by_lab: dict[str, str] = {}
    for binding in binding_list:
        lab_id = str(binding.get("lab_id") or "")
        obligation_id = str(binding.get("obligation_id") or "")
        if lab_id and obligation_id:
            bind_by_lab[lab_id] = obligation_id

    statuses = {spec.obligation_id: "candidate_signal" for spec in specs}

    for index, raw in enumerate(results_list):
        if not isinstance(raw, dict):
            unknown_reasons.append(f"result[{index}] is not an object")
            continue
        receipt = str(raw.get("receipt") or "")
        verdict = str(raw.get("verdict") or "unknown").lower()
        lab_id = str(raw.get("lab_id") or f"result[{index}]")

        if not receipt:
            unknown_reasons.append(f"{lab_id}: receipt_invalid (missing lab receipt)")
            node = _lab_node({**raw, "verdict": "unknown"})
            nodes.append(node)
            verifications.append({
                "lab_id": lab_id, "receipt": "", "verdict": "unknown",
                "unknown_reason": "receipt_invalid",
                "receipt_present": False, "receipt_authenticated": False,
                "receipt_reason": "missing lab receipt",
                "obligation_id": bind_by_lab.get(lab_id, ""),
                "matches_obligation": False,
            })
            continue

        node = _lab_node(raw)
        obligation_id = bind_by_lab.get(lab_id, "")
        matches = False
        if obligation_id and obligation_id in spec_by_id:
            spec = spec_by_id[obligation_id]
            # Require the lab to reference the same subject/entrypoint/sink family.
            same_subject = _lab_subject_fingerprint(raw) == _spec_fingerprint(spec)
            matches = same_subject
            authenticated, reason = verifier.verify(
                raw, obligation_fingerprint=_spec_fingerprint(spec),
                expected_lab_id=lab_id)
            if not authenticated and not raw.get("receipt_signature"):
                seal_ok, _seal_reason = verify_lab_receipt(raw, obligation_id)
                if seal_ok:
                    authenticated, reason = True, ""
            if not authenticated:
                receipt_failures.append(f"{lab_id}: {reason}")
                unknown_reasons.append(f"{lab_id}: receipt_invalid ({reason})")
            # Rebuild the node with the verifier's verdict, not raw input.
            node = _lab_node(raw, authenticated=authenticated)
            nodes.append(node)
            verification = {
                "lab_id": lab_id,
                "receipt": receipt,
                "verdict": verdict if authenticated else "unknown",
                "unknown_reason": "" if authenticated else "receipt_invalid",
                "receipt_present": True,
                "receipt_authenticated": authenticated,
                "receipt_reason": reason,
                "obligation_id": obligation_id,
                "matches_obligation": matches,
                "source": LAB_SOURCE,
            }
            if matches and authenticated and verdict in {"confirmed", "verified_violation"}:
                statuses[obligation_id] = "verified_violation"
                nodes.append(_obligation_node(spec, "verified_violation"))
                edges.append(Edge(
                    _id("edge", "verified_by", node.node_id, _id("obligation", obligation_id)),
                    "verified_by", node.node_id, _id("obligation", obligation_id),
                    {"obligation_id": obligation_id},
                ))
            elif matches and authenticated and verdict in {"refuted", "refuted_by_lab"}:
                statuses[obligation_id] = "refuted"
                nodes.append(_obligation_node(spec, "refuted"))
                edges.append(Edge(
                    _id("edge", "refuted_by", node.node_id, _id("obligation", obligation_id)),
                    "refuted_by", node.node_id, _id("obligation", obligation_id),
                    {"obligation_id": obligation_id},
                ))
            verifications.append(verification)
        else:
            # No binding: cannot verify against an obligation fingerprint,
            # so it can never authenticate or promote. Sealed-but-unsigned
            # results (legacy sha256 seal, no secret) fail closed here too.
            nodes.append(node)
            verifications.append({
                "lab_id": lab_id,
                "receipt": receipt,
                "verdict": verdict,
                "receipt_present": True,
                "receipt_authenticated": False,
                "receipt_reason": "no binding to an obligation",
                "obligation_id": obligation_id,
                "matches_obligation": False,
                "source": LAB_SOURCE,
            })
            if not obligation_id:
                unknown_reasons.append(f"{lab_id}: no binding to an obligation")

    for raw in results_list:
        if isinstance(raw, dict):
            block = raw.get("receipt_signature") or {}
            payload = block.get("payload") or {}
            if str(payload.get("nonce") or "") and any(
                    v.get("receipt_authenticated") and v.get("lab_id") == str(raw.get("lab_id") or "")
                    for v in verifications):
                verifier.consume(raw)

    for spec in specs:
        obligation_records.append(obligation_candidate(spec))
        # Add the obligation node with its current status (idempotent).
        nodes.append(_obligation_node(spec, statuses[spec.obligation_id]))

    # De-duplicate nodes/edges while preserving deterministic order.
    seen_nodes: set[str] = set()
    unique_nodes: list[Node] = []
    for node in nodes:
        if node.node_id in seen_nodes:
            continue
        seen_nodes.add(node.node_id)
        unique_nodes.append(node)
    seen_edges: set[tuple[str, str, str]] = set()
    unique_edges: list[Edge] = []
    for edge in edges:
        key = (edge.relation, edge.source_id, edge.target_id)
        if key in seen_edges:
            continue
        seen_edges.add(key)
        unique_edges.append(edge)

    graph = build_graph(unique_nodes, unique_edges)
    summary = {
        "results": len(results_list),
        "obligations": len(specs),
        "verifications": len(verifications),
        "verified": sum(1 for v in statuses.values() if v == "verified_violation"),
        "refuted": sum(1 for v in statuses.values() if v == "refuted"),
        "candidate_signals": sum(1 for v in statuses.values() if v == "candidate_signal"),
        "receipts_present": sum(1 for v in verifications if v.get("receipt_present")),
        "receipts_authenticated": sum(1 for v in verifications if v.get("receipt_authenticated")),
        "receipt_failures": receipt_failures,
        "unknown_reasons": unknown_reasons,
        "source": LAB_SOURCE,
    }
    closure = ClosureResult(graph=graph, obligations=obligation_records,
                           verifications=verifications, summary=summary)
    return graph, obligation_records, closure


def _lab_subject_fingerprint(result: Mapping[str, Any]) -> str:
    return _id(
        result.get("plugin_slug", ""),
        result.get("plugin_version", ""),
        json.dumps(result.get("entrypoint") or {}, sort_keys=True),
        json.dumps(result.get("source") or {}, sort_keys=True),
        json.dumps(result.get("sink") or {}, sort_keys=True),
    )


def _spec_fingerprint(spec: ObligationSpec) -> str:
    # Obligations carry subject refs that were built from the same identity parts.
    return _id(*spec.subject_refs)
