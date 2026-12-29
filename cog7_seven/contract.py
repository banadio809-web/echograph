"""Graph contract for the seven-system roadmap.

Nodes: principal, resource, code_location, version, runtime_state, observation,
obligation, verification.

Edges: observes, owns, exposes, guards, authorizes, changes, shares_component,
verified_by, refuted_by.

Rules:
- Every record carries a deterministic receipt (SHA-256 over canonical JSON).
- Candidate signals are never promoted to verified by the adapter layer.
- Verification requires an isolated-lab observation plus a receipt.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace
from typing import Any, Iterable

SCHEMA_VERSION = "1.0.0"

NODE_KINDS = frozenset({
    "principal",
    "resource",
    "code_location",
    "version",
    "runtime_state",
    "observation",
    "obligation",
    "verification",
})

EDGE_RELATIONS = frozenset({
    "observes",
    "owns",
    "exposes",
    "guards",
    "authorizes",
    "changes",
    "shares_component",
    "verified_by",
    "refuted_by",
})

SEVEN_SYSTEMS = (
    "rendered_exposure_crawling",
    "update_diff_intelligence",
    "clone_library_correlation",
    "read_side_idor",
    "browser_js_surface",
    "business_logic_state_machines",
    "feature_configuration_exploration",
)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def seal(record: dict[str, Any]) -> dict[str, Any]:
    """Attach a deterministic receipt to a graph record."""
    body = {k: v for k, v in record.items() if k != "receipt"}
    out = dict(body)
    out["receipt"] = _sha256(canonical_json(body))
    return out


def unseal(record: dict[str, Any]) -> bool:
    body = {k: v for k, v in record.items() if k != "receipt"}
    return _sha256(canonical_json(body)) == str(record.get("receipt", ""))


def _base(node_id: str, kind: str, label: str, props: dict[str, Any] | None = None) -> dict[str, Any]:
    if kind not in NODE_KINDS:
        raise ValueError(f"unknown node kind: {kind}")
    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "node",
        "node_id": node_id,
        "kind": kind,
        "label": label,
        "properties": props or {},
    }
    return seal(record)


@dataclass(frozen=True)
class Node:
    node_id: str
    kind: str
    label: str
    properties: dict[str, Any] = field(default_factory=dict)

    def to_record(self) -> dict[str, Any]:
        return _base(self.node_id, self.kind, self.label, self.properties)

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> "Node":
        if record.get("record_type") != "node":
            raise ValueError("not a node record")
        if not unseal(record):
            raise ValueError("node receipt mismatch")
        return cls(
            node_id=str(record["node_id"]),
            kind=str(record["kind"]),
            label=str(record["label"]),
            properties=dict(record.get("properties") or {}),
        )


@dataclass(frozen=True)
class Edge:
    edge_id: str
    relation: str
    source_id: str
    target_id: str
    properties: dict[str, Any] = field(default_factory=dict)

    def to_record(self) -> dict[str, Any]:
        if self.relation not in EDGE_RELATIONS:
            raise ValueError(f"unknown edge relation: {self.relation}")
        record = {
            "schema_version": SCHEMA_VERSION,
            "record_type": "edge",
            "edge_id": self.edge_id,
            "relation": self.relation,
            "source_id": self.source_id,
            "target_id": self.target_id,
            "properties": self.properties,
        }
        return seal(record)

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> "Edge":
        if record.get("record_type") != "edge":
            raise ValueError("not an edge record")
        if not unseal(record):
            raise ValueError("edge receipt mismatch")
        return cls(
            edge_id=str(record["edge_id"]),
            relation=str(record["relation"]),
            source_id=str(record["source_id"]),
            target_id=str(record["target_id"]),
            properties=dict(record.get("properties") or {}),
        )


def _dedupe(items: Iterable[Node | Edge]) -> list[Node | Edge]:
    seen: set[tuple[str, str]] = set()
    result: list[Node | Edge] = []
    for item in items:
        if isinstance(item, Node):
            key = ("node", item.node_id)
        else:
            key = ("edge", item.edge_id)
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result


def build_graph(nodes: Iterable[Node], edges: Iterable[Edge]) -> dict[str, Any]:
    """Return a deterministic graph bundle with per-record receipts."""
    node_items = _dedupe(nodes)
    edge_items = _dedupe(edges)
    node_ids = {n.node_id for n in node_items}
    for edge in edge_items:
        if edge.source_id not in node_ids or edge.target_id not in node_ids:
            raise ValueError(f"edge {edge.edge_id} references missing node")
    body = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "graph",
        "nodes": [n.to_record() for n in node_items],
        "edges": [e.to_record() for e in edge_items],
    }
    return seal(body)


def parse_graph(bundle: dict[str, Any]) -> tuple[list[Node], list[Edge]]:
    if not unseal(bundle):
        raise ValueError("graph receipt mismatch")
    nodes = [Node.from_record(r) for r in bundle.get("nodes", [])]
    edges = [Edge.from_record(r) for r in bundle.get("edges", [])]
    return nodes, edges
