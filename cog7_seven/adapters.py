"""Evidence adapters for the seven-system roadmap.

Each adapter is deterministic and read-only. It turns existing pipeline
artifacts (or explicit lab observations) into the graph contract. Adapters
never verify a violation; verification only happens in :mod:`cog7_seven.closure`
from an isolated-lab receipt.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

from .contract import Edge, Node, build_graph, canonical_json, seal


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _id(*parts: Any) -> str:
    return _sha256_text(canonical_json(list(parts)))[:32]


def _props(record: dict[str, Any]) -> dict[str, Any]:
    """Preserve source, timestamp, confidence and detector metadata."""
    return {
        "source": record.get("source", "static"),
        "observed_at": record.get("observed_at") or record.get("timestamp") or "",
        "confidence": float(record.get("confidence", 0.5)),
        "receipt": record.get("receipt") or "",
        "record": record,
    }


@dataclass(frozen=True)
class AdapterResult:
    graph: dict[str, Any]
    counts: dict[str, int]
    status: str  # ok | degraded
    unknown_reasons: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0.0",
            "record_type": "adapter_result",
            "graph": self.graph,
            "counts": self.counts,
            "status": self.status,
            "unknown_reasons": list(self.unknown_reasons),
            "receipt": self.graph.get("receipt", ""),
        }


def _result(
    nodes: Sequence[Node],
    edges: Sequence[Edge],
    *,
    status: str = "ok",
    unknown_reasons: Sequence[str] = (),
) -> AdapterResult:
    graph = build_graph(nodes, edges)
    counts = {
        "nodes": len(nodes),
        "edges": len(edges),
        "unknown": sum(1 for n in nodes if n.properties.get("unknown_reason")),
    }
    return AdapterResult(graph=graph, counts=counts, status=status,
                         unknown_reasons=tuple(unknown_reasons))


def _principal(name: str, source: str) -> Node:
    return Node(_id("principal", name), "principal", name,
                {"role": name, "source": source})


def _code_location(plugin: str, version: str, path: str, line: int | None,
                   source: str) -> Node:
    props = _props({"source": source})
    props.update({"plugin_slug": plugin, "plugin_version": version,
                  "file_path": path, "line": line})
    return Node(_id("code_location", plugin, version, path, line), "code_location",
                f"{plugin} {version} {path}:{line}", props)


def _resource(name: str, kind: str, source: str) -> Node:
    props = _props({"source": source})
    props.update({"resource_kind": kind})
    return Node(_id("resource", kind, name), "resource", name, props)


def _observation(kind: str, label: str, module: str, **props: Any) -> Node:
    merged = _props({"source": module})
    merged.update(props)
    return Node(_id("observation", kind, label, json.dumps(merged, sort_keys=True)),
                "observation", label, merged)


def _version(plugin: str, version: str, source: str) -> Node:
    props = _props({"source": source})
    props.update({"plugin_slug": plugin, "plugin_version": version})
    return Node(_id("version", plugin, version), "version", f"{plugin} {version}", props)


def static_handler_inventory(records: Iterable[dict[str, Any]]) -> AdapterResult:
    """Adapter for static handler inventory (entry -> sink -> actor/guard).

    Input record fields: plugin_slug, plugin_version, entrypoint (dict with
    kind/id/callback/auth_context/permission_callback), sink (name/file/line),
    actor, guard_analysis (optional).
    """
    nodes: list[Node] = []
    edges: list[Edge] = []
    unknown: list[str] = []

    for index, raw in enumerate(records or []):
        if not isinstance(raw, dict):
            unknown.append(f"record[{index}] is not an object")
            continue
        plugin = str(raw.get("plugin_slug") or "")
        version = str(raw.get("plugin_version") or "")
        entry = raw.get("entrypoint") or {}
        sink = raw.get("sink") or {}
        if not plugin or not isinstance(entry, dict):
            unknown.append(f"record[{index}] missing plugin_slug or entrypoint")
            continue

        actor = str(raw.get("actor") or entry.get("auth_context") or "unknown")
        principal = _principal(actor, "static_handler_inventory")
        loc = _code_location(
            plugin, version,
            str(entry.get("file") or ""),
            int(entry["line"]) if entry.get("line") is not None else None,
            "static_handler_inventory",
        )
        sink_name = str(sink.get("name") or "unknown_sink")
        resource = _resource(sink_name, "write_sink", "static_handler_inventory")
        obs = _observation(
            "static_handler_inventory",
            f"{plugin} {version} {entry.get('kind', 'entry')} {entry.get('id', '')} -> {sink_name}",
            "static_handler_inventory",
            entrypoint_kind=entry.get("kind", ""),
            entrypoint_id=entry.get("id", ""),
            sink=sink_name,
            actor=actor,
            permission_callback=entry.get("permission_callback"),
        )

        nodes.extend([principal, loc, resource, obs])
        edges.append(Edge(_id("edge", "exposes", loc.node_id, resource.node_id),
                         "exposes", loc.node_id, resource.node_id,
                         {"plugin_slug": plugin, "plugin_version": version}))
        edges.append(Edge(_id("edge", "observes", obs.node_id, loc.node_id),
                         "observes", obs.node_id, loc.node_id,
                         {"plugin_slug": plugin}))
        edges.append(Edge(_id("edge", "observes", obs.node_id, resource.node_id),
                         "observes", obs.node_id, resource.node_id,
                         {"plugin_slug": plugin}))

        guard = raw.get("guard_analysis")
        if actor not in {"anonymous", "subscriber", "unknown"} and guard:
            guard_actor = _principal(actor, "static_handler_inventory")
            nodes.append(guard_actor)
            edges.append(Edge(_id("edge", "authorizes", guard_actor.node_id, loc.node_id),
                             "authorizes", guard_actor.node_id, loc.node_id,
                             {"plugin_slug": plugin, "permission_callback": entry.get("permission_callback")}))
        elif actor in {"anonymous", "subscriber", "unknown"}:
            unknown.append(f"{plugin} {entry.get('id')}: unprivileged actor {actor} requires guard review")

    return _result(nodes, edges, unknown_reasons=unknown)


def snapshot_diff(records: Iterable[dict[str, Any]]) -> AdapterResult:
    """Adapter for update/diff intelligence (tag snapshots, changelog changes).

    Input: plugin_slug, vulnerable_version, patched_version, changed_files
    (list of paths), security_relevant (bool), changelog (optional).
    """
    nodes: list[Node] = []
    edges: list[Edge] = []
    unknown: list[str] = []

    for index, raw in enumerate(records or []):
        if not isinstance(raw, dict):
            unknown.append(f"record[{index}] is not an object")
            continue
        plugin = str(raw.get("plugin_slug") or "")
        vulnerable = str(raw.get("vulnerable_version") or "")
        patched = str(raw.get("patched_version") or "")
        if not plugin or not vulnerable or not patched:
            unknown.append(f"record[{index}] missing plugin or versions")
            continue

        v_old = _version(plugin, vulnerable, "snapshot_diff")
        v_new = _version(plugin, patched, "snapshot_diff")
        nodes.extend([v_old, v_new])
        edges.append(Edge(_id("edge", "changes", v_old.node_id, v_new.node_id),
                         "changes", v_old.node_id, v_new.node_id,
                         {"plugin_slug": plugin, "kind": "version_delta"}))

        for path in raw.get("changed_files") or []:
            path_str = str(path)
            loc = _code_location(plugin, patched, path_str, None, "snapshot_diff")
            nodes.append(loc)
            obs = _observation(
                "snapshot_diff",
                f"{plugin} {vulnerable}->{patched} {path_str}",
                "snapshot_diff",
                security_relevant=bool(raw.get("security_relevant")),
                changelog=str(raw.get("changelog") or ""),
            )
            nodes.append(obs)
            edges.append(Edge(_id("edge", "changes", v_new.node_id, loc.node_id),
                             "changes", v_new.node_id, loc.node_id,
                             {"plugin_slug": plugin}))
            edges.append(Edge(_id("edge", "observes", obs.node_id, loc.node_id),
                             "observes", obs.node_id, loc.node_id,
                             {"plugin_slug": plugin}))

    return _result(nodes, edges, unknown_reasons=unknown)


def corpus_fingerprint(records: Iterable[dict[str, Any]]) -> AdapterResult:
    """Adapter for clone/library correlation (shared code fingerprints).

    Input: plugin_slug, version, file_path, content_sha256 (or fingerprint),
    component (optional shared component name).
    """
    nodes: list[Node] = []
    edges: list[Edge] = []
    unknown: list[str] = []
    seen_components: dict[str, Node] = {}

    for index, raw in enumerate(records or []):
        if not isinstance(raw, dict):
            unknown.append(f"record[{index}] is not an object")
            continue
        plugin = str(raw.get("plugin_slug") or "")
        version = str(raw.get("plugin_version") or "")
        path = str(raw.get("file_path") or "")
        fingerprint = str(raw.get("content_sha256") or raw.get("fingerprint") or "")
        if not plugin or not fingerprint:
            unknown.append(f"record[{index}] missing plugin_slug or fingerprint")
            continue

        component_name = str(raw.get("component") or f"component:{fingerprint[:16]}")
        component = seen_components.get(component_name)
        if component is None:
            component = _resource(component_name, "shared_component", "corpus_fingerprint")
            seen_components[component_name] = component
            nodes.append(component)

        loc = _code_location(plugin, version, path, None, "corpus_fingerprint")
        obs = _observation(
            "corpus_fingerprint",
            f"{plugin} {version} {path} -> {component_name}",
            "corpus_fingerprint",
            fingerprint=fingerprint,
            component=component_name,
        )
        nodes.extend([loc, obs])
        edges.append(Edge(_id("edge", "shares_component", loc.node_id, component.node_id),
                         "shares_component", loc.node_id, component.node_id,
                         {"plugin_slug": plugin, "fingerprint": fingerprint}))
        edges.append(Edge(_id("edge", "observes", obs.node_id, loc.node_id),
                         "observes", obs.node_id, loc.node_id,
                         {"plugin_slug": plugin}))

    return _result(nodes, edges, unknown_reasons=unknown)


def crawler_observations(records: Iterable[dict[str, Any]]) -> AdapterResult:
    """Adapter for rendered exposure crawling (role-scoped forms/AJAX/REST/nonces).

    Input: plugin_slug, version, role, endpoint (kind/id), nonce_present,
    observable (form/action/localize blob/hidden field), source.
    This adapter only records what was captured; it never probes a live site.
    """
    nodes: list[Node] = []
    edges: list[Edge] = []
    unknown: list[str] = []

    for index, raw in enumerate(records or []):
        if not isinstance(raw, dict):
            unknown.append(f"record[{index}] is not an object")
            continue
        plugin = str(raw.get("plugin_slug") or "")
        version = str(raw.get("plugin_version") or "")
        role = str(raw.get("role") or "unknown")
        endpoint = raw.get("endpoint") or {}
        if not plugin or not isinstance(endpoint, dict):
            unknown.append(f"record[{index}] missing plugin_slug or endpoint")
            continue

        principal = _principal(role, "crawler_observations")
        endpoint_id = f"{endpoint.get('kind', 'unknown')}:{endpoint.get('id', '')}"
        resource = _resource(endpoint_id, "endpoint", "crawler_observations")
        obs = _observation(
            "crawler_observation",
            f"{plugin} {version} role={role} endpoint={endpoint_id}",
            "crawler_observations",
            nonce_present=bool(raw.get("nonce_present")),
            observable=str(raw.get("observable") or ""),
            source=str(raw.get("source") or ""),
        )
        nodes.extend([principal, resource, obs])
        edges.append(Edge(_id("edge", "observes", obs.node_id, resource.node_id),
                         "observes", obs.node_id, resource.node_id,
                         {"plugin_slug": plugin, "role": role}))
        edges.append(Edge(_id("edge", "observes", obs.node_id, principal.node_id),
                         "observes", obs.node_id, principal.node_id,
                         {"plugin_slug": plugin}))

    return _result(nodes, edges, unknown_reasons=unknown)


def runtime_state(records: Iterable[dict[str, Any]]) -> AdapterResult:
    """Adapter for feature/configuration exploration.

    Input: plugin_slug, version, state_key, state_value, gating_code (optional),
    source.
    """
    nodes: list[Node] = []
    edges: list[Edge] = []
    unknown: list[str] = []

    for index, raw in enumerate(records or []):
        if not isinstance(raw, dict):
            unknown.append(f"record[{index}] is not an object")
            continue
        plugin = str(raw.get("plugin_slug") or "")
        version = str(raw.get("plugin_version") or "")
        state_key = str(raw.get("state_key") or "")
        if not plugin or not state_key:
            unknown.append(f"record[{index}] missing plugin_slug or state_key")
            continue

        state = _observation(
            "runtime_state",
            f"{plugin} {version} {state_key}={raw.get('state_value')}",
            "runtime_state",
            state_key=state_key,
            state_value=str(raw.get("state_value")),
            gating_code=str(raw.get("gating_code") or ""),
        )
        nodes.append(state)

        if raw.get("gating_code"):
            loc = _code_location(plugin, version, str(raw["gating_code"]), None,
                                "runtime_state")
            nodes.append(loc)
            edges.append(Edge(_id("edge", "guards", state.node_id, loc.node_id),
                             "guards", state.node_id, loc.node_id,
                             {"plugin_slug": plugin, "state_key": state_key}))

    return _result(nodes, edges, unknown_reasons=unknown)
