"""Typed, local-only request recipes for reproducible lab evidence."""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import unquote

RECIPE_SCHEMA_VERSION = 1
METHODS = {"GET", "POST"}
PARAMETER_LOCATIONS = {
    "query", "form", "json", "header", "cookie", "file", "path",
    "unknown",
}
PARAMETER_NAME = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,128}$")


@dataclass(frozen=True)
class RequestRecipe:
    schema_version: int
    recipe_id: str
    status: str
    method: str | None
    method_source: str
    path: str | None
    parameters: tuple[dict[str, Any], ...]
    primary_parameter: str | None
    authentication: dict[str, Any]
    seed_requirements: tuple[dict[str, Any], ...]
    expected_effect: dict[str, Any]
    cleanup: dict[str, Any]
    controls: dict[str, Any]
    evidence_refs: tuple[str, ...]
    missing: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        for key in ("parameters", "seed_requirements", "evidence_refs",
                    "missing"):
            value[key] = list(value[key])
        return value

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "RequestRecipe":
        validate_request_recipe(value)
        return cls(
            schema_version=value["schema_version"],
            recipe_id=value["recipe_id"],
            status=value["status"],
            method=value.get("method"),
            method_source=value["method_source"],
            path=value.get("path"),
            parameters=tuple(value.get("parameters") or ()),
            primary_parameter=value.get("primary_parameter"),
            authentication=value["authentication"],
            seed_requirements=tuple(value.get("seed_requirements") or ()),
            expected_effect=value["expected_effect"],
            cleanup=value["cleanup"],
            controls=value["controls"],
            evidence_refs=tuple(value.get("evidence_refs") or ()),
            missing=tuple(value.get("missing") or ()),
        )


def _relative_path(path: Any) -> str | None:
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    decoded = unquote(path)
    layers = [path]
    current = path
    for _ in range(4):
        current = unquote(current)
        layers.append(current)
        if current == layers[-2]:
            break
    for layer in layers:
        if ("\\" in layer or "?" in layer or "#" in layer
                or layer.startswith("//")
                or any(ord(char) < 0x20 or ord(char) == 0x7f
                       for char in layer)
                or any(part in (".", "..")
                       for part in PurePosixPath(layer).parts)):
            return None
    return decoded


def validate_request_path(path: Any) -> str:
    normalized = _relative_path(path)
    if normalized is None:
        raise ValueError("request path must be a safe local relative path")
    return normalized


def validate_request_recipe(recipe: dict[str, Any],
                            require_complete: bool = False) -> None:
    if not isinstance(recipe, dict):
        raise ValueError("request recipe must be an object")
    if recipe.get("schema_version") != RECIPE_SCHEMA_VERSION:
        raise ValueError("unsupported request recipe schema version")
    if not recipe.get("recipe_id"):
        raise ValueError("request recipe needs a stable recipe_id")
    if recipe.get("status") not in {"ready", "partial", "incomplete"}:
        raise ValueError("invalid request recipe status")
    method = recipe.get("method")
    if method is not None and method not in METHODS:
        raise ValueError("request recipe method must be GET or POST")
    path = recipe.get("path")
    if path is not None and _relative_path(path) != path:
        raise ValueError("request recipe path must be a safe relative path")
    if require_complete and (not method or not path
                             or not recipe.get("primary_parameter")
                             or recipe.get("missing")):
        raise ValueError("request recipe is incomplete")
    parameters = recipe.get("parameters") or []
    if not isinstance(parameters, list):
        raise ValueError("request recipe parameters must be an array")
    names = set()
    for parameter in parameters:
        if not isinstance(parameter, dict):
            raise ValueError("request parameter must be an object")
        name = parameter.get("name")
        if not isinstance(name, str) or not PARAMETER_NAME.fullmatch(name):
            raise ValueError("request parameter name is invalid")
        if name in names:
            raise ValueError("request recipe parameter names must be unique")
        names.add(name)
        if parameter.get("location") not in PARAMETER_LOCATIONS:
            raise ValueError("request parameter location is invalid")
        if not isinstance(parameter.get("data_type"), str):
            raise ValueError("request parameter data_type is required")
    primary = recipe.get("primary_parameter")
    if primary is not None and primary not in names:
        raise ValueError("primary_parameter must identify a recipe parameter")
    if not isinstance(recipe.get("authentication"), dict):
        raise ValueError("request recipe authentication context is required")
    if not isinstance(recipe.get("seed_requirements"), list):
        raise ValueError("seed_requirements must be an array")
    if not isinstance(recipe.get("expected_effect"), dict):
        raise ValueError("expected_effect is required")
    cleanup = recipe.get("cleanup")
    if (not isinstance(cleanup, dict)
            or cleanup.get("strategy") != "restore_seed_snapshot"
            or cleanup.get("required") is not True):
        raise ValueError("recipe must require seed snapshot restoration")
    controls = recipe.get("controls")
    if not isinstance(controls, dict) or not all(
            isinstance(controls.get(name), dict)
            for name in ("positive", "negative")):
        raise ValueError("positive and negative controls are required")


def _parameter_location(parameter: dict[str, Any], source: dict[str, Any]
                        ) -> str:
    location = parameter.get("location")
    if location in PARAMETER_LOCATIONS:
        return location
    source_name = str(parameter.get("source") or "")
    match = re.match(r"\$_(GET|POST|REQUEST|COOKIE|FILES)\b", source_name)
    if match:
        return {"GET": "query", "POST": "form", "REQUEST": "unknown",
                "COOKIE": "cookie", "FILES": "file"}[match.group(1)]
    return {"superglobal": "unknown", "rest_param": "unknown"}.get(
        str(source.get("kind") or ""), "unknown")


def _parameters(candidate: dict[str, Any], entry: dict[str, Any],
                source: dict[str, Any]) -> tuple[list[dict[str, Any]], str | None]:
    records = candidate.get("parameters") or candidate.get(
        "request_parameters") or []
    static_sources = {}
    for step in candidate.get("static_path") or []:
        match = re.search(
            r"\$_(GET|POST|REQUEST|COOKIE|FILES)\s*\[\s*"
            r"(?:['\"])?([A-Za-z0-9_.\[\]-]{1,128})(?:['\"])?\s*\]",
            str(step))
        if match:
            static_sources[match.group(2)] = {
                "GET": "query", "POST": "form", "REQUEST": "unknown",
                "COOKIE": "cookie", "FILES": "file"}[match.group(1)]
    parameters = []
    for record in records:
        if not isinstance(record, dict) or not record.get("name"):
            continue
        name = str(record["name"])
        if not PARAMETER_NAME.fullmatch(name):
            continue
        parameters.append({
            "name": name,
            "location": (record.get("location")
                         if record.get("location") in PARAMETER_LOCATIONS
                         else static_sources.get(name)
                         or _parameter_location(record, source)),
            "data_type": str(record.get("data_type") or
                              record.get("type") or "string"),
            "required": bool(record.get("required", False)),
            "source": str(record.get("source") or
                          next((str(step) for step in
                                candidate.get("static_path") or []
                                if name in str(step)), "unknown")),
            "extraction": str(record.get("extraction") or "candidate_contract"),
            "tainted": bool(record.get("tainted", name in static_sources or
                                       (name == source.get("path") and
                                        source.get("kind") in
                                        ("superglobal", "rest_param")))),
        })

    source_path = str(source.get("path") or "")
    if not parameters:
        for step in candidate.get("static_path") or []:
            match = re.search(
                r"\$_(GET|POST|REQUEST|COOKIE|FILES)\s*\[\s*"
                r"(?:['\"])?([A-Za-z0-9_.\[\]-]{1,128})(?:['\"])?\s*\]",
                str(step))
            if not match:
                continue
            source_type, name = match.groups()
            location = {"GET": "query", "POST": "form",
                        "REQUEST": "unknown", "COOKIE": "cookie",
                        "FILES": "file"}[source_type]
            parameters.append({
                "name": name, "location": location,
                "data_type": str(source.get("type") or "string"),
                "required": False, "source": str(step),
                "extraction": "static_path_superglobal", "tainted": True,
            })
            break
    if not parameters and source_path and PARAMETER_NAME.fullmatch(source_path) \
            and source.get("kind") in ("superglobal", "rest_param"):
        parameters.append({
            "name": source_path,
            "location": _parameter_location({}, source),
            "data_type": str(source.get("type") or "string"),
            "required": False,
            "source": "source.path",
            "extraction": "explicit_static_source_name",
            "tainted": True,
        })

    hook = str(entry.get("id") or "")
    action = None
    for prefix in ("wp_ajax_nopriv_", "wp_ajax_",
                   "admin_post_nopriv_", "admin_post_"):
        if hook.startswith(prefix):
            action = hook[len(prefix):]
            break
    if action and not any(p["name"] == "action" for p in parameters):
        parameters.append({
            "name": "action", "location": "form", "data_type": "string",
            "required": True, "source": "entrypoint.id",
            "extraction": "wordpress_hook", "tainted": False,
            "fixed_value": action,
        })
    nonce_parameter = candidate.get("nonce_parameter")
    if nonce_parameter and PARAMETER_NAME.fullmatch(str(nonce_parameter)) \
            and not any(p["name"] == nonce_parameter for p in parameters):
        parameters.append({
            "name": str(nonce_parameter), "location": "form",
            "data_type": "string", "required": True,
            "source": "nonce verification guard",
            "extraction": "nonce_guard_literal", "tainted": False,
        })
    primary = candidate.get("primary_parameter")
    if primary and any(p["name"] == primary for p in parameters):
        return parameters, str(primary)
    source_param = source_path if any(
        p["name"] == source_path and p["tainted"] for p in parameters) else None
    primary = source_param or next(
        (p["name"] for p in parameters if p["tainted"]), None)
    return parameters, primary


def _route(entry: dict[str, Any], candidate: dict[str, Any]
           ) -> tuple[str | None, str | None, str]:
    kind = str(entry.get("kind") or "")
    hook = str(entry.get("id") or "")
    if kind == "ajax" or hook.startswith(("wp_ajax_", "wp_ajax_nopriv_")):
        path = "/wp-admin/admin-ajax.php"
    elif kind == "admin_post" or hook.startswith((
            "admin_post_", "admin_post_nopriv_")):
        path = "/wp-admin/admin-post.php"
    elif kind == "rest":
        route = entry.get("route") or candidate.get("request_path")
        if not route and hook.startswith("/"):
            route = hook
        if route and str(route).startswith("/wp-json/"):
            path = str(route)
        else:
            path = ("/wp-json" + str(route)
                    if route and str(route).startswith("/") else None)
    else:
        path = candidate.get("request_path")
    path = _relative_path(path) if path else None

    method = (candidate.get("request_method") or entry.get("method")
              or (candidate.get("request_recipe") or {}).get("method"))
    method_source = "extracted" if method else "unknown"
    allowed = candidate.get("allowed_methods") or entry.get("methods") or []
    if not method and len(allowed) == 1:
        method = allowed[0]
        method_source = "single_registered_method"
    if not method and path in ("/wp-admin/admin-ajax.php",
                               "/wp-admin/admin-post.php"):
        method = "POST"
        method_source = "wordpress_endpoint_default"
    if method:
        method = str(method).upper()
        if method not in METHODS:
            method_source = "unsupported_method:" + method
            method = None
    return method, path, method_source


def _seed_and_effect(candidate: dict[str, Any], sink: dict[str, Any]
                     ) -> tuple[list[dict[str, Any]], dict[str, Any], bool]:
    chain = list(candidate.get("storage_chain") or [])
    container = str(candidate.get("storage_container") or
                    (chain[0] if chain else ""))
    literals = candidate.get("literals") or {}
    if not container and literals.get("option_name"):
        container = "option:" + str(literals["option_name"])
    if not container and str(sink.get("target") or "") in (
            "update_option", "add_option") and literals.get("option_key"):
        container = "option:" + str(literals["option_key"])
    if ":" in container:
        object_type, target = container.split(":", 1)
    else:
        target = ""
        target_name = str(sink.get("target") or "")
        object_type = {
            "update_option": "option", "add_option": "option",
            "update_user_meta": "user_meta", "add_user_meta": "user_meta",
            "update_post_meta": "post_meta", "add_post_meta": "post_meta",
        }.get(target_name, "unknown")
    known = bool(target)
    seed = []
    if object_type != "unknown":
        seed.append({
            "object_type": object_type,
            "target": target or None,
            "owner": "eg_administrator" if "meta" in object_type else None,
            "privacy": "private_canary",
            "initial_value": "eg_seed_value",
            "known_target": known,
        })
    effect = {
        "kind": ("option_value_change" if object_type == "option"
                 else "metadata_value_change" if "meta" in object_type
                 else "state_change"),
        "target": container or None,
        "expected_value": "unique_request_canary_token",
        "observable": "matching token in isolated-lab state/sink evidence",
        "known_target": known,
    }
    return seed, effect, known


def build_request_recipe(candidate: dict[str, Any],
                         triage: dict[str, Any] | None = None
                         ) -> dict[str, Any]:
    """Build a conservative recipe; unknown extraction stays explicit."""
    entry = candidate.get("entrypoint") or {}
    source = candidate.get("source") or {}
    sink = candidate.get("sink") or {}
    method, path, method_source = _route(entry, candidate)
    parameters, primary = _parameters(candidate, entry, source)
    seed, effect, known_target = _seed_and_effect(candidate, sink)
    actor = str(candidate.get("actor") or "unknown")
    guards = candidate.get("guards_observed") or []
    nonce_guard = any(
        guard.get("kind") == "nonce" and guard.get("dominates")
        for guard in guards)
    literals = candidate.get("literals") or {}
    nonce_parameter = candidate.get("nonce_parameter")
    if not nonce_parameter:
        nonce_parameter = next((p["name"] for p in parameters
                                if p["name"].lower() in (
                                    "_wpnonce", "nonce", "security")), None)
    if nonce_guard and not nonce_parameter:
        nonce_parameter = "_wpnonce"
    auth = {
        "actor_under_test": actor,
        "requires_login": actor not in ("anonymous", "unknown"),
        "nonce": {
            "required_by_static_guard": nonce_guard,
            "parameter": nonce_parameter,
            "action": literals.get("nonce_action"),
            "acquisition": ("harvest_from_local_seed_form"
                            if nonce_parameter else "not_extracted"),
            "status": "partial" if nonce_parameter and not literals.get(
                "nonce_action") else "known" if nonce_parameter else "unknown",
        },
    }
    controls = {
        "positive": {
            "name": "authorized_baseline",
            "actor": "administrator",
            "nonce_mode": "valid",
            "expected_effect": "state_change",
            "required": True,
        },
        "negative": {
            "name": "unauthorized_boundary",
            "actor": ("anonymous" if actor != "anonymous"
                      else "guarded_sandbox_control"),
            "nonce_mode": "absent",
            "expected_effect": "no_state_change",
            "separate_control_required": actor == "anonymous",
            "required": True,
        },
        "candidate_attempt": {"actor": actor,
                              "expected_effect": "class_specific"},
        "status": "required_before_verdict",
    }
    supplied = candidate.get("request_recipe") or {}
    if isinstance(supplied, dict):
        # Explicit, validated request metadata can refine static extraction.
        method = supplied.get("method", method)
        path = _relative_path(supplied.get("path", path))
        if supplied.get("method"):
            method_source = "explicit_request_recipe"
        if supplied.get("parameters"):
            parameters, primary = _parameters(
                {**candidate, "parameters": supplied["parameters"]},
                entry, source)
        auth.update(supplied.get("authentication") or {})
        if supplied.get("controls"):
            controls = supplied["controls"]
    missing = []
    if not path:
        missing.append("request_path")
    if not method:
        missing.append("request_method")
    if not primary:
        missing.append("primary_parameter")
    if effect["kind"] != "state_change" and not known_target:
        missing.append("state_target")
    evidence_refs = sorted(set(candidate.get("evidence_refs") or []))
    if triage:
        evidence_refs.extend(str(ref) for ref in
                             triage.get("evidence_refs") or [])
    missing = sorted(set(missing))
    status = "ready" if not missing else (
        "incomplete" if "request_path" in missing or
        "primary_parameter" in missing else "partial")
    source_identity = str(candidate.get("candidate_id") or
                          candidate.get("hypothesis_id") or "unknown")
    recipe_id = "RQ-" + hashlib.sha256(
        (source_identity + "|" + str(method) + "|" + str(path)
         + "|" + str(primary))
        .encode("utf-8")).hexdigest()[:24]
    recipe = RequestRecipe(
        schema_version=RECIPE_SCHEMA_VERSION,
        recipe_id=recipe_id,
        status=status,
        method=method,
        method_source=method_source,
        path=path,
        parameters=tuple(parameters),
        primary_parameter=primary,
        authentication=auth,
        seed_requirements=tuple(seed),
        expected_effect=effect,
        cleanup={"strategy": "restore_seed_snapshot", "required": True,
                 "delete_generated_canary": True,
                 "receipt_required": True},
        controls=controls,
        evidence_refs=tuple(sorted(set(evidence_refs))),
        missing=tuple(missing),
    ).to_dict()
    validate_request_recipe(recipe)
    return recipe