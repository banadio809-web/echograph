"""Single policy plane: fail-closed JSON policy loading.

Every policy file under policies/ is registered in policies/manifest.json
with a JSON Schema (schema/policies/*.schema.json, all with
additionalProperties=false). Loading parses each file, validates it
against its schema (unknown/typo keys, missing required keys and type
errors raise PolicyValidationError), and hands it to the registered loader.
Schema validation always runs a strict built-in subset validator; when the
optional jsonschema package is installed it runs additionally.
Generated constants live in policies/constants.py (regenerate with
scripts/generate_policy_constants.py).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

__all__ = ["PolicyLoadError","PolicyValidationError","default_policies_dir","default_schema_dir","load_json_object","load_policy_manifest","validate_against_schema","load_policy","load_echograph_policies","load_all_policies","policy_search_paths"]


class PolicyLoadError(RuntimeError):
    pass


class PolicyValidationError(PolicyLoadError):
    def __init__(self, message, errors=None):
        super().__init__(message)
        self.errors = list(errors or [message])


def _repo_root():
    return Path(__file__).resolve().parent.parent


def default_policies_dir():
    return Path(__file__).resolve().parent


def default_schema_dir():
    return _repo_root() / "schema"


def policy_search_paths():
    return [default_policies_dir(), _repo_root() / "policies"]


def _type_ok(value, t):
    if t == "object": return isinstance(value, dict)
    if t == "array": return isinstance(value, list)
    if t == "string": return isinstance(value, str)
    if t == "integer": return isinstance(value, int) and not isinstance(value, bool)
    if t == "number": return isinstance(value, (int, float)) and not isinstance(value, bool)
    if t == "boolean": return isinstance(value, bool)
    if t == "null": return value is None
    return True


def _resolve(schema, root):
    ref = schema.get("$ref") if isinstance(schema, dict) else None
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return schema
    node = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            return schema
        node = node[part]
    return node if isinstance(node, dict) else schema


def _validate(value, schema, root, path, errors):
    schema = _resolve(schema, root)
    if not isinstance(schema, dict):
        return
    if "oneOf" in schema:
        ok = 0
        for sub in schema.get("oneOf") or []:
            probe = []
            _validate(value, sub if isinstance(sub, dict) else {}, root, path, probe)
            if not probe: ok += 1
        if ok != 1:
            errors.append(path + ": must match exactly one schema in oneOf (matched " + str(ok) + ")")
    if "const" in schema and value != schema["const"]:
        errors.append(path + ": must equal " + repr(schema["const"]))
    if "enum" in schema and value not in schema["enum"]:
        errors.append(path + ": " + repr(value) + " not in enum " + repr(schema["enum"]))
    types = schema.get("type")
    if isinstance(types, str): types = [types]
    if isinstance(types, list) and types:
        if not any(_type_ok(value, t) for t in types):
            errors.append(path + ": expected type " + "/".join(types) + ", got " + type(value).__name__)
            return
    if isinstance(value, dict):
        props = schema.get("properties") or {}
        for req in schema.get("required") or []:
            if req not in value:
                errors.append(path + ": missing required key " + repr(req))
        addl = schema.get("additionalProperties")
        if addl is False:
            for key in value:
                if key not in props:
                    errors.append(path + ": unknown key " + repr(key) + " (policy typo? failing closed)")
        for key, item in value.items():
            if key in props:
                _validate(item, props[key], root, path + "." + key, errors)
            elif isinstance(addl, dict):
                _validate(item, addl, root, path + "." + key, errors)
        mn = schema.get("minProperties")
        if isinstance(mn, int) and len(value) < mn:
            errors.append(path + ": expected at least " + str(mn) + " properties")
    elif isinstance(value, list):
        items = schema.get("items")
        if isinstance(items, dict):
            for i, item in enumerate(value):
                _validate(item, items, root, path + "[" + str(i) + "]", errors)
        mn = schema.get("minItems")
        if isinstance(mn, int) and len(value) < mn:
            errors.append(path + ": expected at least " + str(mn) + " items")
        mx = schema.get("maxItems")
        if isinstance(mx, int) and len(value) > mx:
            errors.append(path + ": expected at most " + str(mx) + " items")
    elif isinstance(value, str):
        ml = schema.get("minLength")
        if isinstance(ml, int) and len(value) < ml:
            errors.append(path + ": string shorter than minLength " + str(ml))
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        mn = schema.get("minimum")
        if isinstance(mn, (int, float)) and value < mn:
            errors.append(path + ": " + str(value) + " below minimum " + str(mn))
        ex = schema.get("exclusiveMinimum")
        if isinstance(ex, (int, float)) and value <= ex:
            errors.append(path + ": " + str(value) + " not above exclusiveMinimum " + str(ex))
        mxx = schema.get("maximum")
        if isinstance(mxx, (int, float)) and value > mxx:
            errors.append(path + ": " + str(value) + " above maximum " + str(mxx))


def validate_against_schema(document, schema, label="document"):
    errors = []
    _validate(document, schema, schema, label, errors)
    if errors:
        raise PolicyValidationError("Policy validation failed (" + label + "): " + "; ".join(errors), errors=errors)
    try:
        import jsonschema
    except ImportError:
        return
    try:
        cls = jsonschema.validators.validator_for(schema)
        validator = cls(schema)
        errs = sorted(validator.iter_errors(document), key=lambda e: list(e.path))
        if errs:
            msgs = [label + ": " + e.message for e in errs]
            raise PolicyValidationError("Policy validation failed (jsonschema, " + label + "): " + "; ".join(msgs), errors=msgs)
    except PolicyValidationError:
        raise
    except Exception:
        return


def load_json_object(path, label):
    p = Path(path)
    if not p.is_file():
        raise PolicyLoadError("Required policy file missing (" + label + "): " + str(p))
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyLoadError("Failed to parse policy JSON (" + label + "): " + str(p) + ": " + str(exc)) from exc
    if not isinstance(data, dict):
        raise PolicyValidationError("Policy file must contain a JSON object (" + label + "): " + str(p))
    return data


def load_policy_manifest(policies_dir=None, schema_dir=None):
    base = Path(policies_dir) if policies_dir is not None else default_policies_dir()
    sdir = Path(schema_dir) if schema_dir is not None else default_schema_dir()
    manifest = load_json_object(base / "manifest.json", "policy manifest")
    schema = load_json_object(sdir / "policy_manifest.schema.json", "policy manifest schema")
    validate_against_schema(manifest, schema, label="policy manifest")
    return manifest


def _entry(name, policies_dir):
    base = Path(policies_dir) if policies_dir is not None else default_policies_dir()
    manifest = load_policy_manifest(base)
    entry = (manifest.get("policies") or {}).get(name)
    if not isinstance(entry, dict):
        raise PolicyLoadError("Policy " + repr(name) + " is not registered in policies/manifest.json")
    repo = _repo_root()
    rel = entry.get("file", "")
    # Prefer the explicitly requested policies dir (e.g. a copied tree in
    # tests): manifest paths are repo-relative ("policies/x.json"), so
    # resolve under the policies dir's parent first, then the basename
    # inside the policies dir, and only then the repo copy.
    parent_local = base.parent / rel
    inner_local = base / Path(rel).name
    if parent_local.is_file():
        file_path = parent_local
    elif inner_local.is_file():
        file_path = inner_local
    else:
        file_path = repo / rel
    return entry, file_path, repo / entry.get("schema", "")


def load_policy(name, policies_dir=None, schema_dir=None):
    entry, file_path, schema_path = _entry(name, policies_dir)
    if schema_dir is not None:
        schema_path = Path(schema_dir) / Path(entry.get("schema", "")).name
    document = load_json_object(file_path, name)
    schema = load_json_object(schema_path, name + " schema")
    validate_against_schema(document, schema, label=name)
    return document


_ECHOGRAPH_FILES = ("sources","sanitizers","sinks","scope_sinks","guard_models","payload_families","pattern_policies","taint_lattice")


def load_echograph_policies(policy_dir=None):
    pdir = Path(policy_dir) if policy_dir is not None else default_policies_dir() / "echograph"
    sdir = default_schema_dir() / "policies"
    policies = {"versions": {}}
    for key in _ECHOGRAPH_FILES:
        fname = key + ".json"
        document = load_json_object(pdir / fname, "echograph/" + key)
        schema = load_json_object(sdir / (key + ".schema.json"), "echograph/" + key + " schema")
        validate_against_schema(document, schema, label="echograph/" + key)
        policies[key] = document
        policies["versions"][key] = document.get("version", document.get("schema_version", "unknown"))
    policies["sink_by_target"] = {s["target"]: s for s in policies["sinks"].get("sinks", [])}
    policies["sanitizer_by_fn"] = {s["fn"]: s for s in policies["sanitizers"].get("sanitizers", [])}
    policies["family_by_context"] = {f["context"]: f for f in policies["payload_families"].get("families", [])}
    return policies


def load_all_policies(policies_dir=None, schema_dir=None):
    base = Path(policies_dir) if policies_dir is not None else default_policies_dir()
    manifest = load_policy_manifest(base, schema_dir)
    out = {}
    for name in manifest.get("policies", {}):
        if name.startswith("echograph/"):
            continue
        out[name] = load_policy(name, policies_dir=base, schema_dir=schema_dir)
    out["echograph"] = load_echograph_policies(base / "echograph")
    return out
