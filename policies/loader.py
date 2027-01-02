"""Single policy plane: fail-closed JSON policy loading.

Every policy file under policies/ is registered in policies/manifest.json
with a JSON Schema (schema/policies/*.schema.json, all with
additionalProperties=false). Loading parses each file, validates it
against its schema (unknown/typo keys, missing required keys and type
errors raise PolicyValidationError), and hands it to the registered loader.

Schema validation is the single plane implementation driven by jsonschema
(Draft202012), a mandatory core dependency: it is imported at module top so
a missing package fails loudly at import time instead of silently
downgrading to a subset validator. There is no hand-rolled fallback.

Schemas and validated policy documents are cached with stamp+hash
invalidation (path, mtime_ns, size, sha256): the mtime/size stamp is the
fast path; when it matches but content may have changed underneath
(same-size edit with preserved mtime), the sha256 catches it. Cached
documents are deep-copied on hit because callers mutate them.
Generated constants live in policies/constants.py (regenerate with
scripts/generate_policy_constants.py).
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import jsonschema

__all__ = [
    "PolicyLoadError",
    "PolicyValidationError",
    "default_policies_dir",
    "default_schema_dir",
    "load_json_object",
    "load_policy_manifest",
    "validate_against_schema",
    "load_policy",
    "load_echograph_policies",
    "load_all_policies",
    "policy_search_paths",
    "load_schema_cached",
    "validate_document",
    "clear_policy_caches",
]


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


def _file_stamp(path):
    """Return (mtime_ns, size, sha256) for a file; sha is None when unreadable."""
    st = Path(path).stat()
    return (st.st_mtime_ns, st.st_size)


def _file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class _SchemaCache:
    """One stamp+hash schema cache for every consumer of the plane.

    Keyed by (path_str, mtime_ns, size, sha256). The (mtime_ns, size) stamp
    is checked first; on a stamp mismatch the file is re-read and its sha256
    becomes part of the key, so a same-size edit with a forged/unchanged
    mtime is still reloaded when the hash differs, and an unchanged file
    costs one stat. Entries whose file vanished are dropped.
    """

    def __init__(self):
        self._entries = {}  # path_str -> (mtime_ns, size, sha256, doc)
        self._stamps = {}  # path_str -> (mtime_ns, size)

    def get(self, path):
        p = Path(path)
        path_str = str(p)
        try:
            stamp = _file_stamp(p)
        except OSError:
            self._entries.pop(path_str, None)
            self._stamps.pop(path_str, None)
            return None
        entry = self._entries.get(path_str)
        if entry is not None and self._stamps.get(path_str) == stamp:
            # Stamp matches: trust it only if the cached sha still describes
            # the file OR the stamp is fresh enough to be the fast path.
            # Re-hash cheaply only when size matches but mtime could have
            # been preserved across an edit -- hash verification is the
            # safety net, and schema files are small.
            try:
                if _file_sha256(p) == entry[2]:
                    return copy.deepcopy(entry[3])
            except OSError:
                pass
        sha = _file_sha256(p)
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._entries.pop(path_str, None)
            self._stamps.pop(path_str, None)
            return None
        self._entries[path_str] = (stamp[0], stamp[1], sha, doc)
        self._stamps[path_str] = stamp
        return copy.deepcopy(doc)

    def clear(self):
        self._entries.clear()
        self._stamps.clear()


_SCHEMA_CACHE = _SchemaCache()


def load_schema_cached(path):
    """Cached schema load from the plane cache; None when the file is absent."""
    return _SCHEMA_CACHE.get(path)


def clear_policy_caches():
    """Drop every plane cache (schema cache + cached policy documents)."""
    _SCHEMA_CACHE.clear()
    _POLICY_CACHE.clear()


def validate_against_schema(document, schema, label="document"):
    """The single plane validator: jsonschema (Draft202012) only.

    jsonschema is a core dependency imported at module top; a missing
    package fails at import time, never silently here. No subset fallback:
    rules jsonschema implements (pattern, format-free constraints,
    additionalProperties, oneOf...) are all enforced.
    """
    cls = jsonschema.validators.validator_for(schema)
    validator = cls(schema)
    errs = sorted(validator.iter_errors(document), key=lambda e: list(e.path))
    if errs:
        msgs = [label + ": " + e.message for e in errs]
        raise PolicyValidationError(
            "Policy validation failed (jsonschema, "
            + label
            + "): "
            + "; ".join(msgs),
            errors=msgs,
        )


def validate_document(document, schema_path, label="document"):
    """Validate a document against the schema file at schema_path (cached)."""
    schema = load_schema_cached(schema_path)
    if schema is None:
        raise PolicyLoadError("Schema file missing or unreadable (" + label + "): " + str(schema_path))
    validate_against_schema(document, schema, label=label)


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
    schema = _SCHEMA_CACHE.get(sdir / "policy_manifest.schema.json")
    if schema is None:
        raise PolicyLoadError("Policy manifest schema missing: " + str(sdir / "policy_manifest.schema.json"))
    validate_against_schema(manifest, schema, label="policy manifest")
    return copy.deepcopy(manifest)


def _entry(name, policies_dir):
    base = Path(policies_dir) if policies_dir is not None else default_policies_dir()
    manifest = load_policy_manifest(base)
    entry = (manifest.get("policies") or {}).get(name)
    if not isinstance(entry, dict):
        raise PolicyLoadError("Policy " + repr(name) + " is not registered in policies/manifest.json")
    repo = _repo_root()
    rel = entry.get("file", "")
    parent_local = base.parent / rel
    inner_local = base / Path(rel).name
    if parent_local.is_file():
        file_path = parent_local
    elif inner_local.is_file():
        file_path = inner_local
    else:
        file_path = repo / rel
    return entry, file_path, repo / entry.get("schema", "")


_POLICY_CACHE = {}


def _validated_policy_document(name, file_path, schema_path):
    """Load+validate a policy file, memoised on (name, file, schema stamps+hashes).

    Returns a deep copy so callers may mutate freely.
    """
    try:
        fstamp = _file_stamp(file_path)
        fsha = _file_sha256(file_path)
        sstamp = _file_stamp(schema_path) if Path(schema_path).is_file() else None
        ssha = _file_sha256(schema_path) if sstamp is not None else None
    except OSError:
        return None
    key = (name, str(file_path), str(schema_path), fstamp, fsha, sstamp, ssha)
    cached = _POLICY_CACHE.get(key)
    if cached is not None:
        return copy.deepcopy(cached)
    document = load_json_object(file_path, name)
    schema = load_json_object(schema_path, name + " schema")
    validate_against_schema(document, schema, label=name)
    _POLICY_CACHE[key] = copy.deepcopy(document)
    return document


def load_policy(name, policies_dir=None, schema_dir=None):
    entry, file_path, schema_path = _entry(name, policies_dir)
    if schema_dir is not None:
        schema_path = Path(schema_dir) / Path(entry.get("schema", "")).name
    doc = _validated_policy_document(name, file_path, schema_path)
    if doc is not None:
        return doc
    document = load_json_object(file_path, name)
    schema = load_json_object(schema_path, name + " schema")
    validate_against_schema(document, schema, label=name)
    return document


_ECHOGRAPH_FILES = (
    "sources",
    "sanitizers",
    "sinks",
    "scope_sinks",
    "guard_models",
    "payload_families",
    "pattern_policies",
    "taint_lattice",
)


def load_echograph_policies(policy_dir=None):
    pdir = Path(policy_dir) if policy_dir is not None else default_policies_dir() / "echograph"
    sdir = default_schema_dir() / "policies"
    policies = {"versions": {}}
    for key in _ECHOGRAPH_FILES:
        fname = key + ".json"
        document = load_json_object(pdir / fname, "echograph/" + key)
        schema = load_schema_cached(sdir / (key + ".schema.json"))
        if schema is None:
            raise PolicyLoadError("Echograph schema missing: " + str(sdir / (key + ".schema.json")))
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
