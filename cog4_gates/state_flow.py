"""Static writer/reader model for cross-request WordPress state flows.

Plan 05 foundation: extract option/meta/transient writes and reads, then pair
them into state-flow candidates. This is deliberately conservative: a literal
or variable key expression is recorded verbatim, and unknown keys are kept as
``None`` rather than guessed.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

# function name -> (container kind, operation)
_STATE_FUNCTIONS: dict[str, tuple[str, str]] = {
    "update_option": ("option", "write"),
    "add_option": ("option", "write"),
    "delete_option": ("option", "write"),
    "update_site_option": ("site_option", "write"),
    "add_site_option": ("site_option", "write"),
    "update_post_meta": ("post_meta", "write"),
    "add_post_meta": ("post_meta", "write"),
    "update_user_meta": ("user_meta", "write"),
    "add_user_meta": ("user_meta", "write"),
    "update_term_meta": ("term_meta", "write"),
    "add_term_meta": ("term_meta", "write"),
    "set_transient": ("transient", "write"),
    "set_site_transient": ("site_transient", "write"),
    "get_option": ("option", "read"),
    "get_site_option": ("site_option", "read"),
    "get_post_meta": ("post_meta", "read"),
    "get_user_meta": ("user_meta", "read"),
    "get_term_meta": ("term_meta", "read"),
    "get_transient": ("transient", "read"),
    "get_site_transient": ("site_transient", "read"),
}

_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(([^;()]*?)\)", re.DOTALL)


@dataclass(frozen=True)
class StateAccess:
    file_path: str
    line: int
    function: str
    container: str
    operation: str
    key: str | None
    raw_key: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class StateFlow:
    container: str
    key: str | None
    writer: StateAccess
    reader: StateAccess
    cross_file: bool

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["writer"] = self.writer.to_dict()
        data["reader"] = self.reader.to_dict()
        return data


@dataclass
class StateFlowIndex:
    accesses: list[StateAccess]
    _flows_cache: list[StateFlow] | None = None

    def flows(self) -> list[StateFlow]:
        # Group by (container, key): the naive writers x readers cross
        # product is quadratic in workspace size (and this is re-called
        # per candidate by detector annotators). Semantics preserved:
        # same-container pairs where keys match, or either key is None.
        if self._flows_cache is not None:
            return self._flows_cache
        writers_by: dict[tuple[str, str | None], list[StateAccess]] = {}
        readers_by: dict[tuple[str, str | None], list[StateAccess]] = {}
        for a in self.accesses:
            if a.operation == "write":
                writers_by.setdefault((a.container, a.key), []).append(a)
            elif a.operation == "read":
                readers_by.setdefault((a.container, a.key), []).append(a)
        found: list[StateFlow] = []
        seen: set[tuple[int, int]] = set()

        def _pair(w: StateAccess, r: StateAccess) -> None:
            if w is r:
                return
            ident = (id(w), id(r))
            if ident in seen:
                return
            seen.add(ident)
            found.append(StateFlow(container=w.container, key=w.key if w.key is not None else r.key, writer=w, reader=r, cross_file=w.file_path != r.file_path))

        for (container, key), writers in writers_by.items():
            # exact key matches
            for r in readers_by.get((container, key), []):
                for w in writers:
                    _pair(w, r)
            if key is not None:
                continue
            # None-key writers pair with every reader in the container;
            # None-key readers pair with every writer (handled below via
            # the keyed-writer loop when readers_by has a None bucket).
            for (c2, _k2), readers in readers_by.items():
                if c2 != container:
                    continue
                if _k2 is None:
                    continue  # exact (None, None) handled above
                for w in writers:
                    for r in readers:
                        _pair(w, r)
        # None-key readers pair with every writer in the container
        # (keyed or not); None-key writers were handled above.
        for (container, _key), readers in readers_by.items():
            if _key is not None:
                continue
            for (c2, _k2), writers in writers_by.items():
                if c2 != container or _k2 is None:
                    continue  # (None, None) already paired exactly above
                for w in writers:
                    for r in readers:
                        _pair(w, r)
        self._flows_cache = found
        return found

    def to_dict(self) -> dict[str, Any]:
        return {"accesses": [a.to_dict() for a in self.accesses]}


def _normalize_key(raw: str) -> tuple[str | None, str]:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1], value
    if value.startswith("$"):
        return None, value
    return value or None, value


def extract_state_accesses(file_path: str, text: str) -> list[StateAccess]:
    """Extract state reads and writes from PHP source text."""
    accesses: list[StateAccess] = []
    for match in _CALL_RE.finditer(text):
        fn = match.group(1)
        spec = _STATE_FUNCTIONS.get(fn)
        if spec is None:
            continue
        container, operation = spec
        args = match.group(2)
        first = args.split(",", 1)[0] if args else ""
        key, raw_key = _normalize_key(first)
        line = text.count("\n", 0, match.start()) + 1
        accesses.append(
            StateAccess(
                file_path=file_path,
                line=line,
                function=fn,
                container=container,
                operation=operation,
                key=key,
                raw_key=raw_key,
            )
        )
    return accesses


def index_workspace_state_flow(
    workspace: Path | str,
    *,
    files: Iterable[Path] | None = None,
) -> StateFlowIndex:
    """Scan a workspace (or explicit PHP files) for state accesses."""
    root = Path(workspace)
    targets = list(files) if files is not None else sorted(root.rglob("*.php"))
    accesses: list[StateAccess] = []
    for path in targets:
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.name
        accesses.extend(extract_state_accesses(rel, text))
    return StateFlowIndex(accesses=accesses)
