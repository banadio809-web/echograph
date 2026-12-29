"""CFG dominator + guard lattice proof (Cooper-Harvey-Kennedy).

A sink is guarded only when the capability/nonce guard block dominates the sink
in the CFG. Noreturn guard blocks do not contribute successor edges (their
branch exits the function).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

CAP_NONE = 0
CAP_SUBSCRIBER = 1
CAP_CONTRIBUTOR = 2
CAP_MANAGE_OPTIONS = 3


@dataclass(frozen=True)
class GuardBlock:
    id: str
    successors: tuple[str, ...] = ()
    capability_level: int | None = None
    nonce_verified: bool | None = None
    noreturn: bool = False


def _pruned_successors(blocks: Sequence[GuardBlock]) -> dict[str, tuple[str, ...]]:
    by_id = {b.id: b for b in blocks}
    return {
        b.id: (() if b.noreturn else tuple(s for s in b.successors if s in by_id))
        for b in blocks
    }


def _compute_dominators(blocks: Sequence[GuardBlock], entry: str):
    succ = _pruned_successors(blocks)
    by_id = {b.id: b for b in blocks}
    if entry not in by_id:
        return {}, {}, set()
    reachable = {entry}
    stack = [entry]
    while stack:
        u = stack.pop()
        for v in succ.get(u, ()):
            if v not in reachable:
                reachable.add(v)
                stack.append(v)

    preds: dict[str, set[str]] = {n: set() for n in reachable}
    for u in reachable:
        for v in succ.get(u, ()):
            if v in reachable:
                preds[v].add(u)

    visited: set[str] = set()
    post: list[str] = []

    def dfs(u: str) -> None:
        visited.add(u)
        for v in succ.get(u, ()):
            if v in reachable and v not in visited:
                dfs(v)
        post.append(u)

    dfs(entry)
    rpo = list(reversed(post))
    index = {n: i for i, n in enumerate(rpo)}
    idom: dict[str, str] = {entry: entry}

    def intersect(a: str, b: str) -> str:
        while a != b:
            ia, ib = index[a], index[b]
            if ia is None or ib is None:
                return entry
            if ia > ib:
                a = idom.get(a, entry)
            else:
                b = idom.get(b, entry)
        return a

    changed = True
    while changed:
        changed = False
        for n in rpo:
            if n == entry:
                continue
            processed = [p for p in preds[n] if p in idom]
            if not processed:
                continue
            new = processed[0]
            for p in processed[1:]:
                new = intersect(new, p)
            if idom.get(n) != new:
                idom[n] = new
                changed = True
    return idom, succ, reachable


def prove_dominator_guard(
    blocks: Sequence[GuardBlock],
    entry: str,
    sink: str,
    *,
    required_capability: int = CAP_NONE,
    require_nonce: bool = False,
) -> dict:
    """Prove whether the sink is dominated by a sufficient guard."""
    idom, succ, reachable = _compute_dominators(blocks, entry)
    if sink not in reachable:
        return {
            "schema_version": "1.0.0",
            "record_type": "dominator_guard_proof",
            "proven": False,
            "reachable": False,
            "capability_level": CAP_NONE,
            "nonce_verified": False,
            "reason": "sink_unreachable",
            "dominator_chain": [],
        }

    chain: list[str] = []
    cur = sink
    while True:
        chain.append(cur)
        if cur == entry:
            break
        if cur not in idom:
            break
        cur = idom[cur]

    by_id = {b.id: b for b in blocks}
    caps = [by_id[n].capability_level for n in chain
            if n in by_id and by_id[n].capability_level is not None]
    nonce_seen = [by_id[n].nonce_verified for n in chain
                  if n in by_id and by_id[n].nonce_verified is not None]
    cap_level = max(caps) if caps else CAP_NONE
    nonce_ok = all(bool(v) for v in nonce_seen) if nonce_seen else False

    proven = cap_level >= required_capability and (not require_nonce or nonce_ok)
    reason = "dominating_guard" if proven else (
        "nonce_missing" if require_nonce and not nonce_ok else "insufficient_capability"
    )
    return {
        "schema_version": "1.0.0",
        "record_type": "dominator_guard_proof",
        "proven": proven,
        "reachable": True,
        "capability_level": cap_level,
        "nonce_verified": nonce_ok,
        "reason": reason,
        "dominator_chain": chain,
    }
