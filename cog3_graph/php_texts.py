"""Shared in-memory PHP source loader (item 7).

One maximal read of the workspace tree, threaded into every analyser
(actor lattice, summaries, builtin scanner, CPG, Echograph) instead of
each re-reading the tree (4-6 passes). Each analyser still applies its
own vendor/skip rules to the returned mapping; when no mapping is
supplied they fall back to their legacy on-disk reads.
"""
from __future__ import annotations

from pathlib import Path


def load_php_texts(workspace):
    """Return {workspace-relative posix path: text} for every .php file.

    Maximal set: no vendor/node_modules filtering here (consumers differ).
    Symlinks are skipped, matching the existing scanners.
    """
    root = Path(workspace).resolve()
    texts = {}
    if not root.is_dir():
        return texts
    for path in sorted(root.rglob("*.php")):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        try:
            texts[rel] = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return texts


def select_php_texts(php_texts, rel_files):
    """Filter a shared mapping to rel_files. None in -> None out.

    Callers keep their legacy on-disk path when this returns None.
    """
    if php_texts is None:
        return None
    if rel_files is None:
        return dict(php_texts)
    wanted = {str(r).replace(chr(92), "/") for r in rel_files}
    return {rel: text for rel, text in php_texts.items() if rel in wanted}


__all__ = ["load_php_texts", "select_php_texts"]
