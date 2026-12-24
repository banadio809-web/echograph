"""Cog 3: SQLite Code Graph & AST Surface Indexer."""

from .db import CodeGraphDB, compute_evidence_hash
from .indexer import Cog3Indexer, IndexResult
from .stub_generator import generate_entry_stubs

__all__ = [
    "CodeGraphDB",
    "Cog3Indexer",
    "IndexResult",
    "compute_evidence_hash",
    "generate_entry_stubs",
]
__version__ = "1.0.0"
