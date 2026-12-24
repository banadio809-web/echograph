"""Unified defensive WordPress plugin auditing harness (Cogs 1 through 6)."""

from .pipeline import PipelineConfig, PipelineSummary, run_pipeline
from .storage_adr import (
    BlobStore,
    ControlDB,
    WPHarnessLayout,
    finalize_graph_shard,
    init_wpharness_home,
    write_staging_batch,
)

__all__ = [
    "BlobStore",
    "ControlDB",
    "PipelineConfig",
    "PipelineSummary",
    "WPHarnessLayout",
    "__version__",
    "finalize_graph_shard",
    "init_wpharness_home",
    "run_pipeline",
    "write_staging_batch",
]
__version__ = "1.0.0"
