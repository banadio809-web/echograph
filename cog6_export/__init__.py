"""Cog 6: Pre-Filing Dedupe, Packet Builder & Remediation Exporter."""

from cog6_export.dedupe import (
    DedupeConnector,
    DedupeEngine,
    DedupeMatch,
    DedupeResult,
    DedupeVerdict,
    GitHubIssuesConnector,
    OSVAdvisoryConnector,
    WebSearchFallbackConnector,
    WordfenceFeedConnector,
)
from cog6_export.models import (
    EligibilityDecision,
    SurvivorFinding,
    WorkspaceManifest,
    load_eligibility,
    load_manifest,
    load_survivors,
)
from cog6_export.lab_pack import DirectoryLabPackHook, LabPackResult, scaffold_lab_pack
from cog6_export.packets import (
    DO_NOT_PASTE_MARKER,
    OWASP_2021_CLASSES,
    OWASP_2021_MAP,
    WORDFENCE_POC_TYPES,
    WORDFENCE_SOFTWARE_TYPES,
    PacketValidationError,
    PatchstackPacketBuilder,
    WordfencePacketBuilder,
    map_owasp_2021,
)
from cog6_export.sarif_export import (
    export_remediation_jsonl,
    export_sarif,
    synthesize_remediation,
)
from cog6_export.workflow import (
    CircuitBreakerStatus,
    ProgramLimits,
    WorkflowDB,
    WorkflowState,
    WorkflowTransitionError,
)

__all__ = [
    "CircuitBreakerStatus",
    "DedupeConnector",
    "DedupeEngine",
    "DedupeMatch",
    "DedupeResult",
    "DO_NOT_PASTE_MARKER",
    "DedupeVerdict",
    "DirectoryLabPackHook",
    "LabPackResult",
    "OWASP_2021_CLASSES",
    "PacketValidationError",
    "WORDFENCE_POC_TYPES",
    "WORDFENCE_SOFTWARE_TYPES",
    "scaffold_lab_pack",
    "EligibilityDecision",
    "GitHubIssuesConnector",
    "OSVAdvisoryConnector",
    "OWASP_2021_MAP",
    "PatchstackPacketBuilder",
    "ProgramLimits",
    "SurvivorFinding",
    "WebSearchFallbackConnector",
    "WordfenceFeedConnector",
    "WordfencePacketBuilder",
    "WorkflowDB",
    "WorkflowState",
    "WorkflowTransitionError",
    "WorkspaceManifest",
    "export_remediation_jsonl",
    "export_sarif",
    "load_eligibility",
    "load_manifest",
    "load_survivors",
    "map_owasp_2021",
    "synthesize_remediation",
]
__version__ = "0.1.0"
