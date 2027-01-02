from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional

def now_iso(): return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00','Z')
@dataclass
class Plugin:
    slug: str = "unknown"
    active_installs: Optional[int] = None
    last_updated_at: Optional[str] = None  # ISO date
    latest_version: Optional[str] = None
    tested_version_is_latest: Optional[bool] = None  # fail-closed: unknown until evidenced
    distribution: str = "wordpress_org"  # wordpress_org|premium|github|other_public|private
    is_automattic: bool = False
    is_core: bool = False
    patchstack_mvdp: str = "unknown"  # yes|no|unknown
    wordfence_out_of_scope_asset: str = "unknown"
    closed_to_downloads: bool = False
    premium_archive_available: Optional[bool] = None
    @classmethod
    def from_dict(cls,d): return cls(**{k:v for k,v in (d or {}).items() if k in cls.__dataclass_fields__})
@dataclass
class Finding:
    vuln_class: str = "unknown"
    actor: str = "unauthenticated"
    custom_role_cap_equivalence: str = "unknown"
    custom_role_admin_granted: bool = False
    impact_tags: list = field(default_factory=list)
    prerequisites: list = field(default_factory=list)
    default_config: Optional[bool] = None  # fail-closed: unknown until evidenced
    ui_required: str = "none"  # none|click|hover|keypress
    attack_complexity: str = "low"  # low|high
    ac_h_realistic: Optional[bool] = None
    identifier_guessable: Optional[bool] = None  # fail-closed: unknown until evidenced
    file_path_control: str = "full"
    file_extension_control: str = "full"
    option_significance: str = "unknown"  # significant|minor|unknown
    data_sensitivity: Optional[str] = None
    demonstrated_impact: Optional[bool] = None  # fail-closed: unknown until evidenced
    meaningful_confidentiality_impact: Optional[bool] = None
    xss_kind: Optional[str] = None
    xss_auto_execute: Optional[bool] = None
    csrf_resulting_action: Optional[str] = None
    csrf_multi_step: bool = False
    idor_object_type: Optional[str] = None
    priv_esc_target: Optional[str] = None
    object_injection_pop_chain: str = "unknown"  # own|core|none|unknown
    dos_scope: Optional[str] = None
    dos_volume_dependent: bool = False
    cvss_vector: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_single_low_impact: bool = False
    leverage_to_higher_impact: bool = False
    full_site_compromise: bool = False
    working_exploit: Optional[bool] = None  # fail-closed: unknown until evidenced (was True!)
    known_duplicate: str = "no"  # no|yes|unknown
    submitted_elsewhere: Optional[str] = None
    privileges_required: str = "none"  # none|low|high
    blind_ssrf: bool = False
    php_file_impact: Optional[bool] = None
    admin_target: Optional[bool] = None
    target_privilege: Optional[str] = None
    @classmethod
    def from_dict(cls,d): return cls(**{k:v for k,v in (d or {}).items() if k in cls.__dataclass_fields__})
@dataclass
class Researcher:
    wordfence_tier: str = "standard"  # standard|resourceful|1337
    wordfence_pending: int = 0
    wordfence_slowdown: bool = False
@dataclass
class Reason:
    rule: str
    outcome: str
    evidence: str  # pass|fail|unknown|warn
@dataclass
class Evaluation:
    program: str
    status: str
    reasons: list = field(default_factory=list)
    rules_version: str = ""
    evaluated_at: str = field(default_factory=now_iso)
    xp_estimate: Optional[float] = None
    zeroday_tier_usd: Optional[float] = None
    bounty_estimate_usd: Optional[float] = None
    disclosure_only: bool = False
    def to_dict(self): return asdict(self)
    @property
    def missing_evidence(self): return [r.evidence for r in self.reasons if r.outcome=="unknown"]
def finalize(program,reasons,rules_version,**kw):
    # Evaluator eligibility projection (kept for shim compatibility):
    # derives Evaluation.status from reason outcomes.
    status = (
        "ineligible"
        if any(r.outcome=="fail" for r in reasons)
        else (
            "unknown"
            if any(r.outcome=="unknown" for r in reasons)
            else "eligible"
        )
    )
    return Evaluation(program,status,reasons,rules_version,**kw)
