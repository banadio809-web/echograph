from .models import Reason, finalize
from .taxonomy import *
RULES_VERSION="wordfence-2026-12-22"
TIERS={"standard":{"other_threshold":50000,"pending_limit":10},"resourceful":{"other_threshold":10000,"pending_limit":25},"1337":{"other_threshold":500,"pending_limit":50}}
def evaluate_wordfence(f,p,researcher=None,wordfence_bounty_estimate_usd=None):
    from .models import Researcher
    researcher=researcher or Researcher(); tier=TIERS.get(researcher.wordfence_tier,TIERS["standard"]); R=[]
    def add(rule,out,ev): R.append(Reason(rule,out,ev))
    if p.is_automattic: add("scope","fail","Automattic component routes to HackerOne first")
    if p.wordfence_out_of_scope_asset=="yes": add("scope","fail","listed out-of-scope asset")
    elif p.wordfence_out_of_scope_asset=="unknown": add("scope","warn","wordfence_out_of_scope_asset unknown; verify before submission")
    if p.tested_version_is_latest is False: add("scope","fail","not latest version")
    # Actor
    if f.actor in {"unauthenticated","subscriber","customer"}: add("actor","pass",f"actor {f.actor}")
    elif f.actor=="custom":
        if f.custom_role_cap_equivalence in {"subscriber","customer"}: add("actor","pass","custom role equivalent to Subscriber/Customer")
        elif f.custom_role_cap_equivalence=="above": add("actor","fail","custom role above Subscriber/Customer")
        else: add("actor","unknown","custom_role_cap_equivalence missing")
    else: add("actor","fail",f"actor {f.actor} out of scope (Contributor/Author/PR:H excluded)")
    if f.privileges_required=="high": add("actor","fail","PR:H excluded")
    cls=f.vuln_class
    # Object injection without usable gadget; api-key classes already in OUT
    if cls=="php_object_injection" and f.object_injection_pop_chain in {"none"}:
        add("type","fail","object injection without usable gadget excluded")
    elif cls in WORDFENCE_OUT:
        add("type","fail",f"type {cls} explicitly out of scope")
    else:
        if cls in HIGH_THREAT: threshold,band=25,"high-threat"
        elif cls in COMMON_DANGEROUS: threshold,band=500,"common/dangerous"
        else: threshold,band=tier["other_threshold"],f"other ({researcher.wordfence_tier} tier)"
        n=p.active_installs
        if n is None: add("installs","unknown","active_installs missing")
        elif n<threshold: add("installs","fail",f"{n} installs < {threshold} for {band}")
        else:
            add("installs","pass",f"{n} installs >= {threshold} for {band}")
            # Listing constraints in low bands
            if band=="high-threat" and 25<=n<1000 and p.distribution!="wordpress_org":
                add("listing","fail","25-999 high-threat must be WordPress.org listed")
            if band=="common/dangerous" and 500<=n<1000 and p.distribution!="wordpress_org":
                add("listing","fail","500-999 stored XSS/SQLi must be WordPress.org listed; premium excluded below 1,000")
        add("type","pass",f"type {cls} in {band} band")
    if f.cvss_score is not None and f.cvss_score<4.0 and not f.leverage_to_higher_impact:
        add("cvss","fail",f"CVSS {f.cvss_score} < 4.0 without leverage to higher impact")
    if f.submitted_elsewhere: add("exclusivity","fail",f"already submitted to {f.submitted_elsewhere}; Wordfence must be sole recipient")
    if researcher.wordfence_pending>=tier["pending_limit"]:
        add("queue","warn",f"Wordfence pending queue at {researcher.wordfence_pending}/{tier['pending_limit']} ({researcher.wordfence_tier})")
    return finalize("wordfence",R,RULES_VERSION,bounty_estimate_usd=wordfence_bounty_estimate_usd)
