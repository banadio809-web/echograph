from datetime import date
from .models import Reason, finalize
from .taxonomy import *
RULES_VERSION="patchstack-2026-12-22"
def _install_mult(n,core=False):
    if core: return 20
    for t,m in [(5_000_000,10),(3_200_000,9),(1_600_000,8),(800_000,7),(400_000,6),(200_000,5),(100_000,4),(50_000,3),(25_000,2),(10_000,1),(5_000,.75),(1_000,.5)]:
        if n is not None and n>=t: return m
    return .25
def xp_estimate(f,p):
    if f.cvss_score is None: return None
    priv={"unauthenticated":2,"subscriber":1,"customer":1,"contributor":.75}.get(f.actor,1)
    cls=f.csrf_resulting_action if f.vuln_class=="csrf" and f.csrf_resulting_action else f.vuln_class
    typ=1
    if cls in {"rce","arbitrary_file_upload","arbitrary_php_file_upload","arbitrary_file_deletion","arbitrary_php_file_deletion","privilege_escalation_admin","auth_bypass_admin"}: typ=3
    elif cls in {"sqli","php_object_injection"}: typ=2
    elif cls in {"arbitrary_file_download","privilege_escalation"}: typ=1.5
    elif cls=="csrf": typ=.25
    elif cls=="race_condition": typ=.2
    penalties=sum([f.ui_required!="none", f.attack_complexity=="high", f.vuln_class=="php_object_injection" and f.object_injection_pop_chain!="own"])
    pen=1 if penalties==0 else (.5 if penalties==1 else .25)
    return round(f.cvss_score*_install_mult(p.active_installs,p.is_core)*priv*typ*pen,3)
def zeroday_tier(f,p):
    if not (f.full_site_compromise and f.working_exploit and not f.prerequisites and f.default_config and p.tested_version_is_latest): return None
    if f.actor not in {"unauthenticated","subscriber","customer"}: return None
    n=p.active_installs or 0
    base=None
    for t,v in [(15_000_000,33000),(1_000_000,7200),(100_000,2600),(10_000,600),(1_000,250)]:
        if n>=t or p.is_core: base=33000 if p.is_core else v; break
    if base is None: return None
    return base if f.actor=="unauthenticated" else base/2
def evaluate_patchstack(f,p,today=None):
    today=today or date.today(); R=[]; mvdp=p.patchstack_mvdp=="yes"
    def add(rule,out,ev): R.append(Reason(rule,out,ev))
    # Component gates 3.3/3.6
    if p.tested_version_is_latest is None: add("3.6","unknown","tested_version_is_latest missing")
    elif not p.tested_version_is_latest: add("3.6","fail","not latest stable version")
    else: add("3.6","pass","latest stable version")
    if p.last_updated_at:
        try:
            age=(today-date.fromisoformat(p.last_updated_at[:10])).days
            add("3.6","fail" if age>3*365 else "pass",f"last updated {age} days ago")
        except ValueError: add("3.6","unknown","last_updated_at unparseable")
    else: add("3.6","unknown","last_updated_at missing")
    if p.distribution=="private": add("3.6","fail","not publicly distributed")
    elif p.distribution=="premium":
        if p.premium_archive_available is None: add("3.3","unknown","premium archive availability missing")
        elif not p.premium_archive_available: add("3.3","fail","premium archive not available for report")
        else: add("3.3","pass","premium archive available")
    # Installs 3.5
    n=p.active_installs
    if mvdp: add("3.5","pass","mVDP: no install minimum")
    elif n is None: add("3.5","unknown","active_installs missing")
    elif n>=1000: add("3.5","pass",f"{n} installs")
    elif n>=100:
        if f.cvss_score is None: add("3.5","unknown","100-999 installs needs CVSS to check >=8.5")
        elif f.cvss_score>=8.5: add("3.5","pass",f"{n} installs, CVSS {f.cvss_score} >= 8.5")
        else: add("3.5","fail",f"{n} installs, CVSS {f.cvss_score} < 8.5")
    else: add("3.5","fail",f"{n} installs < 100")
    # Actor 3.7/3.8, shortcode exception 4.1
    if f.vuln_class=="shortcode_execution" and f.actor not in {"unauthenticated","subscriber","customer"}:
        add("4.1","fail","shortcode execution limited to unauthenticated/Subscriber/Customer, including mVDP")
    elif f.actor in {"unauthenticated","subscriber","customer"}: add("3.7","pass",f"actor {f.actor}")
    elif f.actor=="contributor" and mvdp: add("3.7","pass","Contributor actor, mVDP")
    elif f.actor=="custom":
        if f.custom_role_admin_granted: add("3.8","fail","custom role capability admin-granted")
        elif f.custom_role_cap_equivalence in {"subscriber","customer"}: add("3.8","pass","custom role equivalent to Subscriber/Customer")
        elif f.custom_role_cap_equivalence=="above": add("3.8","fail","custom role above Subscriber/Customer")
        else: add("3.8","unknown","custom_role_cap_equivalence missing")
    else: add("3.7","fail",f"actor {f.actor} out of scope"+("" if mvdp else " (Contributor only via mVDP)"))
    # Type conditions 3.9 / exclusions section 4
    cls=f.vuln_class
    if cls=="open_redirect": add("4.9","fail","open redirect excluded")
    elif cls in {"html_injection","css_injection"}: add("4.5","fail","HTML/CSS injection excluded")
    elif cls=="private_content_disclosure":
        if mvdp and f.meaningful_confidentiality_impact: add("4.4","pass","mVDP private content with meaningful confidentiality impact")
        elif mvdp and f.meaningful_confidentiality_impact is None: add("4.4","unknown","meaningful_confidentiality_impact missing")
        else: add("4.4","fail","private/draft/restricted content disclosure excluded outside mVDP")
    elif cls in {"stored_xss","reflected_xss","dom_xss"} or f.xss_kind in {"stored","reflected","dom"}:
        auto=f.xss_auto_execute if f.xss_auto_execute is not None else (f.ui_required=="none")
        if f.actor not in {"unauthenticated","subscriber","customer"} and not mvdp: add("4.5","fail","Contributor+ XSS excluded outside mVDP")
        elif not auto or f.ui_required!="none": add("3.9","fail","XSS must run on page open, no click/hover/keypress")
        else: add("3.9","pass","XSS auto-executes on page open")
    elif cls in {"arbitrary_file_upload","arbitrary_php_file_upload","arbitrary_file_deletion","arbitrary_php_file_deletion","arbitrary_file_download","lfi","rfi"}:
        if f.file_path_control=="full" and f.file_extension_control=="full": add("3.9","pass","full path and extension control")
        else: add("3.9","fail","full path and extension control required")
    elif cls in {"arbitrary_settings_change","arbitrary_options_update"}:
        if f.option_significance=="significant" or cls=="arbitrary_options_update": add("3.9","pass","significant option/settings change")
        elif f.option_significance=="minor": add("3.9","fail","minor option only")
        else: add("3.9","unknown","option_significance missing")
    elif cls in {"privilege_escalation","privilege_escalation_admin"}:
        target=f.priv_esc_target or ("admin" if cls.endswith("_admin") else None)
        if target in {"contributor","author","editor","admin"}: add("3.9","pass",f"priv-esc to {target}")
        elif target is None: add("3.9","unknown","priv_esc_target missing")
        else: add("3.9","fail",f"priv-esc target {target} below Contributor")
    elif cls in {"broken_access_control","sensitive_data_exposure"}:
        if f.data_sensitivity in SIGNIFICANT_DATA and f.demonstrated_impact: add("3.9","pass",f"significant object: {f.data_sensitivity}, impact demonstrated")
        elif f.data_sensitivity is None: add("3.9","unknown","data_sensitivity missing")
        elif not f.demonstrated_impact: add("3.9","fail","significant-object impact not demonstrated")
        else: add("3.9","fail",f"data_sensitivity {f.data_sensitivity} not significant")
    elif cls=="idor":
        obj=(f.idor_object_type or "").lower()
        if obj in IDOR_FAIL_OBJECTS: add("3.9","fail",f"IDOR on {obj} excluded")
        elif f.data_sensitivity=="pii": add("3.9","fail","IDOR PII alone excluded")
        elif f.data_sensitivity in SIGNIFICANT_DATA and f.demonstrated_impact: add("3.9","pass","IDOR with significant demonstrated impact")
        elif f.data_sensitivity is None and not obj: add("3.9","unknown","idor_object_type/data_sensitivity missing")
        elif f.demonstrated_impact is None: add("3.9","unknown","demonstrated_impact missing")
        else: add("3.9","fail","IDOR significant impact not established")
    elif cls=="csrf":
        if f.csrf_multi_step: add("4.7","fail","multi-step CSRF excluded")
        elif f.csrf_resulting_action in CSRF_ACCEPTED_ACTIONS: add("3.9","pass",f"CSRF resulting action {f.csrf_resulting_action} accepted")
        elif f.csrf_resulting_action is None: add("3.9","unknown","csrf_resulting_action missing")
        else: add("3.9","fail",f"CSRF resulting action {f.csrf_resulting_action} not an accepted write action")
    elif cls=="dos":
        if f.dos_scope=="whole_site" and not f.dos_volume_dependent: add("3.9","pass","whole-site DoS, no volume dependence")
        else: add("3.9","fail","DoS must crash/deface whole site without volume dependence")
    elif cls=="ssrf" and f.blind_ssrf: add("4.10","fail","blind SSRF excluded")
    elif cls in PATCHSTACK_ACCEPTED: add("3.9","pass",f"type {cls} accepted")
    elif mvdp: add("3.9","pass",f"mVDP unlisted type {cls}")
    else: add("3.9","fail",f"type {cls} not in accepted list")
    # General exclusions
    if f.attack_complexity=="high":
        if mvdp and f.ac_h_realistic: add("4.2","pass","mVDP AC:H, realistic conditions")
        elif mvdp and f.ac_h_realistic is None: add("4.2","unknown","ac_h_realistic missing")
        else: add("4.2","fail","AC:H excluded outside mVDP")
    if f.identifier_guessable is False: add("4.2","fail","non-guessable identifier required")
    if f.default_config is False and not mvdp: add("4.1","fail","non-default configuration excluded outside mVDP")
    if f.actor=="unauthenticated" and f.cvss_single_low_impact: add("4.2","fail","unauthenticated single-Low-impact CVSS excluded")
    if p.patchstack_mvdp=="unknown": add("6.6","warn","patchstack_mvdp unknown; check enrollment before routing elsewhere")
    disclosure=False
    if f.submitted_elsewhere or f.known_duplicate=="yes":
        disclosure=True; add("5.1","fail","already reported elsewhere/known duplicate: disclosure-only under 9.3, no XP/bounty")
    elif f.known_duplicate=="unknown": add("5.1","unknown","known_duplicate missing")
    ev=finalize("patchstack",R,RULES_VERSION,disclosure_only=disclosure)
    if ev.status!="ineligible" or not disclosure:
        ev.xp_estimate=None if disclosure else xp_estimate(f,p)
        ev.zeroday_tier_usd=None if disclosure else zeroday_tier(f,p)
    return ev
