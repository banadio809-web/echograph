from .taxonomy import HIGH_THREAT, COMMON_DANGEROUS, WORDFENCE_OUT, PATCHSTACK_ACCEPTED
def scope_hint(vuln_class,actor,active_installs,wordfence_tier="standard"):
    """Candidate-stage only. Union scope drives confirmation priority; never locks a route."""
    low_actor=actor in {"unauthenticated","subscriber","customer"}
    n=active_installs or 0
    other={"standard":50000,"resourceful":10000,"1337":500}.get(wordfence_tier,50000)
    wf=low_actor and vuln_class not in WORDFENCE_OUT and ((vuln_class in HIGH_THREAT and n>=25) or (vuln_class in COMMON_DANGEROUS and n>=500) or (vuln_class not in HIGH_THREAT|COMMON_DANGEROUS and n>=other))
    ps=low_actor and vuln_class in PATCHSTACK_ACCEPTED and n>=100
    return {"wordfence":bool(wf),"patchstack":bool(ps),"union":bool(wf or ps)}
def confirmation_priority(static_confidence,hint):
    # Patchstack-only candidates rank above neither-scope at equal confidence.
    return static_confidence + (2.0 if hint["wordfence"] and hint["patchstack"] else 1.0 if hint["union"] else 0.0)
