from scope import *

plugin = Plugin(
    slug="example",
    active_installs=5000,
    last_updated_at="2026-11-01",
    patchstack_mvdp="no",
)

finding = Finding(
    vuln_class="reflected_xss",
    xss_kind="reflected",
    xss_auto_execute=True,
    cvss_score=6.1,
)

wf = evaluate_wordfence(finding, plugin, Researcher())
ps = evaluate_patchstack(finding, plugin)
decision = route(wf, ps, plugin, finding, Policy())

print("Wordfence:", wf.status)
print("Patchstack:", ps.status, "XP:", ps.xp_estimate)
print("Decision:", decision.to_dict())
