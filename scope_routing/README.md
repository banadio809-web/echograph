# Dual-Program Scope Routing (implementation)

Standalone, zero-dependency implementation of `Plan-Dual-Program-Scope-Routing.md`.
Wordfence researcher tier defaults to **standard** (other-types threshold 50,000,
pending limit 10); resourceful/1337 are config only.

```python
from scope import Plugin, Finding, Researcher, evaluate_wordfence, evaluate_patchstack, route, Policy

plugin = Plugin(slug="example", active_installs=5000, last_updated_at="2026-11-01",
                patchstack_mvdp="no")
finding = Finding(vuln_class="reflected_xss", actor="unauthenticated",
                  xss_kind="reflected", xss_auto_execute=True, cvss_score=6.1)

wf = evaluate_wordfence(finding, plugin, Researcher(wordfence_tier="standard"))
ps = evaluate_patchstack(finding, plugin)
decision = route(wf, ps, plugin, finding, Policy(wordfence_pending=0))
# wf=ineligible, ps=eligible, decision.route_to="patchstack", do_not_submit_to=["wordfence"]
```

Rules encoded: Patchstack 2026 edition as summarized in the plan (install/CVSS gate,
actor gate, type conditions, mVDP relaxations, XP + Zeroday estimate, 5.1 disclosure-only)
and Wordfence standard-tier bands (high-threat 25+, stored XSS/SQLi 500+, other 50,000+,
explicit exclusions). Every evaluation carries `rules_version`, `evaluated_at`, and
per-rule `reasons`; missing evidence yields `unknown`, never a guess.

Not included, by design: automated submission, npm scope, report packagers (phase 6),
and outcome-feedback UI. `scope/ledger.py` provides the exclusivity lock and
rejection-rate counters those phases consume; packagers must call
`Ledger.assert_can_package(fingerprint, program)` before generating a package.

Run tests: `python -m unittest discover -s tests -v`
