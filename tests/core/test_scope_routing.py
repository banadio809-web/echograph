import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parents[1]))
from cog6_export.scope_engine import (
    Finding,
    Ledger,
    Plugin,
    Policy,
    Researcher,
    RouteDecision,
    evaluate_scope,
    fingerprint,
    route,
)
from cog6_export.scope_engine.gate import confirmation_priority, scope_hint
from cog6_export.scope_routing import _as_evaluation
from datetime import date as _date
from cog6_export.scope_engine.gate import _bundle as _gate_bundle
_BUNDLE=_gate_bundle(as_of=_date(2027,2,1))
def P(installs=5000,**kw):
    kw.setdefault("last_updated_at","2026-11-01")
    kw.setdefault("tested_version_is_latest",True)
    return Plugin(active_installs=installs,**kw)
def F(cls,**kw):
    d=dict(vuln_class=cls,cvss_score=7.5)
    d.update(kw)
    return Finding(**d)
def both(f,p,policy=None):
    _d=evaluate_scope(f,p,Researcher(),policy_bundle=_BUNDLE)
    wf=_as_evaluation(_d,'wordfence')
    ps=_as_evaluation(_d,'patchstack')
    return wf,ps,route(wf,ps,p,f,policy)
class Cases(unittest.TestCase):
    def check(self,f,p,w,s,r=None):
        wf,ps,rt=both(f,p)
        self.assertEqual((wf.status,ps.status),(w,s),(wf,ps))
        if r:
            self.assertEqual(rt.route_to,r,rt)
        return wf,ps,rt
    def test_reflected_auto(self):
        self.check(F("reflected_xss",xss_kind="reflected",xss_auto_execute=True),P(),"ineligible","eligible","patchstack")
    def test_reflected_click(self):
        self.check(F("reflected_xss",xss_kind="reflected",xss_auto_execute=False,ui_required="click"),P(),"ineligible","ineligible","none")
    def test_csrf_options(self):
        self.check(F("csrf",csrf_resulting_action="arbitrary_options_update",ui_required="click"),P(),"ineligible","eligible","patchstack")
    def test_csrf_notice(self):
        self.check(F("csrf",csrf_resulting_action="notice_dismissal",ui_required="click"),P(),"ineligible","ineligible","none")
    def test_idor_api_key(self):
        self.check(F("idor",idor_object_type="api_key",data_sensitivity="api_key",demonstrated_impact=True),P(),"ineligible","eligible","patchstack")
    def test_idor_orders(self):
        self.check(F("idor",idor_object_type="orders",data_sensitivity="pii"),P(),"ineligible","ineligible","none")
    def test_shortcode_unauth(self): self.check(F("shortcode_execution"),P(),"ineligible","eligible","patchstack")
    def test_shortcode_contributor_mvdp(self):
        self.check(F("shortcode_execution",actor="contributor"),P(patchstack_mvdp="yes"),"ineligible","ineligible","none")
    def test_settings_5k(self):
        self.check(F("arbitrary_settings_change",option_significance="significant"),P(),"ineligible","eligible","patchstack")
    def test_options_100k(self):
        self.check(F("arbitrary_options_update",option_significance="significant"),P(100000),"eligible","eligible")
    def test_missing_auth_100k(self): self.check(F("missing_authorization"),P(100000),"ineligible","ineligible","none")
    def test_stored_subscriber(self):
        self.check(F("stored_xss",actor="subscriber",xss_kind="stored",xss_auto_execute=True),P(),"eligible","eligible")
    def test_sqli_500_high_cvss(self): self.check(F("sqli",cvss_score=9.8),P(500),"eligible","eligible")
    def test_sqli_500_low_cvss(self): self.check(F("sqli",cvss_score=7.5),P(500),"eligible","ineligible","wordfence")
    def test_file_upload_100(self):
        self.check(F("arbitrary_file_upload",cvss_score=9.8),P(100),"eligible","eligible")
        self.check(F("arbitrary_file_upload",cvss_score=7.5),P(100),"eligible","ineligible","wordfence")
    def test_contributor_stored(self):
        self.check(F("stored_xss",actor="contributor",xss_kind="stored",xss_auto_execute=True),P(),"ineligible","ineligible","none")
        wf,ps,rt=both(F("stored_xss",actor="contributor",xss_kind="stored",xss_auto_execute=True),P(patchstack_mvdp="yes"))
        self.assertEqual((ps.status,rt.route_to),("eligible","patchstack"))
    def test_open_redirect(self): self.check(F("open_redirect"),P(),"ineligible","ineligible","none")
    def test_private_draft(self):
        self.check(F("private_content_disclosure",meaningful_confidentiality_impact=True),P(),"ineligible","ineligible","none")
        wf,ps,rt=both(F("private_content_disclosure",meaningful_confidentiality_impact=True),P(patchstack_mvdp="yes"))
        self.assertEqual((ps.status,rt.route_to),("eligible","patchstack"))
    def test_ac_h(self):
        self.check(F("sqli",attack_complexity="high",ac_h_realistic=True),P(),"eligible","ineligible","wordfence")
        wf,ps,rt=both(F("sqli",attack_complexity="high",ac_h_realistic=True),P(patchstack_mvdp="yes"))
        self.assertEqual((ps.status,rt.route_to),("eligible","patchstack"))
    def test_stale_plugin(self):
        wf,ps,rt=both(F("reflected_xss",xss_auto_execute=True),P(last_updated_at="2022-01-01"))
        self.assertEqual(ps.status,"ineligible")
    def test_automattic(self):
        wf,ps,rt=both(F("sqli",cvss_score=9.8),P(is_automattic=True))
        self.assertEqual(rt.route_to,"automattic_hackerone")
    def test_already_submitted(self):
        wf,ps,rt=both(F("sqli",cvss_score=9.8,submitted_elsewhere="wordfence"),P())
        self.assertTrue(ps.disclosure_only)
        self.assertIsNone(ps.xp_estimate)
        self.assertEqual(rt.route_to,"none")
    def test_unknown_option_significance(self):
        wf,ps,rt=both(F("arbitrary_settings_change",option_significance="unknown"),P())
        self.assertEqual(ps.status,"unknown")
        self.assertEqual(rt.route_to,"hold")
    def test_wordfence_queue_full_routes_patchstack(self):
        f=F("stored_xss",actor="subscriber",xss_auto_execute=True)
        p=P()
        _d=evaluate_scope(f,p,Researcher(wordfence_pending=10),policy_bundle=_BUNDLE)
        wf=_as_evaluation(_d,'wordfence')
        ps=_as_evaluation(_d,'patchstack')
        self.assertEqual(route(wf,ps,p,f,Policy(wordfence_pending=10)).route_to,"patchstack")
    def test_hint_union_deprecated_projection(self):
        # scope_hint/confirmation_priority are a deprecated projection
        # with no production callers; the single verdict is evaluate_scope.
        # This asserts only that the projection stays fail-closed on
        # unknown installs (no scope claimed, explicit unknown_fields).
        h=scope_hint("reflected_xss","unauthenticated",None)
        self.assertEqual(h,{"wordfence":False,"patchstack":False,"union":False,"unknown_fields":["installs"]})
    def test_hint_union(self):
        h=scope_hint("reflected_xss","unauthenticated",5000)
        self.assertEqual(h,{"wordfence":False,"patchstack":True,"union":True,"unknown_fields":[]})
        self.assertGreater(confirmation_priority(.5,h),confirmation_priority(.5,scope_hint("open_redirect","unauthenticated",5000)))
    def test_ledger_lock(self):
        with tempfile.TemporaryDirectory() as d:
            led=Ledger(Path(d)/"ledger.jsonl")
            fp=fingerprint("plug","root","boundary","mech","fix")
            led.lock(fp,RouteDecision("patchstack","patchstack_only"))
            with self.assertRaises(ValueError):
                led.lock(fp,RouteDecision("wordfence","wordfence_only"))
            with self.assertRaises(ValueError):
                led.assert_can_package(fp,"wordfence")
            led.lock(
                fp,
                RouteDecision("wordfence", "disclosure"),
                override_disclosure_only=True,
                override_reason="disclosure only",
            )
if __name__=="__main__":
    unittest.main()
