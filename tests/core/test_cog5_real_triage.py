"""Real Cog 5 triage: reachability gates, dedupe interfaces, eligibility merge."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cog5_agent.dedupe import (
    DedupeChecker,
    DedupeQuery,
    GitHubIssuesSource,
    OSVSource,
    WordfenceFeedCacheSource,
)
from cog5_agent.eligibility_merge import merge_eligibility
from cog5_agent.reachability import trace_reachability
from cog5_agent.real_adapter import RealTriageAdapter, TriageReviewRequired


def _slice(*segments: tuple[str, str, list[tuple[int, str]]]) -> dict:
    return {"segments": [
        {"role": role, "file": file, "code": "\n".join(f"{n}| {code}" for n, code in lines)}
        for role, file, lines in segments
    ]}


def _summary(entry: str, vuln: str = "options_update", auth: str = "subscriber",
             annotations: dict | None = None) -> dict:
    return {
        "path_id": "p_abc123", "entry_point": entry, "auth_context": auth,
        "sink_symbol": "update_option", "vuln_class": vuln,
        "annotations": annotations or {},
    }


ELIG_AUDIT = {
    "decision": "AUDIT", "eligible_classes": ["options_update", "xss", "sqli"],
    "max_attacker_role": "SUBSCRIBER", "mvdp_status": "UNLISTED",
    "install_risk_flag": "NONE",
}


def _clear_checker() -> DedupeChecker:
    return DedupeChecker(sources=[
        WordfenceFeedCacheSource(entries=[]),
        OSVSource(entries=[]),
        GitHubIssuesSource(entries=[]),
    ])


class TestReachability(unittest.TestCase):
    def test_ajax_nopriv_unauthenticated_nonce_not_authz(self) -> None:
        v = trace_reachability(
            _summary("wp_ajax_nopriv_save", auth="unauth"),
            _slice(("entry_callback", "a.php", [
                (10, "add_action('wp_ajax_nopriv_save', 'save');"),
                (12, "check_ajax_referer('save_nonce');"),
            ]), ("sink", "a.php", [(14, "update_option('x', $_POST['v']);")])),
        )
        self.assertEqual((v.entry_kind, v.min_role, v.disposition),
                         ("ajax_nopriv", "unauthenticated", "REACHABLE"))
        self.assertTrue(v.nonce_only)

    def test_ajax_priv_subscriber_then_cap_gate_raises_role(self) -> None:
        v = trace_reachability(
            _summary("wp_ajax_save"),
            _slice(("entry_callback", "a.php", [
                (10, "add_action('wp_ajax_save', 'save');"),
                (12, "if (!current_user_can('edit_posts')) { wp_die(); }"),
            ]), ("sink", "a.php", [(14, "update_option('x', $_POST['v']);")])),
        )
        self.assertEqual(v.min_role, "contributor")

    def test_cap_gate_after_sink_does_not_gate(self) -> None:
        v = trace_reachability(
            _summary("wp_ajax_nopriv_save", auth="unauth"),
            _slice(("sink", "a.php", [
                (14, "update_option('x', $_POST['v']);"),
                (16, "if (!current_user_can('manage_options')) { wp_die(); }"),
            ])),
        )
        self.assertEqual(v.min_role, "unauthenticated")
        self.assertTrue(any("after the sink" in n for n in v.notes))

    def test_rest_return_true_public_and_return_false_blocked(self) -> None:
        pub = trace_reachability(
            _summary("register_rest_route", annotations={"permission_callback": "__return_true"}),
            _slice(("sink", "r.php", [(5, "update_option('x', $req['v']);")])),
        )
        self.assertEqual((pub.min_role, pub.disposition), ("unauthenticated", "REACHABLE"))
        blocked = trace_reachability(
            _summary("register_rest_route", annotations={"permission_callback": "__return_false"}),
            _slice(("sink", "r.php", [(5, "update_option('x', $req['v']);")])),
        )
        self.assertEqual(blocked.disposition, "BLOCKED")
        self.assertIsNone(blocked.min_role)

    def test_rest_named_permission_callback_resolved_via_evidence(self) -> None:
        v = trace_reachability(
            _summary("register_rest_route",
                     annotations={"permission_callback": "check_permission"}),
            _slice(("sink", "r.php", [(5, "update_option('x', $req['v']);")])),
            symbol_evidence=[{
                "fqname": "Ctrl::check_permission", "file": "r.php", "line": 2,
                "snippet": "return current_user_can('manage_options');",
            }],
        )
        self.assertEqual((v.min_role, v.disposition), ("administrator", "HIGH_ROLE"))

    def test_rest_missing_or_dynamic_permission_callback_is_review(self) -> None:
        missing = trace_reachability(
            _summary("register_rest_route"),
            _slice(("entry_callback", "r.php", [
                (3, "register_rest_route('x/v1', '/y', ['callback' => 'cb']);"),
            ]), ("sink", "r.php", [(5, "update_option('x', $req['v']);")])),
        )
        self.assertEqual(missing.disposition, "REVIEW")
        dynamic = trace_reachability(
            _summary("register_rest_route",
                     annotations={"permission_callback": "$this->perm_cb"}),
            _slice(("sink", "r.php", [(5, "update_option('x', $req['v']);")])),
        )
        self.assertEqual(dynamic.disposition, "REVIEW")

    def test_shortcode_unauthenticated_unless_handler_gates(self) -> None:
        v = trace_reachability(
            _summary("add_shortcode", vuln="xss", auth="unauth"),
            _slice(("entry_callback", "s.php", [
                (3, "add_shortcode('demo', 'render_demo');"),
            ]), ("sink", "s.php", [(8, "echo $_GET['q'];")])),
        )
        self.assertEqual((v.entry_kind, v.min_role), ("shortcode", "unauthenticated"))
        gated = trace_reachability(
            _summary("add_shortcode", vuln="xss", auth="unauth"),
            _slice(("entry_callback", "s.php", [
                (3, "add_shortcode('demo', 'render_demo');"),
                (6, "if (!is_user_logged_in()) { return ''; }"),
            ]), ("sink", "s.php", [(8, "echo $_GET['q'];")])),
        )
        self.assertEqual(gated.min_role, "subscriber")

    def test_dynamic_or_custom_cap_is_review(self) -> None:
        v = trace_reachability(
            _summary("wp_ajax_save"),
            _slice(("entry_callback", "a.php", [
                (10, "if (!current_user_can($cap)) { wp_die(); }"),
            ]), ("sink", "a.php", [(14, "update_option('x', $_POST['v']);")])),
        )
        self.assertEqual(v.disposition, "REVIEW")


class TestRestArrayPermissionCallback(unittest.TestCase):
    def test_array_callback_method_is_not_truncated_at_first_comma(self) -> None:
        verdict = trace_reachability(
            _summary(
                "register_rest_route",
                annotations={"entry_kind": "rest"},
            ),
            _slice(
                ("entry_callback", "rest.php", [
                    (3, "register_rest_route('x/v1', '/y', ['permission_callback' => [$this, 'check_permission']]);"),
                ]),
                ("sink", "rest.php", [(9, "update_option('x', $request['v']);")]),
            ),
            symbol_evidence=[{
                "fqname": "Controller::check_permission",
                "file": "rest.php",
                "line": 5,
                "snippet": "return current_user_can('manage_options');",
            }],
        )
        self.assertEqual((verdict.min_role, verdict.disposition), ("administrator", "HIGH_ROLE"))


class TestRestArrayFunctionPermissionCallback(unittest.TestCase):
    def test_php_array_permission_callback_resolves_admin_method(self) -> None:
        verdict = trace_reachability(
            _summary("register_rest_route", annotations={"entry_kind": "rest"}),
            _slice(
                ("entry_callback", "rest.php", [
                    (3, "register_rest_route('x/v1', '/y', array('permission_callback' => array('AccessCrafter_Admin', 'can_manage')));"),
                ]),
                ("sink", "rest.php", [(9, "update_option('x', $request['v']);")]),
            ),
            symbol_evidence=[{
                "fqname": "AccessCrafter_Admin::can_manage",
                "file": "includes/class-accesscrafter-admin.php",
                "line": 42,
                "snippet": "return current_user_can('manage_options');",
            }],
        )
        self.assertEqual((verdict.min_role, verdict.disposition), ("administrator", "HIGH_ROLE"))


class TestDedupeInterfaces(unittest.TestCase):
    def test_no_caches_is_unknown_never_clear(self) -> None:
        verdict = DedupeChecker.from_caches().check(DedupeQuery(slug="demo"))
        self.assertEqual(verdict.status, "UNKNOWN")
        self.assertTrue(verdict.blocks_packet)
        self.assertEqual(DedupeChecker().check(DedupeQuery(slug="demo")).status, "UNKNOWN")

    def test_explicit_empty_caches_clear(self) -> None:
        verdict = _clear_checker().check(DedupeQuery(slug="demo"))
        self.assertEqual(verdict.status, "CLEAR")

    def test_stale_and_corrupt_and_undated_caches_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stale = root / "stale.json"
            stale.write_text(json.dumps({
                "fetched_at": (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(),
                "entries": [],
            }))
            corrupt = root / "corrupt.json"
            corrupt.write_text("{not json")
            undated = root / "undated.json"
            undated.write_text(json.dumps([]))
            for path in (stale, corrupt, undated, root / "missing.json"):
                src = WordfenceFeedCacheSource(path)
                self.assertEqual(src.check(DedupeQuery(slug="demo")).status,
                                 "UNKNOWN", msg=str(path))

    def test_fresh_cache_file_clears_and_hit_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "wf.json"
            cache.write_text(json.dumps({
                "fetched_at": datetime.now(timezone.utc).isoformat(),
                "entries": [{
                    "id": "CVE-2026-0001", "slug": "demo-plugin",
                    "title": "Demo Plugin <= 1.0 - Authenticated Options Update",
                    "reference": "https://example.invalid/advisory",
                }],
            }))
            checker = DedupeChecker(sources=[
                WordfenceFeedCacheSource(cache), OSVSource(entries=[]),
                GitHubIssuesSource(entries=[]),
            ])
            verdict = checker.check(DedupeQuery(
                slug="demo-plugin", vuln_class="options_update",
                keywords=("update_option",)))
            self.assertEqual(verdict.status, "DUPLICATE")
            self.assertEqual(verdict.stamp, "DO-NOT-SUBMIT")

    def test_github_upstream_issue_and_osv_git_tail_duplicate(self) -> None:
        gh = GitHubIssuesSource(entries=[{
            "number": 495, "title": "options_update via update_option in demo",
            "body": "public report", "html_url": "https://example.invalid/issues/495",
        }])
        verdict = DedupeChecker(sources=[
            WordfenceFeedCacheSource(entries=[]), OSVSource(entries=[]), gh,
        ]).check(DedupeQuery(slug="demo", vuln_class="options_update",
                             keywords=("update_option",)))
        self.assertEqual(verdict.status, "DUPLICATE")

        osv = OSVSource(entries=[{
            "id": "GHSA-x", "summary": "demo incomplete patch",
            "affected": [{"package": {"name": "demo"},
                          "ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}],
        }])
        result = osv.check(DedupeQuery(slug="demo", vuln_class="options_update"))
        self.assertEqual(result.status, "DUPLICATE")
        self.assertEqual(result.hits[0].kind, "incomplete_patch_tail")

    def test_fetcher_error_is_unknown(self) -> None:
        def boom(query):  # noqa: ANN001, ANN202
            raise RuntimeError("network down")

        self.assertEqual(OSVSource(fetcher=boom).check(DedupeQuery(slug="d")).status, "UNKNOWN")
        self.assertEqual(GitHubIssuesSource(searcher=boom).check(DedupeQuery(slug="d")).status,
                         "UNKNOWN")


class TestEligibilityMerge(unittest.TestCase):
    def _reach(self, entry: str = "wp_ajax_save", cap: str | None = None):
        lines = [(10, f"add_action('{entry}', 'save');")]
        if cap:
            lines.append((12, f"if (!current_user_can('{cap}')) {{ wp_die(); }}"))
        return trace_reachability(
            _summary(entry),
            _slice(("entry_callback", "a.php", lines),
                   ("sink", "a.php", [(14, "update_option('x', $_POST['v']);")])),
        )

    def test_survivor_when_all_legs_pass(self) -> None:
        merged = merge_eligibility(
            eligibility=ELIG_AUDIT, reachability=self._reach(),
            vuln_class="options_update", dedupe_status="CLEAR")
        self.assertEqual(merged.disposition, "SURVIVOR")
        self.assertEqual(merged.programs, ("wordfence", "patchstack"))

    def test_contributor_requires_mvdp_listing(self) -> None:
        reach = self._reach(cap="edit_posts")
        parked = merge_eligibility(
            eligibility={**ELIG_AUDIT, "max_attacker_role": "CONTRIBUTOR"},
            reachability=reach, vuln_class="options_update", dedupe_status="CLEAR")
        self.assertEqual(parked.disposition, "PARK")
        routed = merge_eligibility(
            eligibility={**ELIG_AUDIT, "max_attacker_role": "CONTRIBUTOR",
                         "mvdp_status": "LISTED"},
            reachability=reach, vuln_class="options_update", dedupe_status="CLEAR")
        self.assertEqual(routed.disposition, "SURVIVOR")
        self.assertEqual(routed.programs, ("patchstack",))

    def test_duplicate_stamps_and_unknown_parks(self) -> None:
        dup = merge_eligibility(
            eligibility=ELIG_AUDIT, reachability=self._reach(),
            vuln_class="options_update", dedupe_status="DUPLICATE")
        self.assertEqual(dup.disposition, "DO-NOT-SUBMIT")
        unknown = merge_eligibility(
            eligibility=ELIG_AUDIT, reachability=self._reach(),
            vuln_class="options_update", dedupe_status="UNKNOWN")
        self.assertEqual(unknown.disposition, "REVIEW")

    def test_review_decision_is_recognized_not_unrecognized(self) -> None:
        # Item 2 step 3: Cog2 REVIEW (evidence unknown) is a recognized
        # no-claim routing state, not an unrecognized decision. The
        # merge still REVIEWs (no program claimed), with an honest reason.
        merged = merge_eligibility(
            eligibility={**ELIG_AUDIT, "decision": "REVIEW"}, reachability=self._reach(),
            vuln_class="options_update", dedupe_status="CLEAR")
        self.assertEqual(merged.disposition, "REVIEW")
        joined = "; ".join(merged.reasons)
        self.assertNotIn("unrecognized", joined)
        self.assertIn("no program claimed", joined)

    def test_class_normalization_uses_shared_table(self) -> None:
        # sql_injection (Cog2 spelling) matches sqli (scope spelling)
        # via the single policies.constants alias table.
        merged = merge_eligibility(
            eligibility=ELIG_AUDIT, reachability=self._reach(),
            vuln_class="sql_injection", dedupe_status="CLEAR")
        self.assertEqual(merged.disposition, "SURVIVOR")

    def test_class_and_decision_gates(self) -> None:
        wrong_class = merge_eligibility(
            eligibility=ELIG_AUDIT, reachability=self._reach(),
            vuln_class="csrf", dedupe_status="CLEAR")
        self.assertEqual(wrong_class.disposition, "PARK")
        parked = merge_eligibility(
            eligibility={**ELIG_AUDIT, "decision": "PARK"},
            reachability=self._reach(), vuln_class="options_update",
            dedupe_status="CLEAR")
        self.assertEqual(parked.disposition, "PARK")


class TestRealAdapter(unittest.TestCase):
    def _adapter(self, checker: DedupeChecker | None = None) -> RealTriageAdapter:
        return RealTriageAdapter(
            eligibility=ELIG_AUDIT, dedupe_checker=checker or _clear_checker(),
            plugin_slug="demo-plugin", plugin_version="1.0.0",
            require_eligibility=True, require_dedupe=True,
        )

    def test_survivor_with_traced_min_role(self) -> None:
        adapter = self._adapter()
        decision = adapter.triage_path(
            _summary("wp_ajax_nopriv_save", auth="unauth"),
            _slice(("entry_callback", "a.php", [
                (10, "add_action('wp_ajax_nopriv_save', 'save');"),
                (12, "check_ajax_referer('n');"),
            ]), ("sink", "a.php", [(14, "update_option('x', $_POST['v']);")])),
        )
        self.assertEqual(decision["tool"], "emit_finding")
        self.assertEqual(decision["payload"]["auth_context"], "unauthenticated")
        self.assertIn("minimum role unauthenticated", decision["payload"]["rationale"])

    def test_high_role_gate_routes_through_eligibility_without_false_positive_kill(self) -> None:
        adapter = self._adapter()
        with self.assertRaises(TriageReviewRequired) as ctx:
            adapter.triage_path(
                _summary("wp_ajax_save"),
                _slice(("entry_callback", "a.php", [
                    (10, "add_action('wp_ajax_save', 'save');"),
                    (12, "if (!current_user_can('manage_options')) { wp_die(); }"),
                ]), ("sink", "a.php", [(14, "update_option('x', $_POST['v']);")])),
            )
        self.assertEqual(ctx.exception.disposition, "PARK")
        self.assertNotEqual(ctx.exception.disposition, "DISPROVED")

    def test_nearby_escaper_does_not_disprove_a_different_xss_value(self) -> None:
        adapter = self._adapter()
        decision = adapter.triage_path(
            _summary("wp_ajax_nopriv_render", vuln="xss", auth="unauth"),
            _slice(("entry_callback", "view.php", [
                (10, "add_action('wp_ajax_nopriv_render', 'render');"),
                (11, "$safe = esc_html($_GET['label']);"),
            ]), ("sink", "view.php", [
                (14, "echo $_POST['content'];"),
            ])),
        )
        self.assertEqual(decision["tool"], "emit_finding")
        self.assertEqual(decision["payload"]["verdict"], "SURVIVOR")

    def test_unknown_dedupe_parks_not_survivor_not_kill(self) -> None:
        adapter = self._adapter(DedupeChecker.from_caches())  # no caches
        with self.assertRaises(TriageReviewRequired) as ctx:
            adapter.triage_path(
                _summary("wp_ajax_nopriv_save", auth="unauth"),
                _slice(("entry_callback", "a.php", [
                    (10, "add_action('wp_ajax_nopriv_save', 'save');"),
                ]), ("sink", "a.php", [(14, "update_option('x', $_POST['v']);")])),
            )
        self.assertEqual(ctx.exception.disposition, "REVIEW")
        self.assertEqual(len(adapter.review_queue), 1)

    def test_missing_eligibility_leg_parks_when_required(self) -> None:
        adapter = RealTriageAdapter(
            dedupe_checker=_clear_checker(), plugin_slug="demo-plugin",
            require_eligibility=True, require_dedupe=True)
        with self.assertRaises(TriageReviewRequired):
            adapter.triage_path(
                _summary("wp_ajax_nopriv_save", auth="unauth"),
                _slice(("sink", "a.php", [(14, "update_option('x', $_POST['v']);")])),
            )


if __name__ == "__main__":
    unittest.main()
