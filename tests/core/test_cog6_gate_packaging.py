"""Item 2 regression: Cog6 packaging consumes the canonical gate.

Before: __main__ gated packets solely on the Cog2-derived
eligibility.in_scope_flag/eligible_programs; evaluate_scope_routing
was advisory and could never block a packet. Now packaging requires
the gate decision (evaluate_scope + route) to clear the program.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from cog6_export.__main__ import run_pipeline
from cog6_export.dedupe import DedupeEngine


def _inputs(tmp: Path, *, in_scope: bool, evidence: dict):
    survivors = tmp / 'survivors.jsonl'
    survivors.write_text(json.dumps({
        'finding_id': 'f1', 'plugin_slug': 'demo', 'software_name': 'Demo',
        'version': '1.0.0', 'file_path': 'a.php', 'line_start': 1,
        'line_end': 2, 'sink_type': 'echo',
        'missing_control': 'missing sanitization',
        'auth_context': 'Unauthenticated', 'cwe_candidate': 'CWE-79',
        'vulnerability_type': 'Reflected XSS',
        'code_slice': "echo $_GET['q'];",
    }) + '\n', encoding='utf-8')
    elig = tmp / 'eligibility.json'
    elig.write_text(json.dumps({
        'eligible_programs': ['wordfence', 'patchstack'],
        'in_scope_flag': in_scope,
    }), encoding='utf-8')
    manifest = tmp / 'manifest.json'
    manifest.write_text(json.dumps({
        'workspace_id': 'ws', 'archive_sha256': 'a' * 64, 'repo_url': '',
        'wp_target_version': '6.7', 'file_index': ['a.php'],
        'scope_evidence': evidence,
    }), encoding='utf-8')
    return survivors, elig, manifest


def _engine(tmp: Path) -> DedupeEngine:
    def cache(name):
        p = tmp / name
        p.write_text(json.dumps({'fetched_at': datetime.now(timezone.utc).isoformat(), 'entries': []}), encoding='utf-8')
        return str(p)
    return DedupeEngine(offline=True, wordfence_cache=cache('wf.json'), osv_cache=cache('osv.json'), github_cache=cache('gh.json'))


class GatePackagingTest(unittest.TestCase):
    def test_gate_ineligible_no_packet_despite_legacy_flag(self):
        # Wordfence holiday window: reflected XSS at 5000 installs is
        # ineligible; Patchstack is unknown without CVSS evidence ->
        # routing is hold/none, so no packet even though the legacy
        # Cog2 flag claims in-scope for both programs.
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            s, e, m = _inputs(tmp, in_scope=True, evidence={
                'plugin': {'active_installs': 5000, 'last_updated_at': '2026-12-01', 'patchstack_mvdp': 'no'},
                'finding': {},
            })
            out = tmp / 'out'
            run_pipeline(survivors_path=s, eligibility_path=e, manifest_path=m, out_dir=out, offline=True, dedupe_engine=_engine(tmp))
            self.assertFalse((out / 'wordfence').exists())
            packets = list(out.rglob('*.wordfence.json')) + list(out.rglob('*.patchstack.json'))
            self.assertEqual(packets, [])

    def test_gate_eligible_routes_single_packet(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            s, e, m = _inputs(tmp, in_scope=True, evidence={
                'plugin': {'active_installs': 5000, 'last_updated_at': '2026-11-01', 'patchstack_mvdp': 'no', 'tested_version_is_latest': True},
                'finding': {'xss_auto_execute': True, 'cvss_score': 6.1, 'known_duplicate': 'no', 'working_exploit': True, 'demonstrated_impact': True, 'default_config': True},
            })
            out = tmp / 'out'
            run_pipeline(survivors_path=s, eligibility_path=e, manifest_path=m, out_dir=out, offline=True, dedupe_engine=_engine(tmp))
            self.assertTrue((out / 'patchstack' / 'f1.patchstack.json').exists())
            self.assertFalse((out / 'wordfence' / 'f1.wordfence.json').exists())


if __name__ == '__main__':
    unittest.main()
