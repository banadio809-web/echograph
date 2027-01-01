"""Guard: submission builders stay program-separate (S1: the deleted dict
evaluators used to be checked here; the single gate decision carries both
programs by design, templates must not cross)."""
from __future__ import annotations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "cog6_export" / "scope_engine"

def test_submission_templates_have_no_cross_program_terms():
    wf = (ROOT / "wordfence_submission.py").read_text(encoding="utf-8").lower()
    ps = (ROOT / "patchstack_submission.py").read_text(encoding="utf-8").lower()
    assert "patchstack" not in wf
    assert "wordfence" not in ps

def test_submissions_carry_program_markers():
    from cog6_export.scope_engine.patchstack_submission import build_patchstack_submission
    from cog6_export.scope_engine.wordfence_submission import build_wordfence_submission
    assert build_wordfence_submission({"plugin_slug": "x"}).to_dict()["program"] == "wordfence"
    assert build_patchstack_submission({"plugin_slug": "x"}).to_dict()["program"] == "patchstack"

def test_deleted_evaluators_stay_deleted():
    for name in ("wordfence.py", "patchstack.py", "wordfence_policy.py", "patchstack_policy.py", "json_policy.py", "hints.py"):
        assert not (ROOT / name).exists(), name
