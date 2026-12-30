"""Guard: Wordfence and Patchstack policies/templates must stay separate."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "cog6_export" / "scope_engine"


def test_policy_files_have_no_cross_program_terms():
    wf = "\n".join(
        (ROOT / name).read_text(encoding="utf-8").lower()
        for name in ("wordfence_policy.py", "wordfence_submission.py")
    )
    ps = "\n".join(
        (ROOT / name).read_text(encoding="utf-8").lower()
        for name in ("patchstack_policy.py", "patchstack_submission.py")
    )
    assert "patchstack" not in wf
    assert "wordfence" not in ps


def test_decisions_carry_program_markers():
    from cog6_export.scope_engine.patchstack_policy import evaluate_scope, patchstack_xp
    from cog6_export.scope_engine.patchstack_submission import build_patchstack_submission
    from cog6_export.scope_engine.wordfence_policy import evaluate_wordfence, evaluate_wordfence_researcher
    from cog6_export.scope_engine.wordfence_submission import build_wordfence_submission

    assert evaluate_wordfence({"vuln_class": "rce", "actor": "subscriber", "active_installs": 10000})["program"] == "wordfence"
    assert evaluate_wordfence_researcher({})["program"] == "wordfence"
    assert evaluate_scope({"vuln_class": "rce", "actor": "subscriber", "active_installs": 10000})["program"] == "patchstack"
    assert patchstack_xp(8.0, 1000, "subscriber", "rce")["program"] == "patchstack"
    assert build_wordfence_submission({"plugin_slug": "x"}).to_dict()["program"] == "wordfence"
    assert build_patchstack_submission({"plugin_slug": "x"}).to_dict()["program"] == "patchstack"
