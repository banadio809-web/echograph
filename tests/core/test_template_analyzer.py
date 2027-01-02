from cog4_gates.template_engine import split_top_level_concat, analyze_mixed_template, analyze_template
from cog4_gates.escaping_state import EscapeTracker, EscapeState
from cog4_gates.taint_map import TaintMap

def test_tokenizer_dots():
    assert split_top_level_concat(
        "'a.b' . esc_html($x) . foo(1.5, 'x.y') . $z"
    ) == ["'a.b'","esc_html($x)","foo(1.5, 'x.y')","$z"]
    assert split_top_level_concat('"a.b $v" . $w') == ['"a.b $v"', "$w"]

def test_interpolation_unescaped():
    r=analyze_mixed_template("c","\"Hello $name and {$user}\"")
    assert any(f["kind"]=="unescaped" for f in r["findings"])
    assert r["receipt"]

def test_double_escape():
    r=analyze_mixed_template("c","echo esc_html(esc_html($x))")
    assert any(f["kind"]=="double_escape" for f in r["findings"])

def test_context_mismatch_attr():
    r=analyze_mixed_template("c", "'<div title=\"' . esc_html($_GET['t']) . '\">'")
    assert any(f["kind"]=="context_mismatch" for f in r["findings"]), r

def test_unescaped_hole():
    r=analyze_mixed_template("c", "'<p>' . $_POST['x'] . '</p>'")
    assert any(f["kind"]=="unescaped" for f in r["findings"])

def test_correct_escaper_no_mismatch():
    r=analyze_mixed_template("c", "'<div title=\"' . esc_attr($_GET['t']) . '\">'")
    assert not any(f["kind"]=="context_mismatch" for f in r["findings"]), r

def test_analyze_template_alias():
    r=analyze_template("esc_html($x)")
    assert "segments" in r

def test_escape_tracker_wp_unslash():
    tm=TaintMap()
    tr=EscapeTracker(tm)
    st=tr.track("u.name","wp_unslash($v)",initial=EscapeState.WP_SLASHED)
    assert st==EscapeState.UNSLASHED
    assert [t.to_state for t in tr.transitions_for("u.name")]==[EscapeState.UNSLASHED]
    assert tm.get_escape("u.name")==EscapeState.UNSLASHED