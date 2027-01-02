from __future__ import annotations
from cog4_gates.guard_narrowing import (
    version_variables,
    analyze_guards,
    summarize_guard_helper,
    compose_helper_summaries,
)
from cog4_gates.meta_caps import META_CAP_MAP, resolve_meta_cap, cap_satisfies

def test_boolean_cap_var_dominates_positive():
    src="\n".join(
        [
            "<?php",
            "function h(){",
            " $ok = current_user_can('manage_options');",
            " if ($ok) {",
            "  update_option('x',1);",
            " }",
            "}",
        ]
    )
    r=analyze_guards(src,5)
    assert any(d["kind"]=="capability" and d["cap"]=="manage_options" and d["var"]=="ok" for d in r["dominating"]), r

def test_boolean_cap_var_dominates_negated_terminating():
    src="\n".join(
        [
            "<?php",
            "function h(){",
            " $ok = current_user_can('manage_options');",
            " if (!$ok) { return; }",
            " update_option('x',1);",
            "}",
        ]
    )
    r=analyze_guards(src,5)
    assert any(d["cap"]=="manage_options" for d in r["dominating"]), r

def test_reassignment_invalidates():
    src="\n".join(
        [
            "<?php",
            "function h(){",
            " $ok = current_user_can('manage_options');",
            " if (!$ok) { return; }",
            " $ok = true;",
            " update_option('x',1);",
            "}",
        ]
    )
    r=analyze_guards(src,6)
    assert not any(d["cap"]=="manage_options" for d in r["dominating"]), r
    # reassignment before sink but after check even without sink guard version mismatch
    src2="\n".join(
        [
            "<?php",
            " $ok = current_user_can('manage_options');",
            " $ok = false;",
            " if ($ok) { update_option('x',1); }",
        ]
    )
    r2=analyze_guards(src2,4)
    assert not r2["dominating"], r2

def test_version_variables_and_alias_invalidate():
    src="$a = 1;\n$a = 2;\n$b = &$a;\nupdate_option('x',1);"
    v=version_variables(src)
    assert v["a"][0]["version"]==1 and v["a"][1]["version"]==2
    assert any(e.get("aliased") for e in v["a"])
    src2="\n".join(
        [
            "<?php",
            " $ok = current_user_can('manage_options');",
            " $alias =& $ok;",
            " if ($ok) { update_option('x',1); }",
        ]
    )
    r=analyze_guards(src2,4)
    assert not any(d["cap"]=="manage_options" for d in r["dominating"]), r

def test_in_array_strict_vs_loose():
    src_s="\n".join(
        [
            "<?php",
            "function h(){",
            " $x = $_POST['k'];",
            " if (in_array($x, ['a','b'], true)) {",
            "  update_option('x',$x);",
            " }",
            "}",
        ]
    )
    r=analyze_guards(src_s,5)
    n=[n for n in r["narrowings"] if n["rule"]=="in_array_strict"]
    assert n and n[0]["effect"]=="narrowed", r
    src_l=src_s.replace(", true)"," )")
    r2=analyze_guards(src_l,5)
    n2=[n for n in r2["narrowings"] if n["rule"]=="in_array_loose"]
    assert n2 and n2[0]["effect"]=="none" and n2[0]["type_juggling_risk"], r2

def test_predicate_reassignment_invalidates():
    src="\n".join(
        [
            "<?php",
            " $x = $_POST['k'];",
            " if (!in_array($x, ['a'], true)) { return; }",
            " $x = $_POST['other'];",
            " update_option('x',$x);",
        ]
    )
    r=analyze_guards(src,5)
    assert not [n for n in r["narrowings"] if n["var"]=="x"], r

def test_helper_terminating_vs_bool():
    src="\n".join(
        [
            "<?php",
            "function require_admin(){ if(!current_user_can('manage_options')){ wp_die('no'); } }",
            "function is_admin(){ return current_user_can('manage_options'); }",
            "function h(){ require_admin(); update_option('x',1); }",
        ]
    )
    s1=summarize_guard_helper(src,"require_admin")
    assert s1["terminating"] is True and s1["caps"]==["manage_options"], s1
    s2=summarize_guard_helper(src,"is_admin")
    assert s2["returns_bool_of_guard"] is True and s2["terminating"] is False, s2
    # sink line in h? lines: require call line4? actually src lines 1..4?
    # count: <?php1, req2,is3,h4 ; sink inside h line4
    analyze_guards(src,4)
    # use explicit source where sink after require_admin()
    src2="\n".join(
        [
            "<?php",
            "function require_admin(){ if(!current_user_can('manage_options')){ wp_die('no'); } }",
            "function h(){",
            " require_admin();",
            " update_option('x',1);",
            "}",
        ]
    )
    r2=analyze_guards(src2,5)
    assert any(d["cap"]=="manage_options" and d.get("helper")=="require_admin" for d in r2["dominating"]), r2
    assert "require_admin" in r2["helpers_used"]

def test_helper_bool_in_if():
    src="\n".join(
        [
            "<?php",
            "function is_admin(){ return current_user_can('manage_options'); }",
            "function h(){",
            " if (is_admin()) { update_option('x',1); }",
            "}",
        ]
    )
    r=analyze_guards(src,4)
    assert any(d["cap"]=="manage_options" for d in r["dominating"]), r

def test_helper_cycle_no_hang():
    src="\n".join(["<?php","function a(){ b(); }","function b(){ a(); }","function h(){ update_option('x',1); }"])
    s=compose_helper_summaries(src)
    assert set(s)>={"a","b"}

def test_meta_cap_edit_post():
    r=resolve_meta_cap("edit_post")
    assert r["unknown"] is False and r["primitive_caps"]==["edit_posts"] and r["object_required"]=="post", r
    assert cap_satisfies({"edit_posts"},"edit_post") is False  # ownership unknown
    assert cap_satisfies({"edit_posts"},"edit_post",{"ownership_proven":True}) is True
    assert cap_satisfies(
        {"edit_posts", "edit_others_posts"}, "edit_post"
    ) is False  # other path needs all other? edit_others+edit_published
    assert cap_satisfies({"edit_others_posts","edit_published_posts"},"edit_post") is True

def test_unknown_meta_fail_closed():
    r=resolve_meta_cap("frobnicate_thing")
    assert r["unknown"] is True
    assert cap_satisfies({"frobnicate_thing"},"frobnicate_thing") is True  # primitive membership
    # unknown meta-like with object context should not gain meta credit via resolve
    assert resolve_meta_cap("edit_widget")["unknown"] is True
    # in analyze_guards with actor_caps, unknown cap guard dropped
    src="\n".join(["<?php"," $ok = current_user_can('frobnicate_thing');"," if ($ok) { update_option('x',1); }"])
    r2=analyze_guards(src,3,actor_caps={"frobnicate_thing"})
    assert not any(d["cap"]=="frobnicate_thing" for d in r2["dominating"]), r2

def test_cap_satisfies_cases():
    assert cap_satisfies({"manage_options"},"manage_options") is True
    assert cap_satisfies({"read"},"manage_options") is False
    assert cap_satisfies(None,"manage_options") is False
    assert cap_satisfies({"promote_users"},"promote_user",{"owner_id":5,"current_user_id":5}) is True
    assert cap_satisfies({"promote_users"},"promote_user") is False
    assert "install_plugins" in META_CAP_MAP

def test_receipt_determinism():
    src="\n".join(
        [
            "<?php",
            " $ok = current_user_can('manage_options');",
            " if (!$ok) { return; }",
            " update_option('x',1);",
        ]
    )
    a=analyze_guards(src,4)
    b=analyze_guards(src,4)
    assert a==b and a["receipt"]==b["receipt"]

def test_nonce_and_logged_in_kinds():
    src="\n".join(["<?php"," $ok = wp_verify_nonce($_POST['n'],'a');"," if (!$ok) { die(); }"," update_option('x',1);"])
    r=analyze_guards(src,4)
    assert any(d["kind"]=="nonce" for d in r["dominating"]), r
    src2="\n".join(["<?php"," $ok = is_user_logged_in();"," if ($ok) { update_option('x',1); }"])
    r2=analyze_guards(src2,3)
    assert any(d["kind"]=="logged_in" for d in r2["dominating"]), r2

def test_ctype_and_preg_narrowing():
    src="\n".join(["<?php"," $x=$_POST['id'];"," if (ctype_digit($x)) { update_option('x',$x); }"])
    r=analyze_guards(src,3)
    assert any(n["rule"]=="ctype_digit" and n["effect"]=="narrowed" for n in r["narrowings"]), r
    src2="\n".join(["<?php"," $x=$_POST['id'];"," if (preg_match('/^[0-9]+$/',$x)) { update_option('x',$x); }"])
    r2=analyze_guards(src2,3)
    assert any(n["rule"]=="preg_match_anchored" and n["effect"]=="narrowed" for n in r2["narrowings"]), r2