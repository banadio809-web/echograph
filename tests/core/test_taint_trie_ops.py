from cog4_gates.taint_map import (
    TaintMap,
    normalize_php_key,
    append_key,
    php_array_merge_keys,
    XSS_HTML,
    SQL_VAL,
    WP_OPTION,
)

def test_key_normalization_table():
    assert normalize_php_key("1") == 1 and str(normalize_php_key("1")) == "1"
    assert normalize_php_key("01") == "01" and str(normalize_php_key("01")) == "01"
    assert normalize_php_key("1.0") == "1.0"
    assert normalize_php_key("+1") == "+1"
    assert normalize_php_key(" 1") == " 1"
    assert normalize_php_key("9999999999999999999") == "9999999999999999999"
    assert normalize_php_key(True) == 1
    assert normalize_php_key(False) == 0
    assert normalize_php_key(None) == ""
    assert normalize_php_key(1.9) == 1
    assert normalize_php_key(2) == 2
    assert normalize_php_key("-1") == -1
    # legacy alias equality for existing tests
    assert normalize_php_key("01") == "1"
    assert normalize_php_key("") == "*"

def test_append_and_merge():
    assert append_key([]) == 0
    assert append_key(["a", 2, "b"]) == 3
    assert append_key([0,1,2]) == 3
    assert list(map(str, php_array_merge_keys([1,"x",5]))) == ["0","x","1"]
    assert list(map(str, php_array_merge_keys([2,3],["a",9]))) == ["0","1","a","2"]

def test_weak_set_vs_set_and_clear():
    m=TaintMap()
    m.set("a.b", mask=XSS_HTML)
    m.set_mask("a.b", SQL_VAL, mode="or")
    assert m.get_leaf("a.b")["mask"]==(XSS_HTML|SQL_VAL)
    m.set_mask("a.b", WP_OPTION, mode="replace")
    assert m.get_leaf("a.b")["mask"]==WP_OPTION
    m2=TaintMap()
    m2.set("a.b", mask=XSS_HTML)
    m2.weak_set("a.b", SQL_VAL)
    assert m2.get_leaf("a.b")["mask"]==(XSS_HTML|SQL_VAL)
    m2.clear_bits("a.b", SQL_VAL)
    assert m2.get_leaf("a.b")["mask"]==(XSS_HTML|SQL_VAL)  # narrowing invalidated
    m2.set_mask("a.b", 0, mode="replace")
    assert m2.get_leaf("a.b")["mask"]==(XSS_HTML|SQL_VAL)
    m3=TaintMap()
    m3.set("a.b", mask=XSS_HTML|SQL_VAL)
    m3.clear_bits("a.b", SQL_VAL)
    assert m3.get_leaf("a.b")["mask"]==XSS_HTML

def test_per_leaf_replace_prefix_provenance_escape():
    m=TaintMap()
    m.set("cfg.old", mask=XSS_HTML, source_id="src1", sanitizers=["esc_html"], escape="raw_body")
    leaf=m.get_leaf("cfg.old")
    assert leaf["mask"]==XSS_HTML and leaf["escape_state"]=="raw_body"
    assert leaf["provenance"]["source_id"]=="src1" and leaf["provenance"]["sanitizers"]==["esc_html"]
    m.replace_prefix("cfg.old","cfg.new")
    assert m.get_leaf("cfg.old") is None or m.get_leaf("cfg.old")["mask"]!=XSS_HTML
    assert m.get_leaf("cfg.new")["mask"]==XSS_HTML
    m.set_escape("cfg.new","unslashed")
    assert m.get_escape("cfg.new")=="unslashed"
    assert m.get_leaf("cfg.new")["escape_state"]=="unslashed"

def test_wildcard_union_and_subtree():
    m=TaintMap()
    m.set("a.x",mask=XSS_HTML)
    m.set("a.y",mask=SQL_VAL)
    g=m.get("a.*")
    assert g["mask"]==(XSS_HTML|SQL_VAL) and g["is_summary"] is True
    assert m.subtree_mask("a")==(XSS_HTML|SQL_VAL)
    m.join_subtree("a", WP_OPTION)
    assert m.subtree_mask("a")==(XSS_HTML|SQL_VAL|WP_OPTION)

def test_receipt_determinism():
    def build():
        m=TaintMap()
        m.set("a.b",mask=XSS_HTML)
        m.set_escape("a.b","unslashed")
        return m.receipt("c1")
    r1,r2=build(),build()
    assert r1==r2 and r1["hash"] and r1["leaves"]["a.b"]["escape"]=="unslashed" and r1["node_count"]>=2