from wp_audit_harness.echograph.candidates import (
    _capability_detail,
)
from wp_audit_harness.echograph.frontier import (
    ABOVE_SUBSCRIBER_CAPS,
)

def fn(body, cls=None):
    return {"body": body, "class": cls, "file": "x.php",
            "name": "cap", "params": []}

def test_cast_apply_filters_method_provider():
    functions = {"cap": [fn(
        "return (string) apply_filters("
        "'alg_wc_atcbl_capability', 'manage_woocommerce');",
        "Alg_WC_ATCBL_Admin")]}
    assert _capability_detail(
        "self::cap()", None, functions,
        "Alg_WC_ATCBL_Admin") == "manage_woocommerce"
    assert _capability_detail(
        "Alg_WC_ATCBL_Admin::cap()", None,
        functions) == "manage_woocommerce"

def test_plain_function_provider_same_default():
    body = """
    if (has_filter('wpmm_all_actions_capability')) {
        return apply_filters(
            'wpmm_all_actions_capability', 'manage_options');
    }
    return apply_filters(
        sprintf('wpmm_%s_capability', $action),
        'manage_options');
    """
    functions = {"wpmm_get_capability": [fn(body)]}
    assert _capability_detail(
        "wpmm_get_capability('settings')", None,
        functions) == "manage_options"

def test_differing_returns_unresolved():
    body = """
    if ($action === 'x') { return 'read'; }
    return 'manage_options';
    """
    functions = {"cap_for": [fn(body)]}
    assert _capability_detail(
        "cap_for('x')", None,
        functions).startswith("dynamic:")

def test_unresolved_return_poisons():
    body = """
    if ($flag) { return $cap; }
    return 'manage_options';
    """
    functions = {"cap_for": [fn(body)]}
    assert _capability_detail(
        "cap_for('x')", None,
        functions).startswith("dynamic:")

def test_explicit_class_mismatch_does_not_borrow():
    functions = {"cap": [fn(
        "return 'manage_options';", "Other_Admin")]}
    assert _capability_detail(
        "Alg_WC_ATCBL_Admin::cap()", None,
        functions).startswith("dynamic:")

def test_recursive_provider_unresolved():
    functions = {"cap": [fn(
        "return self::cap();", "Loop_Admin")]}
    assert _capability_detail(
        "self::cap()", None, functions,
        "Loop_Admin").startswith("dynamic:")

def test_frontier_meta_caps():
    assert "edit_post" in ABOVE_SUBSCRIBER_CAPS
    assert "delete_post" in ABOVE_SUBSCRIBER_CAPS
    assert "read_post" not in ABOVE_SUBSCRIBER_CAPS
