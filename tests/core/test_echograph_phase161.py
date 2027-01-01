import unittest

from tests.core.test_echograph_phase158 import scan, verdict


class TestFilteredVariablePassthrough(unittest.TestCase):
    def test_seopress_shape(self):
        c = scan("""
function x_capability($cap, $context = '') {
    $newcap = apply_filters('x_capability', $cap, $context);
    if (!current_user_can($newcap)) {
        return $cap;
    }
    return $newcap;
}
class Model {
    public static function save() {
        if (!current_user_can(x_capability('manage_options', 'save'))) { exit; }
        update_option('x_settings', $_POST['v']);
    }
}
add_action('wp_ajax_x_save', ['Model', 'save']);
""")
        self.assertEqual(verdict(c), "out_of_scope_actor")

    def test_filtered_other_variable_stays_dynamic(self):
        c = scan("""
function x_capability($cap, $context = '') {
    $newcap = apply_filters('x_capability', $context);
    return $newcap;
}
class Model {
    public static function save() {
        if (!current_user_can(x_capability('manage_options', 'save'))) { exit; }
        update_option('x_settings', $_POST['v']);
    }
}
add_action('wp_ajax_x_save', ['Model', 'save']);
""")
        self.assertEqual(verdict(c), "in_scope_weak")


if __name__ == "__main__":
    unittest.main()
