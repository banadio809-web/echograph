import unittest

from wp_audit_harness.echograph.candidates import scan_plugin
from wp_audit_harness.echograph.frontier import normalize

# Real saswp_current_user_allowed() shape, including the caps
# fallback assigning a literal role list to the user-role var.
SCHEMA = '''
function x_current_user_allowed() {
    global $sd_data;
    $currentuserrole = array();
    if ((function_exists('is_user_logged_in') && is_user_logged_in())
            && function_exists('wp_get_current_user')) {
        $currentUser = wp_get_current_user();
        $saswp_roles = isset($sd_data['x-role-based-access'])
            ? $sd_data['x-role-based-access']
            : array('administrator');
        if ($currentUser) {
            if ($currentUser->roles) {
                $currentuserrole = (array) $currentUser->roles;
            } else {
                if (isset($currentUser->caps['administrator'])) {
                    $currentuserrole = array('administrator');
                } else {
                    foreach ($saswp_roles as $role) {
                        switch ($role) {
                            case 'subscriber':
                                if (user_can($currentUser, 'read')) {
                                    $currentuserrole[] = 'subscriber';
                                }
                                break;
                            default:
                                if (user_can($currentUser, $role)) {
                                    $currentuserrole[] = $role;
                                }
                                break;
                        }
                    }
                }
            }
            if (is_array($currentuserrole)) {
                $hasrole = array_intersect($currentuserrole, $saswp_roles);
                if (!empty($hasrole)) { return reset($hasrole); }
            }
        }
    }
    return false;
}
function x_get_capability_by_role($role) {
    return $role === 'administrator' ? 'manage_options' : 'read';
}
function x_current_user_can() {
    $capability = x_current_user_allowed()
        ? x_get_capability_by_role(x_current_user_allowed())
        : 'manage_options';
    return $capability;
}
'''

def run(extra):
    body = extra + '''
class Model {
    public static function save() {
        if (!current_user_can(x_current_user_can())) { exit; }
        update_option('x_settings', $_POST['v']);
    }
}
add_action('wp_ajax_x_save', ['Model', 'save']);
'''
    files = {'a.php': '<?php\n' + body}
    result = scan_plugin('x-plugin', '1.0', files, active_installs=10000)
    assert len(result['candidates']) == 1, result
    return normalize(result['candidates'][0])['verdict']

class TestIntersectArgRolesVar(unittest.TestCase):
    def test_real_schema_body(self):
        self.assertEqual(run(SCHEMA), 'out_of_scope_actor')

    def test_swapped_intersect_args(self):
        extra = SCHEMA.replace(
            'array_intersect($currentuserrole, $saswp_roles)',
            'array_intersect($saswp_roles, $currentuserrole)')
        self.assertEqual(run(extra), 'out_of_scope_actor')

    def test_reassigned_allowed_list_stays_weak(self):
        extra = SCHEMA.replace(
            '$hasrole = array_intersect',
            "$saswp_roles = array('subscriber'); $hasrole = array_intersect")
        self.assertEqual(run(extra), 'in_scope_weak')

    def test_subscriber_default_stays_weak(self):
        extra = SCHEMA.replace(": array('administrator');",
                               ": array('administrator', 'subscriber');")
        self.assertEqual(run(extra), 'in_scope_weak')

if __name__ == '__main__':
    unittest.main()
