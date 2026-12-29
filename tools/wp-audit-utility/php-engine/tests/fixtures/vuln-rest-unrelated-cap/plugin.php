<?php
/*
Plugin Name: Fixture vuln-rest-unrelated-cap
Version: 1.0.0
*/

add_action('rest_api_init', function () {
    register_rest_route('fixture/v1', '/settings', [
        'methods' => 'POST',
        'callback' => 'fixture_rest_unrelated_settings',
        'permission_callback' => 'fixture_rest_unrelated_permission',
    ]);
});
function fixture_rest_unrelated_permission() {
    current_user_can('manage_options'); // Discarded result; does not authorize.
    return true;
}
function fixture_rest_unrelated_settings($request) {
    update_option('default_role', $request->get_param('role'));
    return ['ok' => true];
}
