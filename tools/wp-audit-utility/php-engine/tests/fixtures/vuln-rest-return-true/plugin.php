<?php
/*
Plugin Name: Fixture vuln-rest-return-true
Version: 1.0.0
*/

add_action('rest_api_init', function () {
    register_rest_route('fixture/v1', '/settings', [
        'methods' => 'POST',
        'callback' => 'fixture_rest_settings',
        'permission_callback' => '__return_true',
    ]);
});
function fixture_rest_settings($request) {
    update_option('default_role', $request->get_param('role'));
    return ['ok' => true];
}
