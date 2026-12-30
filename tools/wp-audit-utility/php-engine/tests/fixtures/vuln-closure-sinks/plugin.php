<?php
/*
Plugin Name: Fixture vuln-closure-sinks
Version: 1.0.0
*/

add_action('wp_ajax_nopriv_fixture_closure', function () {
    update_option('closure_entry_key', $_POST['x']);
});
register_rest_route('fixture/v1', '/closure', [
    'methods' => 'POST',
    'callback' => fn($request) => update_option('arrow_entry_key', $request->get_param('x')),
    'permission_callback' => '__return_true',
]);
