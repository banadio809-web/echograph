<?php
/*
Plugin Name: Fixture patched-rest
Version: 1.0.0
*/

add_action('rest_api_init', function () {
    register_rest_route('fixture/v1', '/post-meta', [
        'methods' => 'POST',
        'callback' => 'fixture_rest_meta',
        'permission_callback' => function ($request) {
            return current_user_can('edit_post', $request->get_param('id'));
        },
    ]);
});
function fixture_rest_meta($request) {
    update_post_meta($request->get_param('id'), 'fixture_title', $request->get_param('title'));
    return ['ok' => true];
}
