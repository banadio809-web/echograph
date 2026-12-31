<?php
register_rest_route('fixture/v1', '/posts/(?P<id>\d+)', [
    'methods' => 'POST',
    'callback' => 'update_fixture_post',
    'permission_callback' => 'can_edit_fixture_post',
]);

function can_edit_fixture_post($request) {
    return current_user_can('edit_post', $request['id']);
}

function update_fixture_post($request) {
    update_post_meta($request['id'], 'fixture_value', $request['value']);
}