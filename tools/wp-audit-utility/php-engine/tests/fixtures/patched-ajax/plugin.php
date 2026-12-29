<?php
/*
Plugin Name: Fixture patched-ajax
Version: 1.0.0
*/

add_action('wp_ajax_fixture_patched', 'fixture_patched');
function fixture_patched() {
    if (!current_user_can('manage_options')) {
        wp_die();
    }
    check_ajax_referer('fixture_action');
    update_option('fixture_setting', sanitize_text_field(wp_unslash($_POST['value'])));
    wp_send_json_success();
}
