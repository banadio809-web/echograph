<?php
/*
Plugin Name: Fixture vuln-nonce-alone
Version: 1.0.0
*/

add_action('wp_ajax_fixture_nonce_only', 'fixture_nonce_only');
function fixture_nonce_only() {
    check_ajax_referer('fixture_action');
    update_option('default_role', $_POST['role']);
    wp_send_json_success();
}
