<?php
/*
Plugin Name: Fixture vuln-shop-manager-info
Version: 1.0.0
*/

add_action('wp_ajax_fixture_shop', 'fixture_shop');
function fixture_shop() {
    if (!current_user_can('manage_woocommerce')) {
        wp_die();
    }
    check_ajax_referer('fixture_shop');
    update_option('fixture_shop_setting', $_POST['value']);
    wp_send_json_success();
}
