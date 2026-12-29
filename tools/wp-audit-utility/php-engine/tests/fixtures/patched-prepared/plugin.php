<?php
/*
Plugin Name: Fixture patched-prepared
Version: 1.0.0
*/

add_action('wp_ajax_fixture_prepared', 'fixture_prepared');
function fixture_prepared() {
    if (!current_user_can('edit_posts')) {
        wp_die();
    }
    check_ajax_referer('fixture_action');
    global $wpdb;
    $id = intval($_GET['id']);
    $rows = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->posts} WHERE ID = %d", $id));
    echo esc_html($_GET['q']);
    wp_send_json($rows);
}
