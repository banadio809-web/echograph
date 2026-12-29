<?php
/*
Plugin Name: Fixture vuln-sqli-esc-sql-orderby
Version: 1.0.0
*/

add_action('wp_ajax_fixture_search', 'fixture_search');
function fixture_search() {
    global $wpdb;
    $orderby = esc_sql($_GET['orderby']);
    $rows = $wpdb->get_results("SELECT * FROM {$wpdb->posts} ORDER BY " . $orderby);
    wp_send_json($rows);
}
