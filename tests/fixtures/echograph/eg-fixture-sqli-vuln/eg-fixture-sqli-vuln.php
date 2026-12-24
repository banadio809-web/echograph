<?php
/**
 * Plugin Name: EG Fixture SQLi Vulnerable
 * Description: Synthetic SQL injection fixture. Search query concatenated into SQL.
 * Version: 1.0.0
 * Author: EchoGraph Fixtures
 * Text Domain: eg-fixture-sqli-vuln
 *
 * SANDBOX ONLY. Synthetic EchoGraph test fixture.
 * Never install on a production or public site.
 */

if (!defined('ABSPATH')) {
    exit;
}


add_action('wp_ajax_eg_fixture_search', 'eg_fixture_search');
add_action('wp_ajax_nopriv_eg_fixture_search', 'eg_fixture_search');

function eg_fixture_search() {
    global $wpdb;
    $q = isset($_REQUEST['q']) ? sanitize_text_field(wp_unslash($_REQUEST['q'])) : '';
    // Fixture flaw: sanitize_text_field has no SQL context effect,
    // and the value is concatenated into a quoted LIKE literal.
    $sql = "SELECT ID, post_title FROM {$wpdb->posts} "
        . "WHERE post_title LIKE '%" . $q . "%' "
        . "AND post_status = 'publish' LIMIT 10";
    $rows = $wpdb->get_results($sql);
    wp_send_json_success($rows);
}

add_shortcode('eg_fixture_search_form', function () {
    return '<form method="get" action="' . esc_url(admin_url('admin-ajax.php')) . '">'
        . '<input type="hidden" name="action" value="eg_fixture_search">'
        . '<input type="text" name="q">'
        . '<button type="submit">Search</button></form>';
});
