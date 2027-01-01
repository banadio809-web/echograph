<?php
/**
 * Plugin Name: EG Fixture Authz Vulnerable
 * Description: Synthetic unauthorized state write fixture. Any logged in user updates an option.
 * Version: 1.0.0
 * Author: EchoGraph Fixtures
 * Text Domain: eg-fixture-authz-vuln
 *
 * SANDBOX ONLY. Synthetic EchoGraph test fixture.
 * Never install on a production or public site.
 */

if (!defined('ABSPATH')) {
    exit;
}


add_action('wp_ajax_eg_fixture_update_notice', function () {
    // Fixture flaw: no capability check and no nonce check.
    $message = isset($_POST['message'])
        ? sanitize_text_field(wp_unslash($_POST['message'])) : '';
    update_option('eg_fixture_notice_message', $message);
    wp_send_json_success(['saved' => true]);
});

add_shortcode('eg_fixture_notice_form', function () {
    return '<form method="post" action="' . esc_url(admin_url('admin-ajax.php')) . '">'
        . '<input type="hidden" name="action" value="eg_fixture_update_notice">'
        . '<input type="text" name="message">'
        . '<button type="submit">Update notice</button></form>';
});

add_shortcode('eg_fixture_notice', function () {
    return '<div class="eg-fixture-notice">'
        . esc_html(get_option('eg_fixture_notice_message', ''))
        . '</div>';
});
