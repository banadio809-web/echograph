<?php
/**
 * Plugin Name: EG Fixture Stored XSS Vulnerable
 * Description: Synthetic stored XSS fixture. Subscriber bio echoed unescaped.
 * Version: 1.0.0
 * Author: EchoGraph Fixtures
 * Text Domain: eg-fixture-xss-vuln
 *
 * SANDBOX ONLY. Synthetic EchoGraph test fixture.
 * Never install on a production or public site.
 */

if (!defined('ABSPATH')) {
    exit;
}


add_action('wp_ajax_eg_fixture_save_bio', function () {
    check_ajax_referer('eg_fixture_bio');
    $bio = isset($_POST['bio']) ? wp_unslash($_POST['bio']) : '';
    update_user_meta(get_current_user_id(), 'eg_fixture_bio', $bio);
    wp_send_json_success(['saved' => true]);
});

add_shortcode('eg_fixture_bio_form', function () {
    if (!is_user_logged_in()) {
        return '';
    }
    return '<form method="post" action="' . esc_url(admin_url('admin-ajax.php')) . '">'
        . '<input type="hidden" name="action" value="eg_fixture_save_bio">'
        . wp_nonce_field('eg_fixture_bio', '_wpnonce', true, false)
        . '<textarea name="bio"></textarea>'
        . '<button type="submit">Save bio</button></form>';
});

add_shortcode('eg_fixture_bio', function ($atts) {
    $atts = shortcode_atts(['user_id' => get_current_user_id()], $atts);
    $bio = get_user_meta((int) $atts['user_id'], 'eg_fixture_bio', true);
    // Fixture flaw: stored value reaches HTML text context unescaped.
    return '<div class="eg-fixture-bio">' . $bio . '</div>';
});
