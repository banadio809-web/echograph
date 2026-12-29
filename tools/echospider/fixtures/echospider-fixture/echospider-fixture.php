<?php
/**
 * Plugin Name: EchoSpider Fixture
 * Version: 1.0.0
 * Description: Local lab fixture: subscriber-visible nonce for an admin AJAX action.
 */

defined('ABSPATH') || exit;

add_action('wp_ajax_echospider_admin_action', function () {
    if (!current_user_can('manage_options')) {
        wp_send_json_error('forbidden', 403);
    }
    check_ajax_referer('echospider_admin_nonce', 'nonce');
    update_option('echospider_fixture_value', sanitize_text_field($_POST['value'] ?? ''));
    wp_send_json_success(['saved' => true]);
});

add_action('wp_ajax_nopriv_echospider_public_ping', function () {
    wp_send_json_success(['pong' => true]);
});

add_action('wp_footer', function () {
    if (!is_user_logged_in()) {
        return;
    }
    $nonce = wp_create_nonce('echospider_admin_nonce');
    $action_url = admin_url('admin-ajax.php');
    echo '<form id="echospider-admin-form" action="' . esc_url($action_url) . '" method="post">';
    echo '<input type="hidden" name="action" value="echospider_admin_action">';
    echo '<input type="hidden" name="nonce" value="' . esc_attr($nonce) . '">';
    echo '<input type="text" name="value" value="">';
    echo '<button type="submit">Save</button>';
    echo '</form>';
});
