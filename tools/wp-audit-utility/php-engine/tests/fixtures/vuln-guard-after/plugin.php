<?php
/*
Plugin Name: Fixture vuln-guard-after
Version: 1.0.0
*/

add_action('wp_ajax_fixture_late_guard', 'fixture_late_guard');
function fixture_late_guard() {
    update_option('fixture_setting', $_POST['value']);
    if (!current_user_can('manage_options')) {
        wp_die();
    }
}
