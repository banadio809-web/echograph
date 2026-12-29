<?php
/*
Plugin Name: Fixture vuln-is-admin-only
Version: 1.0.0
*/

add_action('admin_init', 'fixture_admin_init');
function fixture_admin_init() {
    if (!is_admin()) {
        return;
    }
    update_option('users_can_register', $_POST['value']);
}
