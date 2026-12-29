<?php
/*
Plugin Name: Fixture vuln-or-weak-cap
Version: 1.0.0
*/

add_action('admin_init', 'fixture_or_weak_cap');
function fixture_or_weak_cap() {
    if (current_user_can('manage_options') || current_user_can('read')) {
        update_option('default_role', $_POST['role']);
    }
}
