<?php
/*
Plugin Name: Fixture vuln-csrf
Version: 1.0.0
*/

add_action('admin_init', 'fixture_settings_save');
function fixture_settings_save() {
    if (!current_user_can('manage_options')) {
        return;
    }
    update_option('fixture_setting', $_POST['fixture_setting']);
}
