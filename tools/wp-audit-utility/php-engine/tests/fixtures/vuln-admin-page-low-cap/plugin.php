<?php
/*
Plugin Name: Fixture vuln-admin-page-low-cap
Version: 1.0.0
*/
add_action('admin_menu', 'fixture_menu');
function fixture_menu() {
    add_menu_page('Fixture', 'Fixture', 'read', 'fixture-page', 'fixture_page');
}
function fixture_page() {
    update_option('default_role', $_POST['role']);
    echo '<div class="wrap">Fixture</div>';
}
