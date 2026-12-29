<?php
/*
Plugin Name: Fixture vuln-misc-sinks
Version: 1.0.0
*/

add_action('wp_ajax_nopriv_fixture_misc', 'fixture_misc');
function fixture_misc() {
    $data = unserialize(base64_decode($_COOKIE['data']));
    $response = wp_remote_get($_GET['url']);
    include $_GET['template'];
    echo $_GET['q'];
}
