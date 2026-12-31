<?php
/*
Plugin Name: Fixture vuln-closure-variable-sinks
Version: 1.0.0
*/

add_action('wp_ajax_nopriv_fixture_closure_var', 'fixture_closure_var');
function fixture_closure_var() {
    $writer = function ($value) {
        update_option('closure_var_key', $value);
    };
    call_user_func($writer, $_POST['x']);

    $arrow = fn($value) => update_option('arrow_var_key', $value);
    $arrow($_POST['y']);

    (function () {
        update_option('iife_key', $_POST['z']);
    })();

    $direct = function ($value) {
        update_option('direct_var_key', $value);
    };
    $direct($_POST['w']);
}
