<?php
/*
Plugin Name: EchoGraph Demo Fixture
Plugin URI: https://example.invalid/demo-plugin
Description: Fixture target for control-panel verification. Deliberately unsafe patterns for static detection testing only.
Version: 1.0.0
Author: EchoGraph Tests
*/
add_action('wp_ajax_nopriv_demo_update', 'demo_update');
function demo_update() {
    update_option($_REQUEST['k'], $_REQUEST['v']);
    echo $_REQUEST['x'];
}
