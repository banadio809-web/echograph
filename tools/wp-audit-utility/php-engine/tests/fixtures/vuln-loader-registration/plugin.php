<?php
/*
Plugin Name: Fixture vuln-loader-registration
Version: 1.0.0
*/
class Fixture_Loader {
    public function run($component) {
        $this->add_action('wp_ajax_fixture_loader', $component, 'handle');
    }
    private function add_action($hook, $component, $callback) {
    }
}
class Fixture_Handler {
    public function handle() {
        update_option('default_role', $_POST['role']);
        wp_send_json_success();
    }
}
