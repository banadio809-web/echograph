<?php
register_setting('plugin-group', 'plugin_option', [
    'type' => 'string',
    'sanitize_callback' => 'sanitize_text_field',
    'show_in_rest' => true,
]);

if (is_admin()) {
    register_setting('plugin-conditional-group', 'plugin_conditional_option', [
        'sanitize_callback' => 'sanitize_textarea_field',
    ]);
}

add_action('wp_ajax_nopriv_plugin_option_write', 'plugin_option_write');
function plugin_option_write() {
    update_option('plugin_option', $_POST['value']);
}

add_action('wp_footer', 'render_plugin_option');
function render_plugin_option() {
    echo get_option('plugin_option');
}