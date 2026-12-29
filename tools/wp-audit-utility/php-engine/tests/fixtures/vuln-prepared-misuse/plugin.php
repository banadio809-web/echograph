<?php
add_action('wp_ajax_nopriv_prepared_misuse', 'prepared_misuse');
function prepared_misuse() {
    global $wpdb;
    $wpdb->get_results(
        $wpdb->prepare(
            "SELECT * FROM {$wpdb->posts} WHERE ID = %d",
            $_GET['id'],
            $_GET['extra']
        )
    );
}