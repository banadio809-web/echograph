<?php
/*
Plugin Name: Fixture vuln-stored-xss
Version: 1.0.0
*/

add_action('wp_ajax_fixture_save_bio', 'fixture_save_bio');
function fixture_save_bio() {
    update_user_meta(get_current_user_id(), 'fixture_bio', $_POST['bio']);
    wp_send_json_success();
}
add_shortcode('fixture_bio', 'fixture_render_bio');
function fixture_render_bio($atts) {
    $bio = get_user_meta(1, 'fixture_bio', true);
    echo '<div class="bio">' . $bio . '</div>';
}
