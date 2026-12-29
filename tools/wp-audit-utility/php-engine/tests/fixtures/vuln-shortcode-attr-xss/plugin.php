<?php
/*
Plugin Name: Fixture vuln-shortcode-attr-xss
Version: 1.0.0
*/

add_shortcode('fixture_link', 'fixture_link');
function fixture_link($atts) {
    ?>
    <a href="<?php echo esc_html($atts['url']); ?>">link</a>
    <?php
}
