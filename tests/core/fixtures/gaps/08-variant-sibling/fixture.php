<?php
// Gap 8: variant sibling - guard pattern cloned from a patched sibling.
function eg_gap8_sibling() {
    if (!current_user_can('manage_options')) { wp_die(); }
    update_option('eg_gap8', $_POST['v']);
}
