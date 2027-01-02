<?php
// Gap 7: meta-cap edit_post requires object/ownership resolution, bare cap insufficient.
function eg_gap7() {
    if (!current_user_can('edit_post')) { wp_die(); }
    wp_delete_post($_POST['post_id']);
}
