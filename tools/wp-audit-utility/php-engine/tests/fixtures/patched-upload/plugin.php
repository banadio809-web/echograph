<?php
/*
Plugin Name: Fixture patched-upload
Version: 1.0.0
*/

add_action('wp_ajax_fixture_safe_upload', 'fixture_safe_upload');
function fixture_safe_upload() {
    if (!current_user_can('upload_files')) {
        wp_die();
    }
    check_ajax_referer('fixture_upload');
    $ext = strtolower(pathinfo($_FILES['file']['name'], PATHINFO_EXTENSION));
    if (!in_array($ext, ['jpg', 'jpeg', 'png'], true)) {
        wp_die();
    }
    $check = wp_check_filetype_and_ext($_FILES['file']['tmp_name'], $_FILES['file']['name']);
    if (empty($check['ext'])) {
        wp_die();
    }
    move_uploaded_file($_FILES['file']['tmp_name'], wp_upload_dir()['path'] . '/safe.' . $ext);
    wp_send_json_success();
}
