<?php
/*
Plugin Name: Fixture vuln-nopriv-upload
Version: 1.0.0
*/

add_action('wp_ajax_nopriv_fixture_upload', 'fixture_upload');
function fixture_upload() {
    $dest = wp_upload_dir()['path'] . '/' . $_FILES['file']['name'];
    move_uploaded_file($_FILES['file']['tmp_name'], $dest);
    wp_send_json_success();
}
