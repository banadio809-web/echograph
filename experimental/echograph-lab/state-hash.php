<?php
/**
 * Relevant-state hash for snapshot verification (EG-202).
 * Run: wp eval-file state-hash.php --allow-root
 * Prints canonical JSON of users, posts, and watched options,
 * plus its SHA-256. Restore is correct only when this hash
 * returns to the snapshot value.
 */
$users = array();
foreach (get_users(array('orderby' => 'login')) as $user) {
    $users[] = array('login' => $user->user_login,
        'roles' => array_values($user->roles));
}
$posts = array();
foreach (get_posts(array('post_type' => 'any', 'post_status' => 'any',
        'numberposts' => -1, 'orderby' => 'title')) as $post) {
    $posts[] = array('title' => $post->post_title,
        'status' => $post->post_status, 'type' => $post->post_type);
}
$options = array();
foreach (array('blogname', 'eg_fixture_notice_message',
        'permalink_structure') as $key) {
    $options[$key] = get_option($key);
}
$state = array('users' => $users, 'posts' => $posts,
    'options' => $options);
$json = json_encode($state);
echo $json . "\n";
echo 'sha256:' . hash('sha256', $json) . "\n";
