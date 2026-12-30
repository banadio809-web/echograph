<?php
/*
Plugin Name: Fixture vuln-heredoc-comment
Version: 1.0.0
*/

add_action('wp_ajax_nopriv_fixture_heredoc', 'fixture_heredoc');
function fixture_heredoc() {
    $label = <<<TEXT
It's the user's saved label // not a comment
TEXT;
    $nowdoc = <<<'EOT'
Don't run this: update_option('inside_nowdoc', $_POST['nope']);
EOT;
    // update_option('commented_only', $_POST['x']);
    # update_option('hash_commented', $_POST['x']);
    /* update_option('blocked_commented', $_POST['x']); */
    $note = 'It\'s a live string // not a comment';
    update_option('live_after_heredoc', $_POST['x']);
}
