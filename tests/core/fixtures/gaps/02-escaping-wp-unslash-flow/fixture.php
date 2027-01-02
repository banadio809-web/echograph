<?php
// Gap 2: wp_unslash preserves taint into output (escaping state).
function eg_gap2() {
    $bio = wp_unslash($_POST['bio']);
    echo $bio;
}
