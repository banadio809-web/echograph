<?php
// Gap 6: boolean variable guard narrowing proves capability dominates sink.
function eg_gap6() {
    $ok = current_user_can('manage_options');
    if ($ok) {
        update_option('eg_gap6', 1);
    }
}
