<?php
// Gap 4: dynamic callable assignment resolved by name.
function eg_gap4() {
    $fn = 'update_option';
    $fn($_POST['opt'], $_POST['val']);
}
