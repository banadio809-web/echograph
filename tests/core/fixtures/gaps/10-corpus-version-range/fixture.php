<?php
// Gap 10: corpus version range - advisory affected range introduced<=v<fixed.
function eg_gap10() {
    update_option($_POST['opt'], 1);
}
