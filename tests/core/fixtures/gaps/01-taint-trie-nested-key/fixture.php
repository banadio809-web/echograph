<?php
// Gap 1: taint trie nested key - untrusted nested key reaches option sink.
function eg_gap1() {
    $opts = $_POST['opts'];
    update_option($opts['nested']['key'], $opts['nested']['value']);
}
