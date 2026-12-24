<?php
function bridge_runtime_looking_source() {
    while (true) {
        echo file_get_contents('php://input');
    }
}