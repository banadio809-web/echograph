<?php
function bridge_recursive_source($depth) {
    if ($depth <= 0) {
        return null;
    }
    return bridge_recursive_source($depth - 1);
}