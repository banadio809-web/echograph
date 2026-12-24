<?php
add_action('init', 'bridge_cycle_a');

function bridge_cycle_a() {
    return bridge_cycle_b();
}

function bridge_cycle_b() {
    return bridge_cycle_a();
}