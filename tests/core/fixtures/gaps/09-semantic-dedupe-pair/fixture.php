<?php
// Gap 9: semantic dedupe pair - same class/sink under alias spellings.
function eg_gap9_a() { $wpdb->get_results("SELECT * FROM t WHERE x = '" . $_GET['q'] . "'"); }
function eg_gap9_b() { $wpdb->query("SELECT * FROM t WHERE x = '" . $_GET['q'] . "'"); }
