<?php
// Gap 3: template attribute double-escape (redundant esc_attr nesting).
function eg_gap3($label) {
    echo '<input value="' . esc_attr(esc_attr($label)) . '">';
}
