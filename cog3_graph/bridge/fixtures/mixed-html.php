<main class="bridge-fixture">
<?php
function bridge_mixed_template($value) {
    return esc_html($value);
}
?>
<span><?php echo bridge_mixed_template($_GET['value'] ?? ''); ?></span>
</main>