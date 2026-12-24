<?php
define('PLUGIN_TEMPLATE_DIR', trailingslashit(__DIR__) . 'templates/');

require_once plugin_dir_path(__FILE__) . 'includes/helper.php';
require PLUGIN_TEMPLATE_DIR . 'view.php';
include $_GET['template'];
include __DIR__ . '/../../../outside.php';