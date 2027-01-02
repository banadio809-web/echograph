<?php
/**
 * Plugin Name: EchoGraph Agent Loader
 * Description: Loads the EchoGraph instrumentation agent in the sandbox.
 * Sandbox only. Never install on a production or public site.
 */
$eg_agent_path = getenv('EG_AGENT_PATH')
    ?: __DIR__ . '/echograph/agent.php';
if (is_readable($eg_agent_path)) {
    require_once $eg_agent_path;
    eg_agent_start();
    add_action('plugins_loaded', 'eg_agent_register_wp_hooks', -1000);
}
