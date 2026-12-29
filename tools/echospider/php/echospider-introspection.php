<?php
/**
 * Plugin Name: EchoSpider Introspection Agent (local lab only)
 * Description: Exposes registered WordPress surface for EchoSpider. Never install on production.
 */

defined('ABSPATH') || exit;

add_action('rest_api_init', function () {
    register_rest_route('echospider/v1', '/introspect', [
        'methods' => 'GET',
        'callback' => 'echospider_introspect',
        'permission_callback' => '__return_true',
    ]);
});

function echospider_introspect($request) {
    global $wp_filter, $shortcode_tags, $wp_roles;

    $ajax = [];
    $ajax_nopriv = [];
    foreach (array_keys($wp_filter) as $hook) {
        if (strpos($hook, 'wp_ajax_nopriv_') === 0) {
            $ajax_nopriv[] = substr($hook, strlen('wp_ajax_nopriv_'));
        } elseif (strpos($hook, 'wp_ajax_') === 0) {
            $ajax[] = substr($hook, strlen('wp_ajax_'));
        }
    }

    $rest = [];
    $server = rest_get_server();
    foreach ($server->get_routes() as $route => $handlers) {
        $methods = [];
        foreach ($handlers as $handler) {
            foreach ((array) ($handler['methods'] ?? []) as $method => $enabled) {
                if ($enabled) {
                    $methods[] = $method;
                }
            }
        }
        $rest[] = [
            'route' => $route,
            'methods' => array_values(array_unique($methods)),
        ];
    }

    $shortcodes = array_keys($shortcode_tags);
    $blocks = [];
    if (class_exists('WP_Block_Type_Registry')) {
        $registry = WP_Block_Type_Registry::get_instance();
        if (method_exists($registry, 'get_all_registered')) {
            $blocks = array_keys($registry->get_all_registered());
        }
    }

    $cron = [];
    $cron_array = _get_cron_array();
    if (is_array($cron_array)) {
        foreach ($cron_array as $timestamp => $hooks) {
            if (!is_numeric($timestamp)) {
                continue;
            }
            foreach ($hooks as $hook => $events) {
                if (!is_array($events)) {
                    continue;
                }
                foreach ($events as $event) {
                    if (!empty($event['schedule'])) {
                        $cron[] = ['hook' => $hook, 'schedule' => $event['schedule'], 'args' => $event['args'] ?? []];
                    }
                }
            }
        }
    }

    $roles = [];
    if ($wp_roles instanceof WP_Roles) {
        foreach (array_keys($wp_roles->roles) as $role_name) {
            $role = get_role($role_name);
            if ($role) {
                $roles[$role_name] = array_keys(array_filter($role->capabilities));
            }
        }
    }

    $scripts = [];
    $wp_scripts = wp_scripts();
    foreach ($wp_scripts->registered as $handle => $script) {
        $localized = $wp_scripts->get_data($handle, 'data');
        if ($localized) {
            $scripts[] = ['handle' => $handle, 'localized' => $localized];
        }
    }

    return [
        'agent' => 'echospider',
        'version' => '1.0.0',
        'site_url' => get_site_url(),
        'ajax_priv' => array_values(array_unique($ajax)),
        'ajax_nopriv' => array_values(array_unique($ajax_nopriv)),
        'rest_routes' => $rest,
        'shortcodes' => $shortcodes,
        'blocks' => $blocks,
        'cron' => $cron,
        'roles' => $roles,
        'localized_scripts' => $scripts,
        'active_plugins' => (array) get_option('active_plugins', []),
        'active_theme' => wp_get_theme()->get_stylesheet(),
    ];
}
