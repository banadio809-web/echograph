<?php
/**
 * Plugin Name: wp-audit-harness Lab Observation Tracer
 * Description: Records bounded, non-secret WordPress registration and guard observations in the disposable lab only.
 */

declare(strict_types=1);

if (!defined('ABSPATH') || !defined('WP_AUDIT_TRACE_OUTPUT')) {
    return;
}

final class WpAuditLabTracer {
    private const MAX_EVENTS = 2000;

    /** @var array<string, mixed> */
    private static array $trace = [
        'schema_version' => '1.0.0',
        'ajax_actions' => [],
        'rest_routes' => [],
        'shortcodes' => [],
        'cap_checks' => [],
        'option_writes' => [],
        'blocked_outbound_http_count' => 0,
        'truncated' => false,
    ];

    public static function boot(): void {
        add_filter('pre_http_request', static function ($preempt, $args, $url) {
            self::$trace['blocked_outbound_http_count']++;
            return new WP_Error('wp_audit_lab_network_disabled', 'The runtime lab blocks outbound HTTP.');
        }, 1, 3);

        add_action('wp_loaded', [self::class, 'snapshotHooks'], PHP_INT_MAX);
        add_action('rest_api_init', [self::class, 'snapshotRestRoutes'], PHP_INT_MAX);

        add_filter('user_has_cap', static function (array $allcaps, array $caps, array $args): array {
            self::append('cap_checks', [
                'requested_caps' => array_values(array_filter($caps, 'is_string')),
                'trace' => self::compactTrace(),
            ]);
            return $allcaps;
        }, 10, 3);

        add_action('updated_option', static function (string $option): void {
            self::append('option_writes', ['option' => substr($option, 0, 200)]);
        }, 10, 1);
        add_action('added_option', static function (string $option): void {
            self::append('option_writes', ['option' => substr($option, 0, 200)]);
        }, 10, 1);
        add_action('deleted_option', static function (string $option): void {
            self::append('option_writes', ['option' => substr($option, 0, 200), 'operation' => 'delete']);
        }, 10, 1);

        register_shutdown_function([self::class, 'flushTrace']);
    }

    public static function snapshotHooks(): void {
        global $wp_filter, $shortcode_tags;

        foreach ($wp_filter as $hookName => $hookObject) {
            if (!is_string($hookName)
                || (!str_starts_with($hookName, 'wp_ajax_') && !str_starts_with($hookName, 'admin_post_'))
                || !is_object($hookObject)
                || !isset($hookObject->callbacks)
            ) {
                continue;
            }
            foreach ($hookObject->callbacks as $priority => $callbacks) {
                foreach ($callbacks as $callback) {
                    if (count(self::$trace['ajax_actions']) >= self::MAX_EVENTS) {
                        self::$trace['truncated'] = true;
                        return;
                    }
                    self::$trace['ajax_actions'][] = [
                        'hook' => substr($hookName, 0, 200),
                        'priority' => (int)$priority,
                        'callable' => self::describeCallable($callback['function'] ?? null),
                        'unauthenticated' => str_contains($hookName, '_nopriv_'),
                    ];
                }
            }
        }

        if (is_array($shortcode_tags)) {
            foreach (array_keys($shortcode_tags) as $tag) {
                if (count(self::$trace['shortcodes']) >= self::MAX_EVENTS) {
                    self::$trace['truncated'] = true;
                    break;
                }
                if (is_string($tag)) {
                    self::$trace['shortcodes'][] = substr($tag, 0, 200);
                }
            }
        }
    }

    public static function snapshotRestRoutes(): void {
        if (!function_exists('rest_get_server')) {
            return;
        }
        $server = rest_get_server();
        foreach ($server->get_routes() as $route => $endpoints) {
            foreach ($endpoints as $endpoint) {
                if (count(self::$trace['rest_routes']) >= self::MAX_EVENTS) {
                    self::$trace['truncated'] = true;
                    return;
                }
                self::$trace['rest_routes'][] = [
                    'route' => is_string($route) ? substr($route, 0, 300) : 'unknown',
                    'methods' => array_values(array_filter(array_keys($endpoint['methods'] ?? []), 'is_string')),
                    'permission_callback' => self::describeCallable($endpoint['permission_callback'] ?? null),
                    'callback' => self::describeCallable($endpoint['callback'] ?? null),
                ];
            }
        }
    }

    private static function append(string $key, array $event): void {
        if (count(self::$trace[$key]) >= self::MAX_EVENTS) {
            self::$trace['truncated'] = true;
            return;
        }
        self::$trace[$key][] = $event;
    }

    private static function describeCallable(mixed $callable): string {
        if (is_string($callable)) {
            return substr($callable, 0, 300);
        }
        if (is_array($callable) && count($callable) === 2) {
            $class = is_object($callable[0]) ? get_class($callable[0]) : (string)$callable[0];
            return substr($class . '::' . (string)$callable[1], 0, 300);
        }
        if ($callable instanceof Closure) {
            $reflection = new ReflectionFunction($callable);
            return sprintf('Closure@%s:%d', basename($reflection->getFileName() ?: ''), $reflection->getStartLine());
        }
        return 'unknown';
    }

    /** @return list<string> */
    private static function compactTrace(): array {
        $frames = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 8);
        return array_map(
            static fn(array $frame): string => basename($frame['file'] ?? 'internal') . ':' . (int)($frame['line'] ?? 0),
            array_slice($frames, 2, 5)
        );
    }

    public static function flushTrace(): void {
        $path = WP_AUDIT_TRACE_OUTPUT;
        if (!is_string($path) || $path === '' || strlen($path) > 1024) {
            return;
        }
        $json = json_encode(self::$trace, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        if (!is_string($json) || strlen($json) > 1048576) {
            return;
        }
        file_put_contents($path, $json, LOCK_EX);
    }
}

WpAuditLabTracer::boot();