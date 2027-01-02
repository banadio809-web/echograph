<?php
/**
 * EchoGraph instrumentation agent (EG-203 to EG-208).
 *
 * Two load paths:
 * 1. mu-plugin loader (preferred in WordPress): defines functions,
 *    starts, and registers WordPress hooks on plugins_loaded.
 * 2. auto_prepend_file with EG_AGENT_AUTOSTART=1: starts at once,
 *    for internal-function sinks outside WordPress bootstrap.
 *
 * Configuration is environment only: EG_MANIFEST, EG_EVENTS,
 * EG_EXECUTION_ID, EG_STEP, EG_ACTOR, EG_PLUGIN_PATH,
 * EG_DIE_HANDLER_MODE (exit|record, default exit).
 *
 * S9 folds: patch_uopz_exit.py (uopz_allow_exit + Dockerfile
 * uopz.exit=1), patch_dispatch_priority.py (dispatch observer at
 * -PHP_INT_MAX, see eg_agent_register_wp_hooks), patch_die_handler.py
 * (eg_agent_die_handler + EG_DIE_HANDLER_MODE, PHASE7_FIX1 evidence
 * folded here), patch_state_replay.py (already landed in
 * wp_audit_harness/echograph/__main__.py --state wiring).
 *
 * The agent never alters arguments, return values, or control
 * flow. Every hook is wrapped; agent failure emits agent_degraded
 * and execution continues uninstrumented rather than silently
 * changing plugin behavior. Cookies and authorization headers
 * are never read or emitted.
 */

if (!isset($GLOBALS['eg_agent'])) {
    $GLOBALS['eg_agent'] = array(
        'started' => false,
        'seq' => 0,
        'manifest' => null,
        'events_path' => getenv('EG_EVENTS') ?: '',
        'execution_id' => getenv('EG_EXECUTION_ID') ?: 'exe_unknown',
        'step' => (int) (getenv('EG_STEP') ?: 1),
        'actor' => getenv('EG_ACTOR') ?: 'anonymous',
        'max_events' => 5000,
        'max_arg_bytes' => 8192,
        'cap_reported' => false,
        'echo_buffer' => null,
    );
}

function eg_agent_redact($value) {
    $secret = array('authorization', 'cookie', 'set-cookie', 'password',
        'passwd', 'secret', 'api_key', 'apikey', '_wpnonce', 'nonce_value');
    if (is_array($value)) {
        $out = array();
        foreach ($value as $k => $v) {
            $out[$k] = in_array(strtolower((string) $k), $secret, true)
                ? '[redacted]' : eg_agent_redact($v);
        }
        return $out;
    }
    if (is_string($value)) {
        $value = preg_replace(
            '/(?im)^(authorization|cookie|set-cookie)(\s*:\s*).+$/',
            '$1$2[redacted]', $value);
        return preg_replace(
            '/(?i)(authorization|cookie|password|passwd|secret|api[_-]?key)(\s*[:=]\s*)(?:bearer\s+)?(\S+)/',
            '$1$2[redacted]', $value);
    }
    return $value;
}

function eg_agent_arg_summary($index, $value, $tokens) {
    $max = $GLOBALS['eg_agent']['max_arg_bytes'];
    if (is_array($value) || is_object($value)) {
        $text = json_encode(eg_agent_redact((array) $value));
        $type = is_array($value) ? 'array' : 'object';
    } elseif ($value === null) {
        $text = ''; $type = 'null';
    } elseif (is_bool($value)) {
        $text = $value ? 'true' : 'false'; $type = 'boolean';
    } elseif (is_int($value) || is_float($value)) {
        $text = (string) $value; $type = 'number';
    } else {
        $text = eg_agent_redact((string) $value); $type = 'string';
    }
    if ($text === false) { $text = ''; }
    $bytes = strlen($text);
    $preview = $text;
    $truncated = false;
    if ($bytes > $max) {
        $preview = substr($text, 0, $max)
            . '[truncated ' . ($bytes - $max) . ' bytes]';
        $truncated = true;
    }
    $matches = array();
    foreach ($tokens as $token) {
        $offset = 0;
        while ($token !== '' && ($pos = strpos($text, $token, $offset)) !== false) {
            $matches[] = array('token' => $token,
                'range' => array($pos, $pos + strlen($token)));
            $offset = $pos + strlen($token);
        }
    }
    return array('index' => $index, 'type' => $type, 'bytes' => $bytes,
        'sha256' => hash('sha256', $text), 'preview' => $preview,
        'truncated' => $truncated, 'echo_matches' => $matches);
}

function eg_agent_emit($kind, $target = null, $args = null, $extra = array()) {
    $agent = &$GLOBALS['eg_agent'];
    if ($agent['events_path'] === '') { return; }
    if ($agent['seq'] >= $agent['max_events']) {
        if ($agent['cap_reported']) { return; }
        $agent['cap_reported'] = true;
        $kind = 'error'; $target = 'event_cap';
        $extra = array('code' => 'event_cap_reached',
            'max_events' => $agent['max_events']);
        $args = null;
    }
    $agent['seq']++;
    $manifest = $agent['manifest'];
    $event = array(
        'event_id' => 'evt_' . $agent['execution_id'] . '_' . $agent['seq'],
        'execution_id' => $agent['execution_id'],
        'step' => $agent['step'],
        'seq' => $agent['seq'],
        'kind' => $kind,
        'actor' => $agent['actor'],
        'guard_mode' => ($manifest && isset($manifest['guard_mode']))
            ? $manifest['guard_mode'] : 'enforced',
    );
    if ($target !== null) { $event['target'] = $target; }
    if ($args !== null) {
        $tokens = array();
        if ($manifest && isset($manifest['echo_tokens'])) {
            foreach ((array) $manifest['echo_tokens'] as $entry) {
                if (is_string($entry)) {
                    $tokens[] = $entry;
                } elseif (is_array($entry) && isset($entry['token'])) {
                    $tokens[] = (string) $entry['token'];
                }
            }
        }
        $event['args'] = array();
        foreach (array_values($args) as $i => $arg) {
            $event['args'][] = eg_agent_arg_summary($i, $arg, $tokens);
        }
    }
    foreach ($extra as $k => $v) { $event[$k] = eg_agent_redact($v); }
    $line = json_encode($event);
    if ($line !== false) {
        file_put_contents($agent['events_path'], $line . "\n",
            FILE_APPEND | LOCK_EX);
    }
}

function eg_agent_degraded($reason) {
    eg_agent_emit('agent_degraded', null, null, array('reason' => $reason));
}

function eg_agent_caller_site() {
    $trace = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 12);
    foreach ($trace as $frame) {
        if (isset($frame['file'])
            && strpos($frame['file'], 'echograph') === false
            && basename($frame['file']) !== 'agent.php') {
            return array('file' => $frame['file'],
                'line' => isset($frame['line']) ? $frame['line'] : 0);
        }
    }
    return array('file' => 'unknown', 'line' => 0);
}

function eg_agent_stack() {
    $trace = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 12);
    $stack = array();
    foreach ($trace as $frame) {
        if (isset($frame['function'])
            && strpos($frame['function'], 'eg_agent') !== 0) {
            $stack[] = isset($frame['class'])
                ? $frame['class'] . '::' . $frame['function']
                : $frame['function'];
        }
    }
    return array_slice($stack, 0, 8);
}

function eg_agent_register_sink_hooks() {
    $manifest = $GLOBALS['eg_agent']['manifest'];
    if (!$manifest || empty($manifest['sink_hooks'])) { return; }
    $has_uopz = extension_loaded('uopz') && function_exists('uopz_set_hook');
    foreach ($manifest['sink_hooks'] as $hook) {
        $target = isset($hook['target']) ? $hook['target'] : '';
        if ($target === '' || $target === 'echo') { continue; }
        if (!$has_uopz) {
            eg_agent_degraded('uopz_unavailable:' . $target);
            continue;
        }
        $handler = function () use ($target) {
            try {
                eg_agent_emit('sink', $target, func_get_args(), array(
                    'site' => eg_agent_caller_site(),
                    'stack' => eg_agent_stack()));
            } catch (Throwable $e) {
                eg_agent_degraded('sink_hook_error:' . $target . ':'
                    . get_class($e) . ':'
                    . substr($e->getMessage(), 0, 120));
            }
            return null;
        };
        try {
            if (strpos($target, '::') !== false) {
                list($class, $method) = explode('::', $target, 2);
                uopz_set_hook($class, $method, $handler);
            } else {
                uopz_set_hook($target, $handler);
            }
        } catch (Throwable $e) {
            eg_agent_degraded('uopz_hook_failed:' . $target);
        }
    }
}

function eg_agent_storage_match($kind, $key) {
    $manifest = $GLOBALS['eg_agent']['manifest'];
    $observe = ($manifest && isset($manifest['storage_observe']))
        ? $manifest['storage_observe'] : array();
    if (empty($observe)) { return false; }
    foreach ($observe as $container) {
        if ($container === $kind) { return true; }
        if ($container === $kind . ':' . $key) { return true; }
    }
    return false;
}

function eg_agent_echo_excerpt($buffer) {
    // Whole-page buffers exceed the arg preview cap and the
    // token can fall past truncation. Emit a token-centered
    // excerpt when a manifest echo token is present.
    $manifest = $GLOBALS['eg_agent']['manifest'];
    $tokens = ($manifest && isset($manifest['echo_tokens']))
        ? $manifest['echo_tokens'] : array();
    foreach ($tokens as $entry) {
        $token = isset($entry['token']) ? $entry['token'] : '';
        if ($token === '') { continue; }
        $pos = strpos($buffer, $token);
        if ($pos !== false) {
            $start = max(0, $pos - 1000);
            return substr($buffer, $start, 3000);
        }
    }
    return $buffer;
}

function eg_agent_register_wp_hooks() {
    if (!function_exists('add_action')) {
        eg_agent_degraded('wordpress_hooks_unavailable');
        return;
    }
    eg_agent_register_sink_hooks();
    // Die recording (S9): terminating handler under EG_DIE_HANDLER_MODE.
    add_filter('wp_die_handler', 'eg_agent_die_handler', PHP_INT_MAX);
    add_filter('wp_die_ajax_handler', 'eg_agent_die_handler', PHP_INT_MAX);
    $manifest = $GLOBALS['eg_agent']['manifest'];

    add_action('update_option', function ($option, $old, $new) {
        if (eg_agent_storage_match('option', $option)) {
            eg_agent_emit('storage_write', 'option:' . $option,
                array($new), array('container' => 'option:' . $option));
        }
    }, PHP_INT_MAX, 3);
    add_action('added_option', function ($option, $value) {
        if (eg_agent_storage_match('option', $option)) {
            eg_agent_emit('storage_write', 'option:' . $option,
                array($value), array('container' => 'option:' . $option));
        }
    }, PHP_INT_MAX, 2);
    foreach (array('update_user_meta', 'added_user_meta') as $action) {
        add_action($action, function ($meta_id, $object_id, $key, $value) {
            if (eg_agent_storage_match('usermeta', $key)) {
                eg_agent_emit('storage_write', 'usermeta:' . $key,
                    array($value),
                    array('container' => 'usermeta:' . $key,
                        'object_id' => $object_id));
            }
        }, PHP_INT_MAX, 4);
    }
    foreach (array('update_post_meta', 'added_post_meta') as $action) {
        add_action($action, function ($meta_id, $object_id, $key, $value) {
            if (eg_agent_storage_match('postmeta', $key)) {
                eg_agent_emit('storage_write', 'postmeta:' . $key,
                    array($value),
                    array('container' => 'postmeta:' . $key,
                        'object_id' => $object_id));
            }
        }, PHP_INT_MAX, 4);
    }
    $observe = ($manifest && isset($manifest['storage_observe']))
        ? $manifest['storage_observe'] : array();
    foreach ($observe as $container) {
        if (strpos($container, 'option:') === 0) {
            $key = substr($container, 7);
            add_filter('option_' . $key, function ($value) use ($key) {
                eg_agent_emit('storage_read', 'option:' . $key,
                    array($value), array('container' => 'option:' . $key));
                return $value;
            }, PHP_INT_MAX, 1);
        }
    }
    add_filter('get_user_metadata',
        function ($check, $object_id, $key, $single) {
            if ($key && eg_agent_storage_match('usermeta', $key)) {
                eg_agent_emit('storage_read', 'usermeta:' . $key, null,
                    array('container' => 'usermeta:' . $key,
                        'object_id' => $object_id));
            }
            return $check;
        }, PHP_INT_MAX, 4);
    add_filter('get_post_metadata',
        function ($check, $object_id, $key, $single) {
            if ($key && eg_agent_storage_match('postmeta', $key)) {
                eg_agent_emit('storage_read', 'postmeta:' . $key, null,
                    array('container' => 'postmeta:' . $key,
                        'object_id' => $object_id));
            }
            return $check;
        }, PHP_INT_MAX, 4);

    $dispatch = ($manifest && isset($manifest['dispatch_observe']))
        ? $manifest['dispatch_observe'] : array();
    foreach ($dispatch as $hook_name) {
        add_action($hook_name, function () use ($hook_name) {
            $callbacks = array();
            if (isset($GLOBALS['wp_filter'][$hook_name])) {
                foreach ($GLOBALS['wp_filter'][$hook_name]->callbacks
                         as $priority => $registered) {
                    foreach ($registered as $entry) {
                        $cb = $entry['function'];
                        if (is_string($cb)) {
                            $name = $cb;
                        } elseif (is_array($cb)) {
                            $name = (is_object($cb[0])
                                ? get_class($cb[0]) : $cb[0])
                                . '::' . $cb[1];
                        } elseif ($cb instanceof Closure) {
                            $name = 'closure';
                        } else {
                            $name = 'callable';
                        }
                        $callbacks[] = array('priority' => $priority,
                            'callback' => $name);
                    }
                }
            }
            eg_agent_emit('dispatch', $hook_name, null,
                array('callbacks' => $callbacks));
        }, -PHP_INT_MAX, 0);
    }
}

function eg_agent_die_handler($message, $title = '', $args = array()) {
    // EG_DIE_HANDLER_MODE (S9 fold of patch_die_handler.py / PHASE7_FIX1):
    // record the die, then terminate. wp_die() resumes the caller when
    // the handler returns, which bypassed check_ajax_referer /
    // wp_send_json_* guards (403 + saved + trailing 0, state write).
    // 'exit' (default) terminates like the stock handlers; 'record'
    // preserves the old returning behaviour for A/B runs and is
    // recorded in the emit extra so runs stay comparable.
    $mode = getenv('EG_DIE_HANDLER_MODE') ?: 'exit';
    eg_agent_emit('wp_die', null, null, array(
        'message' => is_scalar($message) ? (string) $message : '',
        'die_handler_mode' => $mode,
    ));
    if ($mode !== 'record') { exit; }
}

function eg_agent_start() {
    // uopz.exit defaults to 0: exit/die become no-ops, so guards
    // (check_ajax_referer, wp_send_json_*) fall through. Re-enable.
    // (S9 fold of patch_uopz_exit.py; Dockerfile sets uopz.exit=1.)
    if (function_exists('uopz_allow_exit')) { uopz_allow_exit(true); }
    $agent = &$GLOBALS['eg_agent'];
    if ($agent['started']) { return; }
    $agent['started'] = true;
    $manifest_path = getenv('EG_MANIFEST') ?: '';
    if ($manifest_path === '' || !is_readable($manifest_path)) {
        eg_agent_degraded('manifest_unreadable');
        return;
    }
    $decoded = json_decode(file_get_contents($manifest_path), true);
    if (!is_array($decoded)
        || empty($decoded['manifest_id'])
        || empty($decoded['hypothesis_id'])
        || empty($decoded['profile'])
        || !isset($decoded['sink_hooks'])
        || !is_array($decoded['sink_hooks'])) {
        eg_agent_degraded('manifest_invalid');
        return;
    }
    $agent['manifest'] = $decoded;
    if (isset($decoded['event_caps']['max_events'])) {
        $agent['max_events'] = (int) $decoded['event_caps']['max_events'];
    }
    if (isset($decoded['event_caps']['max_arg_bytes'])) {
        $agent['max_arg_bytes'] = (int) $decoded['event_caps']['max_arg_bytes'];
    } elseif (isset($decoded['event_caps']['max_value_bytes'])) {
        $agent['max_arg_bytes'] = (int) $decoded['event_caps']['max_value_bytes'];
    }

    $method = isset($_SERVER['REQUEST_METHOD'])
        ? $_SERVER['REQUEST_METHOD'] : 'CLI';
    $uri = isset($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '';
    $path = $uri !== '' ? parse_url($uri, PHP_URL_PATH) : '';
    eg_agent_emit('request_start', null, null,
        array('method' => $method, 'path' => $path,
            'manifest_id' => $decoded['manifest_id'],
            'hypothesis_id' => $decoded['hypothesis_id']));

    $wants_echo = false;
    foreach ($decoded['sink_hooks'] as $hook) {
        if (isset($hook['target']) && $hook['target'] === 'echo') {
            $wants_echo = true;
        }
    }
    if ($wants_echo) {
        ob_start(function ($buffer) {
            $GLOBALS['eg_agent']['echo_buffer'] = $buffer;
            return $buffer;
        });
    }
    if (extension_loaded('pcov') && function_exists('pcov\\start')) {
        try { \pcov\start(); } catch (Throwable $e) {
            eg_agent_degraded('pcov_start_failed');
        }
    }
    register_shutdown_function(function () {
        $error = error_get_last();
        if ($error && in_array($error['type'],
                array(E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR),
                true)) {
            eg_agent_emit('error', 'fatal', null, array(
                'message' => $error['message'],
                'site' => array('file' => $error['file'],
                    'line' => $error['line'])));
        }
        $buffer = $GLOBALS['eg_agent']['echo_buffer'];
        if ($buffer !== null) {
            eg_agent_emit('sink', 'echo',
                array(eg_agent_echo_excerpt($buffer)), array(
                'site' => array('file' => 'output_buffer',
                    'line' => 0)));
        }
        if (extension_loaded('pcov') && function_exists('pcov\\collect')) {
            try {
                $coverage = \pcov\collect();
                $manifest = $GLOBALS['eg_agent']['manifest'];
                $scopes = array();
                $env_scope = getenv('EG_PLUGIN_PATH') ?: '';
                if ($env_scope !== '') { $scopes[] = $env_scope; }
                if ($manifest && isset($manifest['coverage']['scope'])) {
                    foreach ((array) $manifest['coverage']['scope'] as $s) {
                        $scopes[] = $s;
                    }
                }
                if ($manifest && !empty($manifest['plugin_slug'])) {
                    $scopes[] = 'wp-content/plugins/'
                        . $manifest['plugin_slug'] . '/';
                }
                if (empty($scopes)) {
                    eg_agent_degraded('coverage_scope_missing');
                }
                $lines = array();
                foreach ((array) $coverage as $file => $file_lines) {
                    $in_scope = false;
                    foreach ($scopes as $scope) {
                        if (strpos($file, $scope) !== false) {
                            $in_scope = true; break;
                        }
                    }
                    if ($in_scope) {
                        $executed = array();
                        foreach ((array) $file_lines as $line => $hit) {
                            if ($hit > 0) { $executed[] = $line; }
                        }
                        if (!empty($executed)) {
                            sort($executed);
                            $lines[$file] = $executed;
                        }
                    }
                }
                eg_agent_emit('coverage', null, null, array(
                    'driver' => 'pcov', 'files' => $lines));
                if (function_exists('pcov\\stop')) { \pcov\stop(); }
            } catch (Throwable $e) {
                eg_agent_degraded('pcov_collect_failed');
            }
        }
        eg_agent_emit('request_end');
    });
}

if (getenv('EG_AGENT_AUTOSTART') === '1') {
    eg_agent_start();
    eg_agent_register_sink_hooks();
}
