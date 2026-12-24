<?php
declare(strict_types=1);

use PhpParser\ErrorHandler\Collecting;
use PhpParser\Node;
use PhpParser\NodeFinder;
use PhpParser\ParserFactory;
use PhpParser\PrettyPrinter\Standard;
use WpAuditor\Slicing\BackwardSlicer;

const WORKER_VERSION = '0.1.0';
const CONTRACT_VERSION = '1.0.0';
const MAX_REQUEST_BYTES = 1048576;
const MAX_FILES = 2000;
const MAX_FILE_BYTES = 524288;
const MAX_TOTAL_BYTES = 33554432;
const MAX_FINDINGS = 1000;
const MAX_HOOKS = 2000;

$autoload = __DIR__ . '/vendor/autoload.php';
if (!is_file($autoload)) {
    fwrite(STDERR, "Optional PHP worker dependencies are not installed.\n");
    exit(2);
}
require $autoload;

function nodeChildren(Node $node): iterable {
    foreach ($node->getSubNodeNames() as $name) {
        $value = $node->{$name};
        if ($value instanceof Node) {
            yield $value;
        } elseif (is_array($value)) {
            foreach ($value as $item) {
                if ($item instanceof Node) {
                    yield $item;
                }
            }
        }
    }
}

function nodeText(Node $node, Standard $printer): string {
    try {
        return $node instanceof Node\Expr ? $printer->prettyPrintExpr($node) : $printer->prettyPrint([$node]);
    } catch (Throwable) {
        return get_class($node);
    }
}

function scopeAt(array $ranges, int $line): ?array {
    $matches = array_values(array_filter(
        $ranges,
        static fn(array $range): bool => $range['start'] <= $line && $line <= $range['end']
    ));
    if ($matches === []) {
        return null;
    }
    usort($matches, static fn(array $a, array $b): int => ($a['end'] - $a['start']) <=> ($b['end'] - $b['start']));
    return $matches[0];
}

function qualifiedName(string $name, string $namespace): string {
    if ($name === '' || str_starts_with($name, '\\')) {
        return ltrim($name, '\\');
    }
    return $namespace === '' ? $name : $namespace . '\\' . $name;
}

function literalString(?Node $node, array $constants, string $namespace, ?string $className, string $file): ?string {
    if ($node instanceof Node\Scalar\String_) {
        return $node->value;
    }
    if ($node instanceof Node\Scalar\MagicConst\File) {
        return $file;
    }
    if ($node instanceof Node\Scalar\MagicConst\Dir) {
        return dirname($file);
    }
    if ($node instanceof Node\Expr\BinaryOp\Concat) {
        $left = literalString($node->left, $constants, $namespace, $className, $file);
        $right = literalString($node->right, $constants, $namespace, $className, $file);
        return $left !== null && $right !== null ? $left . $right : null;
    }
    if ($node instanceof Node\Expr\ClassConstFetch && $node->class instanceof Node\Name && $node->name instanceof Node\Identifier) {
        $name = strtolower($node->name->toString());
        if ($name === 'class') {
            $rawClass = $node->class->toString();
            if (in_array(strtolower($rawClass), ['self', 'static'], true)) {
                return $className;
            }
            return qualifiedName($rawClass, $namespace);
        }
        $rawClass = $node->class->toString();
        $owner = in_array(strtolower($rawClass), ['self', 'static'], true)
            ? $className
            : qualifiedName($rawClass, $namespace);
        return $owner !== null ? ($constants[strtolower($owner . '::' . $name)] ?? null) : null;
    }
    if ($node instanceof Node\Expr\ConstFetch && $node->name instanceof Node\Name) {
        $raw = $node->name->toString();
        return $constants[strtolower(qualifiedName($raw, $namespace))] ?? $constants[strtolower($raw)] ?? null;
    }
    if ($node instanceof Node\Scalar\Encapsed) {
        $result = '';
        foreach ($node->parts as $part) {
            if (!$part instanceof Node\Scalar\EncapsedStringPart) {
                return null;
            }
            $result .= $part->value;
        }
        return $result;
    }
    return null;
}

function callName(Node\Expr $expr): string {
    if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name) {
        return strtolower($expr->name->toString());
    }
    if (($expr instanceof Node\Expr\MethodCall || $expr instanceof Node\Expr\StaticCall)
        && $expr->name instanceof Node\Identifier) {
        return strtolower($expr->name->toString());
    }
    return '';
}

function callArguments(Node\Expr $expr): array {
    return property_exists($expr, 'args') ? $expr->args : [];
}

function callableName(?Node\Expr $expr, string $namespace, ?string $className, array $constants, string $file, Standard $printer): ?string {
    if ($expr instanceof Node\Scalar\String_) {
        return str_contains($expr->value, '::')
            ? ltrim($expr->value, '\\')
            : qualifiedName($expr->value, $namespace);
    }
    if ($expr instanceof Node\Expr\Array_ && count($expr->items) >= 2) {
        $ownerExpr = $expr->items[0]?->value ?? null;
        $methodExpr = $expr->items[1]?->value ?? null;
        if (!$methodExpr instanceof Node\Scalar\String_) {
            return null;
        }
        if ($ownerExpr instanceof Node\Expr\Variable && $ownerExpr->name === 'this') {
            return $className !== null ? $className . '::' . $methodExpr->value : null;
        }
        if ($ownerExpr instanceof Node\Scalar\String_) {
            return qualifiedName($ownerExpr->value, $namespace) . '::' . $methodExpr->value;
        }
        if ($ownerExpr instanceof Node\Expr\ClassConstFetch) {
            $resolved = literalString($ownerExpr, $constants, $namespace, $className, $file);
            return $resolved !== null ? $resolved . '::' . $methodExpr->value : null;
        }
    }
    if ($expr instanceof Node\Expr\Closure || $expr instanceof Node\Expr\ArrowFunction) {
        return ($className ?? '<file>') . '::closure@' . $expr->getStartLine();
    }
    if ($expr instanceof Node\Expr\ClassConstFetch) {
        $resolved = literalString($expr, $constants, $namespace, $className, $file);
        return $resolved;
    }
    return null;
}

function privilegeForHook(string $kind, string $hook, ?string $permission): string {
    if (str_starts_with($hook, 'wp_ajax_nopriv_') || str_starts_with($hook, 'admin_post_nopriv_')) {
        return 'unauthenticated';
    }
    if (str_starts_with($hook, 'wp_ajax_') || str_starts_with($hook, 'admin_post_') || $hook === 'admin_init') {
        return 'authenticated_low';
    }
    if ($kind === 'rest_route') {
        return $permission === '__return_true' ? 'unauthenticated' : 'permission_callback_unverified';
    }
    if ($kind === 'shortcode') {
        return 'public_content_or_author';
    }
    if ($hook === 'template_redirect' || $hook === 'wp_loaded' || $hook === 'init') {
        return 'public_hook_role_unverified';
    }
    if (str_starts_with($hook, 'load-')) {
        return 'admin_screen_unverified';
    }
    return 'unknown';
}

function sourceState(Node $node, string $file, array $sourceLines, Standard $printer): array {
    $snippet = nodeText($node, $printer);
    return [
        'labels' => ['sql_value', 'sql_identifier', 'xss_html', 'xss_attribute', 'xss_uri', 'xss_js', 'path', 'object', 'ssrf', 'option_key', 'redirect', 'command'],
        'sources' => [[
            'file' => $file,
            'line' => $node->getStartLine(),
            'snippet' => substr($snippet, 0, 500),
            'source_line' => $sourceLines[$node->getStartLine() - 1] ?? '',
        ]],
        'transforms' => [],
    ];
}

function mergeStates(array ...$states): array {
    $merged = ['labels' => [], 'sources' => [], 'transforms' => []];
    foreach ($states as $state) {
        foreach (['labels', 'sources', 'transforms'] as $key) {
            foreach ($state[$key] ?? [] as $value) {
                $merged[$key][is_array($value) ? json_encode($value) : (string)$value] = $value;
            }
        }
    }
    return [
        'labels' => array_values($merged['labels']),
        'sources' => array_values($merged['sources']),
        'transforms' => array_values($merged['transforms']),
    ];
}

function variableKey(Node\Expr $expr, Standard $printer): ?string {
    if ($expr instanceof Node\Expr\Variable && is_string($expr->name)) {
        return '$' . $expr->name;
    }
    if ($expr instanceof Node\Expr\ArrayDimFetch) {
        $base = variableKey($expr->var, $printer);
        if ($base === null) {
            return null;
        }
        if ($expr->dim instanceof Node\Scalar\String_) {
            return $base . "['" . $expr->dim->value . "']";
        }
        if ($expr->dim instanceof Node\Scalar\LNumber) {
            return $base . '[' . $expr->dim->value . ']';
        }
        return $base . '[*]';
    }
    return null;
}

function taintOf(Node\Expr $expr, array $env, string $file, array $sourceLines, array $attackerWritableKeys, Standard $printer): array {
    if ($expr instanceof Node\Expr\Variable && is_string($expr->name)) {
        if (in_array($expr->name, ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES', '_SERVER'], true)) {
            return sourceState($expr, $file, $sourceLines, $printer);
        }
        return $env['$' . $expr->name] ?? ['labels' => [], 'sources' => [], 'transforms' => []];
    }
    if ($expr instanceof Node\Expr\ArrayDimFetch) {
        if ($expr->var instanceof Node\Expr\Variable && is_string($expr->var->name)
            && in_array($expr->var->name, ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES', '_SERVER'], true)) {
            return sourceState($expr, $file, $sourceLines, $printer);
        }
        $key = variableKey($expr, $printer);
        if ($key !== null && array_key_exists($key, $env)) {
            return $env[$key];
        }
        return taintOf($expr->var, $env, $file, $sourceLines, $attackerWritableKeys, $printer);
    }
    if ($expr instanceof Node\Expr\Cast\Int_ || $expr instanceof Node\Expr\Cast\Double_ || $expr instanceof Node\Expr\Cast\Bool_) {
        $input = taintOf($expr->expr, $env, $file, $sourceLines, $attackerWritableKeys, $printer);
        $input['labels'] = [];
        $input['transforms'][] = 'primitive_cast_clears_injection_taint';
        return $input;
    }
    if ($expr instanceof Node\Expr\FuncCall) {
        $name = callName($expr);
        $args = callArguments($expr);
        $argStates = [];
        foreach ($args as $arg) {
            $argStates[] = taintOf($arg->value, $env, $file, $sourceLines, $attackerWritableKeys, $printer);
        }
        if (in_array($name, ['absint', 'intval', 'floatval'], true)) {
            $state = mergeStates(...$argStates);
            $state['labels'] = [];
            $state['transforms'][] = $name . '_primitive_result';
            return $state;
        }
        if (in_array($name, ['esc_html', '_e'], true) && isset($argStates[0])) {
            $argStates[0]['labels'] = array_values(array_diff($argStates[0]['labels'], ['xss_html']));
            $argStates[0]['transforms'][] = $name . '_html_text_only';
            return $argStates[0];
        }
        if ($name === 'esc_attr' && isset($argStates[0])) {
            $argStates[0]['labels'] = array_values(array_diff($argStates[0]['labels'], ['xss_attribute']));
            $argStates[0]['transforms'][] = 'esc_attr_attribute_context_only';
            return $argStates[0];
        }
        if ($name === 'esc_url' && isset($argStates[0])) {
            $argStates[0]['labels'] = array_values(array_diff($argStates[0]['labels'], ['xss_uri']));
            $argStates[0]['transforms'][] = 'esc_url_uri_context_only';
            return $argStates[0];
        }
        if ($name === 'wp_json_encode' && isset($argStates[0])) {
            $flags = isset($args[1]) && $args[1]->value instanceof Node\Scalar\LNumber
                ? (int)$args[1]->value->value
                : 0;
            $argStates[0]['transforms'][] = 'wp_json_encode_flags_' . $flags;
            if (($flags & JSON_HEX_TAG) !== 0) {
                $argStates[0]['labels'] = array_values(array_diff($argStates[0]['labels'], ['xss_js']));
            }
            return $argStates[0];
        }
        if ($name === 'file_get_contents' && isset($args[0]) && $args[0]->value instanceof Node\Scalar\String_
            && strtolower($args[0]->value->value) === 'php://input') {
            return sourceState($expr, $file, $sourceLines, $printer);
        }
        if (in_array($name, ['get_option', 'get_site_option', 'get_post_meta', 'get_user_meta', 'get_term_meta', 'get_transient'], true)) {
            $isMeta = in_array($name, ['get_post_meta', 'get_user_meta', 'get_term_meta'], true);
            $keyIndex = $isMeta ? 1 : 0;
            if (!isset($args[$keyIndex])) {
                return mergeStates(...$argStates);
            }
            $keyPrefix = $isMeta ? 'meta:' : ($name === 'get_transient' ? 'transient:' : 'option:');
            $key = $args[$keyIndex]->value instanceof Node\Scalar\String_
                ? $keyPrefix . $args[$keyIndex]->value->value
                : $keyPrefix . '*';
            if (isset($attackerWritableKeys[$key]) || isset($attackerWritableKeys['option:*'])) {
                $state = sourceState($expr, $file, $sourceLines, $printer);
                $state['sources'][0]['snippet'] = 'attacker-writable stored option: ' . $key;
                return $state;
            }
        }
        if (in_array($name, ['unserialize', 'maybe_unserialize'], true) && isset($argStates[0])) {
            $options = $args[1]->value ?? null;
            if ($options instanceof Node\Expr\Array_) {
                foreach ($options->items as $item) {
                    if ($item?->key instanceof Node\Scalar\String_
                        && strtolower($item->key->value) === 'allowed_classes'
                        && $item->value instanceof Node\Expr\ConstFetch
                        && strtolower($item->value->name->toString()) === 'false') {
                        $argStates[0]['labels'] = array_values(array_diff($argStates[0]['labels'], ['object']));
                        $argStates[0]['transforms'][] = 'unserialize_allowed_classes_false';
                    }
                }
            }
            return $argStates[0];
        }
        return mergeStates(...$argStates);
    }
    if ($expr instanceof Node\Expr\MethodCall && $expr->name instanceof Node\Identifier) {
        $name = strtolower($expr->name->toString());
        if (in_array($name, ['get_param', 'get_json_params', 'get_body', 'get_file_params'], true)) {
            return sourceState($expr, $file, $sourceLines, $printer);
        }
        if ($name === 'prepare') {
            $args = callArguments($expr);
            if ($args === []) {
                return ['labels' => [], 'sources' => [], 'transforms' => []];
            }
            $query = literalString($args[0]->value, [], '', null, $file);
            $queryState = taintOf($args[0]->value, $env, $file, $sourceLines, $attackerWritableKeys, $printer);
            $argumentStates = [];
            foreach (array_slice($args, 1) as $index => $arg) {
                $state = taintOf($arg->value, $env, $file, $sourceLines, $attackerWritableKeys, $printer);
                if ($query !== null && !str_contains($query, '%' . ($index + 1) . '$s')) {
                    if (preg_match('/%(?:\d+\$)?[sdf]/', $query)) {
                        $state['labels'] = array_values(array_diff($state['labels'], ['sql_value']));
                    }
                    if (str_contains($query, '%i')) {
                        $state['labels'] = array_values(array_diff($state['labels'], ['sql_identifier']));
                    }
                }
                $argumentStates[] = $state;
            }
            $state = mergeStates($queryState, ...$argumentStates);
            $state['transforms'][] = 'wpdb_prepare_placeholder_analysis_partial';
            return $state;
        }
        $states = [];
        foreach (callArguments($expr) as $arg) {
            $states[] = taintOf($arg->value, $env, $file, $sourceLines, $attackerWritableKeys, $printer);
        }
        return mergeStates(...$states);
    }
    if ($expr instanceof Node\Expr\Include_) {
        return taintOf($expr->expr, $env, $file, $sourceLines, $attackerWritableKeys, $printer);
    }
    $states = [];
    foreach (nodeChildren($expr) as $child) {
        if ($child instanceof Node\Expr) {
            $states[] = taintOf($child, $env, $file, $sourceLines, $attackerWritableKeys, $printer);
        }
    }
    return mergeStates(...$states);
}

function requiredLabels(string $class): array {
    return match ($class) {
        'sql_injection' => ['sql_value', 'sql_identifier'],
        'xss' => ['xss_html', 'xss_attribute', 'xss_uri', 'xss_js'],
        'arbitrary_options_update' => ['option_key'],
        'unserialize' => ['object'],
        'local_file_inclusion', 'arbitrary_file_read', 'arbitrary_file_write', 'arbitrary_file_deletion' => ['path'],
        'ssrf' => ['ssrf'],
        'open_redirect' => ['redirect'],
        'command_injection' => ['command'],
        default => [],
    };
}

function sinkDescription(Node $node, Standard $printer): ?array {
    if ($node instanceof Node\Expr\Include_) {
        return ['class' => 'local_file_inclusion', 'expression' => $node->expr, 'argument' => 0];
    }
    if ($node instanceof Node\Expr\FuncCall) {
        $name = callName($node);
        $args = callArguments($node);
        $table = [
            'update_option' => ['arbitrary_options_update', 0],
            'update_site_option' => ['arbitrary_options_update', 0],
            'delete_option' => ['arbitrary_options_update', 0],
            'unserialize' => ['unserialize', 0],
            'maybe_unserialize' => ['unserialize', 0],
            'wp_remote_get' => ['ssrf', 0],
            'wp_remote_post' => ['ssrf', 0],
            'wp_remote_request' => ['ssrf', 0],
            'wp_redirect' => ['open_redirect', 0],
            'exec' => ['command_injection', 0],
            'system' => ['command_injection', 0],
            'passthru' => ['command_injection', 0],
            'shell_exec' => ['command_injection', 0],
            'file_put_contents' => ['arbitrary_file_write', 0],
            'file_get_contents' => ['arbitrary_file_read', 0],
            'readfile' => ['arbitrary_file_read', 0],
            'unlink' => ['arbitrary_file_deletion', 0],
            'wp_delete_file' => ['arbitrary_file_deletion', 0],
        ];
        if ($name === 'update_user_meta' && isset($args[1])) {
            return ['class' => 'arbitrary_options_update', 'expression' => $args[1]->value, 'argument' => 1];
        }
        if ($name === 'move_uploaded_file' && isset($args[1])) {
            return ['class' => 'arbitrary_file_write', 'expression' => $args[1]->value, 'argument' => 1];
        }
        if (isset($table[$name], $args[$table[$name][1]])) {
            return ['class' => $table[$name][0], 'expression' => $args[$table[$name][1]]->value, 'argument' => $table[$name][1]];
        }
    }
    if ($node instanceof Node\Expr\MethodCall && $node->name instanceof Node\Identifier) {
        $name = strtolower($node->name->toString());
        $args = callArguments($node);
        if ($node->var instanceof Node\Expr\Variable && $node->var->name === 'wpdb'
            && in_array($name, ['query', 'get_results', 'get_var', 'get_row', 'get_col'], true)
            && isset($args[0])) {
            return ['class' => 'sql_injection', 'expression' => $args[0]->value, 'argument' => 0];
        }
        if ($node->var instanceof Node\Expr\Variable && $node->var->name === 'wpdb'
            && in_array($name, ['insert', 'update', 'delete'], true) && isset($args[0])) {
            return ['class' => 'sql_injection', 'expression' => $args[0]->value, 'argument' => 0];
        }
        if ($node->var instanceof Node\Expr\Variable && $node->var->name === 'wpdb'
            && $name === 'prepare' && isset($args[0])) {
            return ['class' => 'sql_injection', 'expression' => $args[0]->value, 'argument' => 0];
        }
        if ($name === 'get_param' || $name === 'get_json_params') {
            return null;
        }
        if ($name === 'put_contents' && isset($args[0])) {
            return ['class' => 'arbitrary_file_write', 'expression' => $args[0]->value, 'argument' => 0];
        }
        if (in_array($name, ['move', 'copy'], true) && isset($args[1])) {
            return ['class' => 'arbitrary_file_write', 'expression' => $args[1]->value, 'argument' => 1];
        }
    }
    return null;
}

function isSourceSuperglobal(Node $node): bool {
    return $node instanceof Node\Expr\Variable && is_string($node->name)
        && in_array($node->name, ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES', '_SERVER'], true);
}

function scanSinks(Node $node, array $env, string $file, array $sourceLines, array $attackerWritableKeys,
    array $activeGuards, array $entryPoints, Standard $printer, ?Node\FunctionLike $functionNode,
    BackwardSlicer $slicer, array &$findings): void {
    $sink = sinkDescription($node, $printer);
    if ($sink !== null) {
        $state = taintOf($sink['expression'], $env, $file, $sourceLines, $attackerWritableKeys, $printer);
        $class = $sink['class'];
        $labels = array_values(array_intersect($state['labels'], requiredLabels($class)));
        $optionLiteral = $sink['expression'] instanceof Node\Scalar\String_ ? $sink['expression']->value : null;
        if ($class === 'arbitrary_options_update' && $optionLiteral !== null
            && in_array($optionLiteral, ['users_can_register', 'default_role', 'wp_user_roles'], true)) {
            $args = $node instanceof Node\Expr\FuncCall ? callArguments($node) : [];
            if (isset($args[1])) {
                $valueState = taintOf($args[1]->value, $env, $file, $sourceLines, $attackerWritableKeys, $printer);
                $state = mergeStates($state, $valueState);
                $labels = array_values(array_intersect($state['labels'], ['option_key', 'sql_value', 'xss_html', 'path']));
            }
        }
        if ($labels !== [] && count($findings) < MAX_FINDINGS) {
            $line = $node->getStartLine();
            $findings[] = [
                'class_id' => $class,
                'source' => $state['sources'][0]['snippet'] ?? 'unresolved-taint-source',
                'sink' => nodeText($node, $printer),
                'sink_argument' => (int)$sink['argument'],
                'taint_labels' => $labels,
                'transformations' => $state['transforms'],
                'entry_points' => $entryPoints,
                'guards' => $activeGuards,
                'authority' => 'candidate_only',
                'citation' => [
                    'file' => $file,
                    'line' => $line,
                    'source_line' => $sourceLines[$line - 1] ?? '',
                    'snippet' => substr(nodeText($node, $printer), 0, 1000),
                ],
                'backward_slice' => $functionNode !== null
                    ? $slicer->slice($functionNode, $node, $file, $sourceLines)
                    : ['status' => 'incomplete', 'reason' => 'sink_has_no_function_scope', 'lines' => []],
                'source_citations' => array_slice($state['sources'], 0, 8),
            ];
        }
    }
    foreach (nodeChildren($node) as $child) {
        if ($child instanceof Node\Expr) {
            scanSinks($child, $env, $file, $sourceLines, $attackerWritableKeys, $activeGuards, $entryPoints,
                $printer, $functionNode, $slicer, $findings);
        }
    }
}

function expressionGuard(Node\Expr $condition, array $thenStatements, string $file, Standard $printer): ?array {
    if (!$condition instanceof Node\Expr\BooleanNot || !$condition->expr instanceof Node\Expr\FuncCall) {
        return null;
    }
    $call = $condition->expr;
    $name = callName($call);
    $args = callArguments($call);
    $kind = null;
    $value = null;
    if ($name === 'current_user_can' && isset($args[0]) && $args[0]->value instanceof Node\Scalar\String_) {
        $kind = 'capability';
        $value = $args[0]->value->value;
    } elseif (in_array($name, ['wp_verify_nonce', 'check_ajax_referer'], true)) {
        $kind = 'csrf';
        $value = $name;
    }
    if ($kind === null || !statementListTerminates($thenStatements)) {
        return null;
    }
    return [
        'kind' => $kind,
        'value' => $value,
        'failure_branch_terminates' => true,
        'dominates_following_statements' => true,
        'file' => $file,
        'line' => $condition->getStartLine(),
        'authority' => 'worker_summary_unverified_by_python',
    ];
}

function statementListTerminates(array $statements): bool {
    if ($statements === []) {
        return false;
    }
    $last = $statements[count($statements) - 1];
    if ($last instanceof Node\Stmt\Return_ || $last instanceof Node\Stmt\Throw_ || $last instanceof Node\Stmt\Exit_) {
        return true;
    }
    if ($last instanceof Node\Stmt\Expression && $last->expr instanceof Node\Expr\FuncCall) {
        return in_array(callName($last->expr), ['die', 'exit', 'wp_die', 'wp_send_json', 'wp_send_json_error', 'wp_send_json_success'], true);
    }
    return false;
}

function mergeEnvironments(array $left, array $right): array {
    $merged = [];
    foreach (array_unique(array_merge(array_keys($left), array_keys($right))) as $key) {
        $merged[$key] = mergeStates($left[$key] ?? ['labels' => [], 'sources' => [], 'transforms' => []],
            $right[$key] ?? ['labels' => [], 'sources' => [], 'transforms' => []]);
    }
    return $merged;
}

function analyzeStatements(array $statements, array $env, string $file, array $sourceLines,
    array $attackerWritableKeys, array $activeGuards, array $entryPoints, Standard $printer,
    ?Node\FunctionLike $functionNode, BackwardSlicer $slicer, array &$findings, array &$parseCoverage): array {
    foreach ($statements as $statement) {
        if ($statement instanceof Node\Stmt\Function_ || $statement instanceof Node\Stmt\ClassLike) {
            continue;
        }
        if ($statement instanceof Node\Stmt\If_) {
            $thenEnv = analyzeStatements($statement->stmts, $env, $file, $sourceLines, $attackerWritableKeys,
                $activeGuards, $entryPoints, $printer, $functionNode, $slicer, $findings, $parseCoverage);
            $elseEnv = $env;
            if ($statement->else !== null) {
                $elseEnv = analyzeStatements($statement->else->stmts, $env, $file, $sourceLines, $attackerWritableKeys,
                    $activeGuards, $entryPoints, $printer, $functionNode, $slicer, $findings, $parseCoverage);
            }
            foreach ($statement->elseifs as $elseif) {
                $elseEnv = mergeEnvironments($elseEnv, analyzeStatements($elseif->stmts, $env, $file, $sourceLines,
                    $attackerWritableKeys, $activeGuards, $entryPoints, $printer, $functionNode, $slicer,
                    $findings, $parseCoverage));
            }
            $merged = mergeEnvironments($thenEnv, $elseEnv);
            $guard = expressionGuard($statement->cond, $statement->stmts, $file, $printer);
            if ($guard !== null) {
                $activeGuards[] = $guard;
            }
            $env = $merged;
            continue;
        }
        if ($statement instanceof Node\Stmt\Expression && $statement->expr instanceof Node\Expr\Assign) {
            scanSinks($statement->expr, $env, $file, $sourceLines, $attackerWritableKeys, $activeGuards,
                $entryPoints, $printer, $functionNode, $slicer, $findings);
            $key = variableKey($statement->expr->var, $printer);
            if ($key !== null) {
                $env[$key] = taintOf($statement->expr->expr, $env, $file, $sourceLines, $attackerWritableKeys, $printer);
            }
            continue;
        }
        if ($statement instanceof Node\Stmt\Echo_) {
            foreach ($statement->exprs as $expr) {
                $state = taintOf($expr, $env, $file, $sourceLines, $attackerWritableKeys, $printer);
                if (array_intersect($state['labels'], requiredLabels('xss')) !== [] && count($findings) < MAX_FINDINGS) {
                    $line = $expr->getStartLine();
                    $findings[] = [
                        'class_id' => 'xss',
                        'source' => $state['sources'][0]['snippet'] ?? 'unresolved-taint-source',
                        'sink' => 'echo ' . nodeText($expr, $printer),
                        'sink_argument' => 0,
                        'taint_labels' => array_values(array_intersect($state['labels'], requiredLabels('xss'))),
                        'transformations' => $state['transforms'],
                        'entry_points' => $entryPoints,
                        'guards' => $activeGuards,
                        'authority' => 'candidate_only',
                        'citation' => ['file' => $file, 'line' => $line, 'source_line' => $sourceLines[$line - 1] ?? '',
                            'snippet' => substr(nodeText($expr, $printer), 0, 1000), 'output_context' => 'unknown'],
                        'backward_slice' => $functionNode !== null
                            ? $slicer->slice($functionNode, $expr, $file, $sourceLines)
                            : ['status' => 'incomplete', 'reason' => 'sink_has_no_function_scope', 'lines' => []],
                        'source_citations' => array_slice($state['sources'], 0, 8),
                    ];
                }
                scanSinks($expr, $env, $file, $sourceLines, $attackerWritableKeys, $activeGuards,
                    $entryPoints, $printer, $functionNode, $slicer, $findings);
            }
            continue;
        }
        foreach (nodeChildren($statement) as $child) {
            if ($child instanceof Node\Expr) {
                scanSinks($child, $env, $file, $sourceLines, $attackerWritableKeys, $activeGuards,
                    $entryPoints, $printer, $functionNode, $slicer, $findings);
            } elseif ($child instanceof Node\Stmt) {
                $env = analyzeStatements([$child], $env, $file, $sourceLines, $attackerWritableKeys,
                    $activeGuards, $entryPoints, $printer, $functionNode, $slicer, $findings, $parseCoverage);
            } elseif (is_array($child)) {
                foreach ($child as $nested) {
                    if ($nested instanceof Node\Stmt) {
                        $env = analyzeStatements([$nested], $env, $file, $sourceLines, $attackerWritableKeys,
                            $activeGuards, $entryPoints, $printer, $functionNode, $slicer, $findings, $parseCoverage);
                    }
                }
            }
        }
    }
    return $env;
}

function emitResponse(array $response): never {
    echo json_encode($response, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
    exit(0);
}

$rawRequest = stream_get_contents(STDIN, MAX_REQUEST_BYTES + 1);
if (!is_string($rawRequest) || strlen($rawRequest) > MAX_REQUEST_BYTES) {
    fwrite(STDERR, "Request exceeds size limit.\n");
    exit(2);
}
$request = json_decode($rawRequest, true);
if (!is_array($request) || ($request['schema_version'] ?? null) !== CONTRACT_VERSION
    || !is_string($request['plugin_root'] ?? null) || count($request) !== 2) {
    fwrite(STDERR, "Invalid PHP worker request contract.\n");
    exit(2);
}
$root = realpath($request['plugin_root']);
if ($root === false || !is_dir($root)) {
    fwrite(STDERR, "Plugin root is not a readable directory.\n");
    exit(2);
}
set_time_limit(30);

$parser = (new ParserFactory())->createForNewestSupportedVersion();
$printer = new Standard();
$slicer = new BackwardSlicer();
$finder = new NodeFinder();
$files = [];
$totalBytes = 0;
$skippedFiles = 0;
$warnings = [];
$parseErrors = [];
$parsed = [];
$rootPrefix = rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
try {
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::LEAVES_ONLY
    );
    foreach ($iterator as $item) {
        if ($item->isLink() || !$item->isFile() || strtolower($item->getExtension()) !== 'php') {
            continue;
        }
        $real = realpath($item->getPathname());
        if ($real === false || !str_starts_with($real, $rootPrefix)) {
            $skippedFiles++;
            continue;
        }
        if (count($files) >= MAX_FILES) {
            $warnings[] = 'PHP file-count limit reached; remaining source files were not analyzed.';
            break;
        }
        $size = $item->getSize();
        if ($size > MAX_FILE_BYTES || $totalBytes + $size > MAX_TOTAL_BYTES) {
            $skippedFiles++;
            $warnings[] = 'One or more PHP files exceeded the configured source-size limits.';
            continue;
        }
        $code = file_get_contents($real);
        if (!is_string($code)) {
            $skippedFiles++;
            $warnings[] = 'One or more PHP files could not be read.';
            continue;
        }
        $relative = str_replace(DIRECTORY_SEPARATOR, '/', substr($real, strlen($rootPrefix)));
        $errors = new Collecting();
        try {
            $ast = $parser->parse($code, $errors) ?? [];
        } catch (Throwable $exception) {
            $ast = [];
            $parseErrors[] = ['file' => $relative, 'line' => 0, 'message' => substr($exception->getMessage(), 0, 500)];
        }
        foreach ($errors->getErrors() as $error) {
            $parseErrors[] = ['file' => $relative, 'line' => $error->getStartLine(), 'message' => substr($error->getMessage(), 0, 500)];
        }
        $files[] = $relative;
        $totalBytes += $size;
        $parsed[$relative] = ['ast' => $ast, 'source_lines' => explode("\n", str_replace("\r\n", "\n", $code))];
    }
} catch (Throwable $exception) {
    $warnings[] = 'Source traversal was incomplete: ' . substr($exception->getMessage(), 0, 300);
}
sort($files, SORT_STRING);

$namespaceRanges = [];
$classRanges = [];
$symbols = [];
$constants = [];
foreach ($parsed as $relative => $data) {
    $ast = $data['ast'];
    foreach ($finder->findInstanceOf($ast, Node\Stmt\Namespace_::class) as $namespaceNode) {
        $namespaceRanges[$relative][] = [
            'start' => $namespaceNode->getStartLine(), 'end' => $namespaceNode->getEndLine(),
            'name' => $namespaceNode->name?->toString() ?? '',
        ];
    }
    foreach ($finder->findInstanceOf($ast, Node\Stmt\ClassLike::class) as $classNode) {
        $namespace = scopeAt($namespaceRanges[$relative] ?? [], $classNode->getStartLine())['name'] ?? '';
        $className = $classNode->name !== null ? qualifiedName($classNode->name->toString(), $namespace) : null;
        if ($className !== null) {
            $classRanges[$relative][] = ['start' => $classNode->getStartLine(), 'end' => $classNode->getEndLine(), 'name' => $className];
            $symbols[strtolower($className)] = true;
            foreach ($classNode->stmts as $member) {
                if ($member instanceof Node\Stmt\ClassMethod) {
                    $symbols[strtolower($className . '::' . $member->name->toString())] = true;
                }
            }
        }
    }
    foreach ($finder->findInstanceOf($ast, Node\Stmt\Function_::class) as $functionNode) {
        $namespace = scopeAt($namespaceRanges[$relative] ?? [], $functionNode->getStartLine())['name'] ?? '';
        $symbols[strtolower(qualifiedName($functionNode->name->toString(), $namespace))] = true;
    }
}
foreach ($parsed as $relative => $data) {
    foreach ($finder->findInstanceOf($data['ast'], Node\Stmt\Const_::class) as $constantNode) {
        $namespace = scopeAt($namespaceRanges[$relative] ?? [], $constantNode->getStartLine())['name'] ?? '';
        foreach ($constantNode->consts as $constant) {
            $value = literalString($constant->value, $constants, $namespace, null, $relative);
            if ($value !== null) {
                $constants[strtolower(qualifiedName($constant->name->toString(), $namespace))] = $value;
            }
        }
    }
    foreach ($finder->findInstanceOf($data['ast'], Node\Stmt\ClassConst::class) as $constantNode) {
        $className = scopeAt($classRanges[$relative] ?? [], $constantNode->getStartLine())['name'] ?? null;
        $namespace = scopeAt($namespaceRanges[$relative] ?? [], $constantNode->getStartLine())['name'] ?? '';
        foreach ($constantNode->consts as $constant) {
            $value = literalString($constant->value, $constants, $namespace, $className, $relative);
            if ($value !== null && $className !== null) {
                $constants[strtolower($className . '::' . $constant->name->toString())] = $value;
            }
        }
    }
}

$hookRegistrations = [];
$filterCallbacks = [];
$appliedFilters = [];
foreach ($parsed as $relative => $data) {
    foreach ($finder->findInstanceOf($data['ast'], Node\Expr\FuncCall::class) as $call) {
        $name = callName($call);
        $args = callArguments($call);
        if ($name === 'apply_filters' && isset($args[0])) {
            $tag = literalString($args[0]->value, $constants,
                scopeAt($namespaceRanges[$relative] ?? [], $call->getStartLine())['name'] ?? '',
                scopeAt($classRanges[$relative] ?? [], $call->getStartLine())['name'] ?? null, $relative);
            if ($tag !== null) {
                $filterLine = $call->getStartLine();
                $appliedFilters[$tag][] = [
                    'file' => $relative,
                    'line' => $filterLine,
                    'source_line' => $data['source_lines'][$filterLine - 1] ?? '',
                ];
            }
        }
        $kind = match ($name) {
            'add_action' => 'action',
            'add_filter' => 'filter',
            'add_shortcode' => 'shortcode',
            'register_rest_route' => 'rest_route',
            default => null,
        };
        if ($kind === null || !isset($args[0], $args[1]) || count($hookRegistrations) >= MAX_HOOKS) {
            continue;
        }
        $line = $call->getStartLine();
        $namespace = scopeAt($namespaceRanges[$relative] ?? [], $line)['name'] ?? '';
        $className = scopeAt($classRanges[$relative] ?? [], $line)['name'] ?? null;
        $hook = literalString($args[0]->value, $constants, $namespace, $className, $relative);
        if ($kind === 'rest_route' && isset($args[1])) {
            $route = literalString($args[1]->value, $constants, $namespace, $className, $relative);
            $hook = $hook !== null && $route !== null ? $hook . '/' . $route : null;
        }
        $callbackIndex = $kind === 'rest_route' ? -1 : 1;
        $callbackExpr = $callbackIndex >= 0 ? ($args[$callbackIndex]->value ?? null) : null;
        $permission = null;
        if ($kind === 'rest_route' && isset($args[2]) && $args[2]->value instanceof Node\Expr\Array_) {
            foreach ($args[2]->value->items as $item) {
                if (!$item?->key instanceof Node\Scalar\String_) {
                    continue;
                }
                if ($item->key->value === 'callback') {
                    $callbackExpr = $item->value;
                } elseif ($item->key->value === 'permission_callback') {
                    $permissionExpr = $item->value;
                    if ($permissionExpr instanceof Node\Scalar\String_) {
                        $permission = $permissionExpr->value;
                    } elseif ($permissionExpr instanceof Node\Expr\FuncCall && $permissionExpr->name instanceof Node\Name) {
                        $permission = $permissionExpr->name->toString();
                    }
                }
            }
        }
        $callback = callableName($callbackExpr, $namespace, $className, $constants, $relative, $printer);
        $resolved = $callback !== null && isset($symbols[strtolower($callback)]);
        $hookRegistrations[] = [
            'kind' => $kind,
            'hook' => $hook,
            'callback' => $callback,
            'resolved' => $resolved,
            'privilege' => privilegeForHook($kind, $hook ?? '', $permission),
            'permission_callback' => $permission,
            'file' => $relative,
            'line' => $line,
            'citation' => $data['source_lines'][$line - 1] ?? '',
        ];
        if ($kind === 'filter' && $hook !== null && $callback !== null) {
            $filterCallbacks[$hook][] = $callback;
        }
    }
}
$filterEdges = [];
foreach ($appliedFilters as $tag => $calls) {
    foreach ($calls as $call) {
        foreach ($filterCallbacks[$tag] ?? [] as $callback) {
            $filterEdges[] = ['tag' => $tag, 'callback' => $callback, 'file' => $call['file'], 'line' => $call['line'],
                'argument_flow' => 'apply_filters_argument_1_to_callback_argument_1',
                'source_line' => $call['source_line'], 'authority' => 'candidate_only'];
        }
    }
}

$attackerWritableKeys = [];
foreach ($parsed as $relative => $data) {
    foreach ($finder->findInstanceOf($data['ast'], Node\Expr\FuncCall::class) as $call) {
        $name = callName($call);
        $args = callArguments($call);
        $isMetaWrite = in_array($name, ['update_user_meta', 'update_post_meta', 'update_term_meta'], true);
        $keyIndex = $isMetaWrite ? 1 : 0;
        $valueIndex = $isMetaWrite ? 2 : 1;
        if (in_array($name, ['update_option', 'update_site_option', 'update_user_meta', 'update_post_meta', 'update_term_meta', 'set_transient'], true)
            && isset($args[$keyIndex], $args[$valueIndex])) {
            $key = literalString($args[$keyIndex]->value, $constants,
                scopeAt($namespaceRanges[$relative] ?? [], $call->getStartLine())['name'] ?? '',
                scopeAt($classRanges[$relative] ?? [], $call->getStartLine())['name'] ?? null, $relative);
            $valueTaint = taintOf($args[$valueIndex]->value, [], $relative, $data['source_lines'], [], $printer);
            if ($valueTaint['labels'] !== []) {
                $prefix = $isMetaWrite ? 'meta:' : ($name === 'set_transient' ? 'transient:' : 'option:');
                $attackerWritableKeys[$prefix . ($key ?? '*')] = true;
                if ($key === null) {
                    $attackerWritableKeys['option:*'] = true;
                }
            }
        }
    }
}

$findings = [];
foreach ($parsed as $relative => $data) {
    $ast = $data['ast'];
    $rootStatements = $ast;
    $topEnv = [];
    $parseCoverage = [];
    $entryForCallback = [];
    foreach ($hookRegistrations as $registration) {
        if ($registration['callback'] !== null) {
            $entryForCallback[$registration['callback']][] = [
                'hook' => $registration['hook'], 'kind' => $registration['kind'],
                'privilege' => $registration['privilege'], 'permission_callback' => $registration['permission_callback'],
            ];
        }
    }
    $rootStatements = [];
    foreach ($ast as $statement) {
        if ($statement instanceof Node\Stmt\Namespace_) {
            $rootStatements = array_merge($rootStatements, $statement->stmts);
        } else {
            $rootStatements[] = $statement;
        }
    }
    $topEnv = analyzeStatements($rootStatements, [], $relative, $data['source_lines'], $attackerWritableKeys,
        [], [], $printer, null, $slicer, $findings, $parseCoverage);
    foreach ($finder->findInstanceOf($ast, Node\Stmt\Function_::class) as $functionNode) {
        $namespace = scopeAt($namespaceRanges[$relative] ?? [], $functionNode->getStartLine())['name'] ?? '';
        $symbol = qualifiedName($functionNode->name->toString(), $namespace);
        analyzeStatements($functionNode->stmts ?? [], [], $relative, $data['source_lines'], $attackerWritableKeys,
            [], $entryForCallback[$symbol] ?? [], $printer, $functionNode, $slicer, $findings, $parseCoverage);
    }
    foreach ($finder->findInstanceOf($ast, Node\Stmt\ClassLike::class) as $classNode) {
        $className = scopeAt($classRanges[$relative] ?? [], $classNode->getStartLine())['name'] ?? null;
        if ($className === null) {
            continue;
        }
        foreach ($classNode->stmts as $member) {
            if ($member instanceof Node\Stmt\ClassMethod) {
                $symbol = $className . '::' . $member->name->toString();
                analyzeStatements($member->stmts ?? [], [], $relative, $data['source_lines'], $attackerWritableKeys,
                    [], $entryForCallback[$symbol] ?? [], $printer, $member, $slicer, $findings, $parseCoverage);
            }
        }
    }
}

$unresolvedHooks = count(array_filter($hookRegistrations, static fn(array $item): bool => !$item['resolved']));
$truncated = count($findings) >= MAX_FINDINGS || count($hookRegistrations) >= MAX_HOOKS;
$incomplete = $files !== [] || $parseErrors !== [] || $warnings !== [] || $skippedFiles > 0 || $truncated || $unresolvedHooks > 0;
$dependencyVersion = class_exists(Composer\InstalledVersions::class)
    ? Composer\InstalledVersions::getPrettyVersion('nikic/php-parser')
    : null;
if (is_string($dependencyVersion)) {
    $dependencyVersion = ltrim($dependencyVersion, 'v');
}
$response = [
    'schema_version' => CONTRACT_VERSION,
    'worker_version' => WORKER_VERSION,
    'dependency_version' => $dependencyVersion,
    'status' => $incomplete ? 'incomplete' : 'complete',
    'capabilities' => ['php_ast_parse', 'symbol_index_subset', 'constant_string_subset', 'wp_hook_registry_subset',
        'rest_route_registry_subset', 'filter_edges_literal_tags', 'typed_taint_direct_and_local_assignment_subset',
        'guard_early_exit_subset', 'bounded_backward_slice', 'sink_argument_citations'],
    'coverage' => [
        'files_discovered' => count($files),
        'files_analyzed' => count($parsed),
        'files_skipped' => $skippedFiles,
        'source_bytes_analyzed' => $totalBytes,
        'hook_registrations' => count($hookRegistrations),
        'unresolved_hook_callbacks' => $unresolvedHooks,
        'filter_edges' => count($filterEdges),
        'taint_sink_candidates' => count($findings),
        'pass_statuses' => [
            'parse_and_symbol_index' => $parseErrors === [] ? 'complete' : 'incomplete',
            'hook_and_route_graph' => $unresolvedHooks === 0 ? 'complete_for_supported_forms' : 'incomplete_dynamic_callbacks',
            'guard_summaries' => 'partial_supported_early_exit_patterns_only',
            'typed_taint' => 'partial_direct_and_local_assignment_patterns_only',
            'backward_slice' => 'partial_source_cited_bounded_statement_subset',
            'html_context' => 'incomplete_context_unknown',
            'interprocedural_taint' => 'not_implemented',
        ],
    ],
    'findings' => $findings,
    'hook_registrations' => $hookRegistrations,
    'filter_edges' => $filterEdges,
    'parse_errors' => array_slice($parseErrors, 0, 500),
    'warnings' => array_values(array_unique($warnings)),
];
emitResponse($response);