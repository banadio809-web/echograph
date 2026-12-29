<?php
declare(strict_types=1);

namespace WpAudit;

use PhpParser\Node;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\ClassConstFetch;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Scalar\String_;
use PhpParser\NodeVisitorAbstract;

/**
 * Pass 1: map every WordPress entry point and resolve its callback shape.
 * Privilege is not decided here beyond the hook kind; GuardAnalyzer decides
 * what actually dominates a sink.
 */
final class EntryPointIndexer extends NodeVisitorAbstract
{
    /** @var EntryPoint[] */
    public array $entryPoints = [];
    public string $file = '';
    /** @var string[] */
    private array $classStack = [];
    /** @var array<int,array{node_type:string,line:int}> */
    private array $conditionStack = [];
    /** @var array<int,array<string,mixed>> */
    public array $settingsRegistrations = [];

    public function enterNode(Node $node)
    {
        if ($node instanceof Node\Stmt\Class_) {
            $name = '';
            if (isset($node->namespacedName) && $node->namespacedName instanceof Node\Name) {
                $name = ltrim($node->namespacedName->toString(), '\\');
            } elseif ($node->name !== null) {
                $name = $node->name->toString();
            }
            $this->classStack[] = $name;
            return null;
        }
        if ($node instanceof Node\Stmt\If_ || $node instanceof Node\Stmt\ElseIf_
            || $node instanceof Node\Stmt\Else_ || $node instanceof Node\Stmt\Switch_
            || $node instanceof Node\Stmt\Case_) {
            $this->conditionStack[] = [
                'node_type' => $node::class,
                'line' => AstUtil::line($node),
            ];
        }
        if ($node instanceof FuncCall) {
            $this->handleFuncCall($node);
        } elseif ($node instanceof MethodCall) {
            $this->handleMethodCall($node);
        }
        return null;
    }

    public function leaveNode(Node $node)
    {
        if ($node instanceof Node\Stmt\Class_) {
            array_pop($this->classStack);
        }
        if ($node instanceof Node\Stmt\If_ || $node instanceof Node\Stmt\ElseIf_
            || $node instanceof Node\Stmt\Else_ || $node instanceof Node\Stmt\Switch_
            || $node instanceof Node\Stmt\Case_) {
            array_pop($this->conditionStack);
        }
        return null;
    }

    private function handleFuncCall(FuncCall $node): void
    {
        $name = AstUtil::funcName($node);
        if ($name === null) {
            return;
        }
        $short = str_contains($name, '\\') ? substr($name, strrpos($name, '\\') + 1) : $name;
        $args = $node->args;

        if (($short === 'add_action' || $short === 'add_filter') && isset($args[0], $args[1])) {
            $hook = AstUtil::literalString($args[0]->value) ?? $this->stringPrefix($args[0]->value) ?? '(dynamic)';
            $this->entryPoints[] = new EntryPoint(
                $this->classifyHook($hook),
                $hook,
                $this->parseCallback($args[1]->value),
                $this->file,
                AstUtil::line($node),
                null,
                $this->registrationContext(),
            );
            return;
        }
        if ($short === 'register_setting' && isset($args[0], $args[1])) {
            $group = AstUtil::literalString($args[0]->value);
            $option = AstUtil::literalString($args[1]->value);
            $optionsNode = $args[2]->value ?? null;
            $options = $optionsNode instanceof Array_
                ? AstUtil::arrayByKey($optionsNode) : [];
            $sanitize = isset($options['sanitize_callback'])
                ? $this->parseCallback($options['sanitize_callback']) : null;
            $this->settingsRegistrations[] = [
                'group' => $group,
                'option_name' => $option,
                'sanitize_callback' => $sanitize,
                'type' => isset($options['type'])
                    ? AstUtil::literalString($options['type']) : null,
                'show_in_rest' => isset($options['show_in_rest'])
                    ? (AstUtil::literalBool($options['show_in_rest'])
                        ?? AstUtil::literalString($options['show_in_rest']))
                    : null,
                'file' => $this->file,
                'line' => AstUtil::line($node),
                ...$this->registrationContext(),
            ];
            return;
        }
        if ($short === 'add_shortcode' && isset($args[0], $args[1])) {
            $tag = AstUtil::literalString($args[0]->value) ?? '(dynamic)';
            $this->entryPoints[] = new EntryPoint(
                'shortcode',
                $tag,
                $this->parseCallback($args[1]->value),
                $this->file,
                AstUtil::line($node),
                null,
                $this->registrationContext(),
            );
            return;
        }
        if ($short === 'register_rest_route' && isset($args[0], $args[1])) {
            $this->registerRestRouteArgs($args, AstUtil::line($node));
            return;
        }
        $adminPages = [
            'add_menu_page' => [4, 2], 'add_options_page' => [4, 2],
            'add_theme_page' => [4, 2], 'add_plugins_page' => [4, 2],
            'add_users_page' => [4, 2], 'add_dashboard_page' => [4, 2],
            'add_posts_page' => [4, 2], 'add_media_page' => [4, 2],
            'add_pages_page' => [4, 2], 'add_comments_page' => [4, 2],
            'add_management_page' => [4, 2], 'add_submenu_page' => [5, 3],
        ];
        if (isset($adminPages[$short])) {
            [$callbackIndex, $capIndex] = $adminPages[$short];
            if (isset($args[$callbackIndex])) {
                $this->entryPoints[] = new EntryPoint(
                    'admin_page',
                    AstUtil::literalString($args[$capIndex + 1]->value ?? null) ?? $short,
                    $this->parseCallback($args[$callbackIndex]->value),
                    $this->file,
                    AstUtil::line($node),
                    null,
                    ['capability' => isset($args[$capIndex]) ? AstUtil::literalString($args[$capIndex]->value) : null]
                        + $this->registrationContext()
                );
            }
            return;
        }
        if ($short === 'register_block_type' && isset($args[1]) && $args[1]->value instanceof Array_) {
            $byKey = AstUtil::arrayByKey($args[1]->value);
            if (isset($byKey['render_callback'])) {
                $this->entryPoints[] = new EntryPoint(
                    'block_render',
                    AstUtil::literalString($args[0]->value) ?? '(block)',
                    $this->parseCallback($byKey['render_callback']),
                    $this->file,
                    AstUtil::line($node),
                    null,
                    $this->registrationContext(),
                );
            }
        }
    }

    /**
     * Loader-pattern registration used by boilerplate-style plugins:
     * $this->loader->add_action('wp_ajax_x', $component, 'method_name');
     */
    private function handleMethodCall(MethodCall $node): void
    {
        $method = AstUtil::methodName($node);
        if ($method === null) {
            return;
        }
        $args = $node->args;
        if (($method === 'add_action' || $method === 'add_filter') && isset($args[0], $args[1])) {
            $hook = AstUtil::literalString($args[0]->value) ?? $this->stringPrefix($args[0]->value) ?? '(dynamic)';
            $callback = null;
            if (isset($args[2])) {
                $methodName = AstUtil::literalString($args[2]->value);
                $secondIsCallback = $args[1]->value instanceof Array_
                    || $args[1]->value instanceof Closure
                    || $args[1]->value instanceof ArrowFunction
                    || AstUtil::literalString($args[1]->value) !== null;
                if ($methodName !== null && !$secondIsCallback) {
                    $callback = ['type' => 'method', 'class' => '', 'method' => $methodName];
                }
            }
            $this->entryPoints[] = new EntryPoint(
                $this->classifyHook($hook),
                $hook,
                $callback ?? $this->parseCallback($args[1]->value),
                $this->file,
                AstUtil::line($node),
                null,
                $this->registrationContext(),
            );
            return;
        }
        if ($method === 'add_shortcode' && isset($args[0], $args[1])) {
            $this->entryPoints[] = new EntryPoint(
                'shortcode',
                AstUtil::literalString($args[0]->value) ?? '(dynamic)',
                $this->parseCallback($args[1]->value),
                $this->file,
                AstUtil::line($node),
                null,
                $this->registrationContext(),
            );
            return;
        }
        if ($method === 'register_rest_route' && isset($args[0], $args[1])) {
            $this->registerRestRouteArgs($args, AstUtil::line($node));
        }
    }

    private function registerRestRouteArgs(array $args, int $line): void
    {
        $namespace = AstUtil::literalString($args[0]->value) ?? '';
        $route = AstUtil::literalString($args[1]->value) ?? '';
        $hook = trim($namespace, '/') . '/' . ltrim($route, '/');
        $argsNode = $args[2]->value ?? null;
        if (!$argsNode instanceof Array_) {
            $this->entryPoints[] = new EntryPoint(
                'rest', $hook, ['type' => 'unresolved'], $this->file, $line,
                null, $this->registrationContext());
            return;
        }
        $byKey = AstUtil::arrayByKey($argsNode);
        $endpoints = [];
        if (isset($byKey['callback'])) {
            $endpoints[] = $argsNode;
        } else {
            foreach ($argsNode->items as $item) {
                if ($item !== null && $item->value instanceof Array_) {
                    $endpoints[] = $item->value;
                }
            }
            if ($endpoints === []) {
                $endpoints[] = $argsNode;
            }
        }
        foreach ($endpoints as $endpoint) {
            $keys = AstUtil::arrayByKey($endpoint);
            $methods = [];
            if (isset($keys['methods'])) {
                $m = AstUtil::literalString($keys['methods']);
                if ($m !== null) {
                    $methods[] = $m;
                } elseif ($keys['methods'] instanceof Array_) {
                    foreach ($keys['methods']->items as $item) {
                        $v = $item !== null ? AstUtil::literalString($item->value) : null;
                        if ($v !== null) {
                            $methods[] = $v;
                        }
                    }
                }
            }
            $this->entryPoints[] = new EntryPoint(
                'rest',
                $hook,
                isset($keys['callback']) ? $this->parseCallback($keys['callback']) : ['type' => 'unresolved'],
                $this->file,
                $line,
                array_key_exists('permission_callback', $keys) ? $this->parsePermission($keys['permission_callback']) : null,
                ['methods' => $methods] + $this->registrationContext(),
            );
        }
    }

    /** @return array<string,mixed> */
    public function parseCallback(?Node $expr): array
    {
        if ($expr === null) {
            return ['type' => 'unresolved'];
        }
        if ($expr instanceof String_) {
            if (str_contains($expr->value, '::')) {
                [$class, $method] = explode('::', $expr->value, 2);
                return ['type' => 'method', 'class' => ltrim($class, '\\'), 'method' => $method];
            }
            return ['type' => 'function', 'name' => $expr->value];
        }
        if ($expr instanceof Closure || $expr instanceof ArrowFunction) {
            return ['type' => 'closure', 'node' => $expr, 'class' => end($this->classStack) ?: null, 'file' => $this->file];
        }
        if ($expr instanceof Array_) {
            $values = [];
            foreach ($expr->items as $item) {
                if ($item !== null) {
                    $values[] = $item->value;
                }
            }
            if (count($values) >= 2) {
                $method = AstUtil::literalString($values[1]) ?? '';
                $classExpr = $values[0];
                $class = '';
                if ($classExpr instanceof String_) {
                    $class = ltrim($classExpr->value, '\\');
                } elseif ($classExpr instanceof ClassConstFetch && $classExpr->class instanceof Node\Name) {
                    $class = ltrim($classExpr->class->toString(), '\\');
                    if (in_array(strtolower($class), ['self', 'static', 'parent'], true)) {
                        $class = end($this->classStack) ?: '';
                    }
                } elseif ($classExpr instanceof Variable && $classExpr->name === 'this') {
                    $class = end($this->classStack) ?: '';
                } elseif ($classExpr instanceof New_ && $classExpr->class instanceof Node\Name) {
                    $class = ltrim($classExpr->class->toString(), '\\');
                }
                return ['type' => 'method', 'class' => $class, 'method' => $method];
            }
            return ['type' => 'unresolved'];
        }
        if ($expr instanceof Variable && is_string($expr->name)) {
            return ['type' => 'variable', 'name' => $expr->name];
        }
        // First-class callable syntax: func(...), $this->method(...), Class::method(...)
        if ($expr instanceof FuncCall && $this->hasPlaceholder($expr->args)) {
            return ['type' => 'function', 'name' => AstUtil::funcName($expr) ?? ''];
        }
        if ($expr instanceof MethodCall && $this->hasPlaceholder($expr->args)) {
            $class = ($expr->var instanceof Variable && $expr->var->name === 'this') ? (end($this->classStack) ?: '') : '';
            return ['type' => 'method', 'class' => $class, 'method' => AstUtil::methodName($expr) ?? ''];
        }
        if ($expr instanceof StaticCall && $this->hasPlaceholder($expr->args)) {
            return ['type' => 'method', 'class' => AstUtil::staticClass($expr) ?? '', 'method' => AstUtil::methodName($expr) ?? ''];
        }
        if ($expr instanceof New_ && $expr->class instanceof Node\Name) {
            return ['type' => 'method', 'class' => ltrim($expr->class->toString(), '\\'), 'method' => '__invoke'];
        }
        return ['type' => 'unresolved', 'expr' => $expr::class];
    }

    /** @return array<string,mixed> */
    private function parsePermission(?Node $expr): array
    {
        if ($expr instanceof String_) {
            if ($expr->value === '__return_true') {
                return ['type' => 'return_true'];
            }
            if ($expr->value === '__return_false') {
                return ['type' => 'return_false'];
            }
        }
        if ($expr instanceof ConstFetch) {
            $v = AstUtil::literalBool($expr);
            if ($v === true) {
                return ['type' => 'return_true'];
            }
            if ($v === false) {
                return ['type' => 'return_false'];
            }
        }
        return $this->parseCallback($expr);
    }

    /** @return array<string,mixed> */
    private function registrationContext(): array
    {
        return [
            'conditional_registration' => $this->conditionStack !== [],
            'condition_context' => $this->conditionStack,
        ];
    }

    /** @param Node\Arg[] $args */
    private function hasPlaceholder(array $args): bool
    {
        foreach ($args as $arg) {
            if ($arg->value instanceof Node\Expr\VariadicPlaceholder) {
                return true;
            }
        }
        return false;
    }

    private function stringPrefix(Node $expr): ?string
    {
        if ($expr instanceof Concat) {
            $left = AstUtil::literalString($expr->left) ?? $this->stringPrefix($expr->left);
            return $left !== null ? rtrim($left, '*') . '*' : null;
        }
        return null;
    }

    private function classifyHook(string $hook): string
    {
        return match (true) {
            str_starts_with($hook, 'wp_ajax_nopriv_') => 'ajax_nopriv',
            str_starts_with($hook, 'wp_ajax_') => 'ajax_priv',
            str_starts_with($hook, 'admin_post_nopriv_') => 'admin_post_nopriv',
            str_starts_with($hook, 'admin_post_') => 'admin_post',
            $hook === 'admin_init' => 'admin_init',
            $hook === 'rest_api_init' => 'rest_api_init',
            in_array($hook, ['init', 'wp_loaded', 'template_redirect', 'wp', 'wp_head', 'wp_footer', 'plugins_loaded', 'setup_theme'], true) => 'public_hook',
            in_array($hook, ['admin_menu', 'admin_enqueue_scripts', 'admin_notices', 'admin_head', 'admin_footer'], true) => 'admin_hook',
            str_contains($hook, 'activation') || str_contains($hook, 'deactivation') || str_contains($hook, 'uninstall') => 'activation',
            default => 'hook',
        };
    }
}
