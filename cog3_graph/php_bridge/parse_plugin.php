<?php
declare(strict_types=1);

/**
 * Optional nikic/php-parser 5.x AST bridge for Cog 3.
 * Usage: php parse_plugin.php <absolute_php_file_path> | php parse_plugin.php --worker
 * Emits normalized JSON matching Cog 3's Python fallback parser schema.
 * Strictly defensive static parsing; never executes target PHP code.
 */

$autoload = __DIR__ . '/vendor/autoload.php';
if (!file_exists($autoload)) {
    fwrite(STDERR, "vendor/autoload.php not found; install nikic/php-parser ^5.0\n");
    exit(2);
}
require $autoload;

use PhpParser\ErrorHandler\Collecting;
use PhpParser\Node;
use PhpParser\NodeFinder;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;
use PhpParser\ParserFactory;
use PhpParser\PrettyPrinter\Standard;

require_once __DIR__ . '/FrameIO.php';

if ($argc < 2) {
    fwrite(STDERR, "Usage: php parse_plugin.php <file.php> | --worker\n");
    exit(1);
}

$parserFactory = new ParserFactory();
$parser = $parserFactory->createForNewestSupportedVersion();
$printer = new Standard();
$finder = new NodeFinder();

function parse_single_php_file(string $file, $parser, Standard $printer, NodeFinder $finder): array {
    $code = @file_get_contents($file);
    if ($code === false) {
        return ['error' => "Failed to read file: {$file}", 'file' => $file];
    }

    return parse_php_source($file, $code, $parser, $printer, $finder);
}

function parse_php_source(string $file, string $code, $parser, Standard $printer, NodeFinder $finder): array {
    $errorHandler = new Collecting();
    try {
        $ast = $parser->parse($code, $errorHandler) ?? [];
    } catch (Throwable $exception) {
        return [
            'engine' => 'nikic/php-parser-5',
            'error' => substr($exception->getMessage(), 0, 500),
            'file' => $file,
            'content_hash' => hash('sha256', $code),
            'ast_hash' => hash('sha256', ''),
            'parse_errors' => 1,
            'parse_error_messages' => [['line' => 0, 'message' => substr($exception->getMessage(), 0, 500)]],
            'symbols' => [],
            'inheritance' => [],
            'hooks' => [],
            'calls' => [],
            'includes' => [],
            'superglobals' => [],
        ];
    }

    $hashTraverser = new NodeTraverser();
    $hashTraverser->addVisitor(new class extends NodeVisitorAbstract {
        public function enterNode(Node $node) {
            $node->setAttribute('comments', []);
            return null;
        }

        public function leaveNode(Node $node) {
            if ($node instanceof Node\Stmt\Nop) {
                return NodeTraverser::REMOVE_NODE;
            }
            return null;
        }
    });
    $normalizedAst = $printer->prettyPrint($hashTraverser->traverse($ast));
    $astHash = hash('sha256', $normalizedAst);
    $contentHash = hash('sha256', $code);
    $fileHash8 = substr($contentHash, 0, 8);

    $symbols = [];
    $hooks = [];
    $calls = [];
    $includes = [];
    $superglobals = [];
    $inheritance = [];

    $namespace = '';
    foreach ($finder->findInstanceOf($ast, Node\Stmt\Namespace_::class) as $ns) {
        $namespace = $ns->name ? $ns->name->toString() : '';
    }

    $imports = [];
    $includes = [];
    $topLevelStatements = [];
    foreach ($ast as $statement) {
        if ($statement instanceof Node\Stmt\Namespace_) {
            $topLevelStatements = array_merge($topLevelStatements, $statement->stmts);
        } else {
            $topLevelStatements[] = $statement;
        }
    }
    foreach ($topLevelStatements as $statement) {
        if ($statement instanceof Node\Stmt\Use_) {
            foreach ($statement->uses as $use) {
                $alias = $use->alias?->toString() ?? basename(str_replace('\\', '/', $use->name->toString()));
                $imports[strtolower($alias)] = ltrim($use->name->toString(), '\\');
            }
        } elseif ($statement instanceof Node\Stmt\GroupUse) {
            $prefix = ltrim($statement->prefix->toString(), '\\');
            foreach ($statement->uses as $use) {
                $alias = $use->alias?->toString() ?? basename(str_replace('\\', '/', $use->name->toString()));
                $imports[strtolower($alias)] = $prefix . '\\' . ltrim($use->name->toString(), '\\');
            }
        }
    }

    $prefixFq = static function (string $name) use ($namespace, $imports): string {
        if ($name === '' || $name[0] === '\\') {
            return ltrim($name, '\\');
        }
        if (str_starts_with(strtolower($name), 'namespace\\')) {
            $name = substr($name, strlen('namespace\\'));
        }
        $parts = explode('\\', $name, 2);
        if (isset($imports[strtolower($parts[0])])) {
            return $imports[strtolower($parts[0])] . (isset($parts[1]) ? '\\' . $parts[1] : '');
        }
        return $namespace !== '' ? $namespace . '\\' . $name : $name;
    };
    $declarationFq = static function (string $name) use ($namespace): string {
        if ($name === '' || $name[0] === '\\') {
            return ltrim($name, '\\');
        }
        return $namespace !== '' ? $namespace . '\\' . $name : $name;
    };

$constantDefinitions = [];
foreach ($finder->findInstanceOf($ast, Node\Stmt\Const_::class) as $constantStatement) {
    foreach ($constantStatement->consts as $constant) {
        $constantDefinitions[strtolower($declarationFq($constant->name->toString()))] = [
            'expression' => $constant->value,
            'class_scope' => null,
        ];
    }
}
foreach ($finder->findInstanceOf($ast, Node\Stmt\ClassLike::class) as $classNode) {
    if ($classNode->name === null) {
        continue;
    }
    $classFq = $declarationFq($classNode->name->toString());
    foreach ($classNode->stmts as $member) {
        if (!$member instanceof Node\Stmt\ClassConst) {
            continue;
        }
        foreach ($member->consts as $constant) {
            $constantDefinitions[strtolower($classFq . '::' . $constant->name->toString())] = [
                'expression' => $constant->value,
                'class_scope' => $classFq,
            ];
        }
    }
}
foreach ($finder->findInstanceOf($ast, Node\Expr\FuncCall::class) as $constantCall) {
    if (!$constantCall->name instanceof Node\Name
        || strtolower(ltrim($constantCall->name->toString(), '\\')) !== 'define'
        || !isset($constantCall->args[0], $constantCall->args[1])
        || !$constantCall->args[0]->value instanceof Node\Scalar\String_
    ) {
        continue;
    }
    $constantDefinitions[strtolower($constantCall->args[0]->value->value)] = [
        'expression' => $constantCall->args[1]->value,
        'class_scope' => null,
    ];
}

$resolveLiteral = null;
$resolveLiteral = static function (
    ?Node\Expr $expr,
    ?string $classScope = null,
    int $depth = 0,
    array $visited = [],
) use (&$resolveLiteral, &$constantDefinitions, $prefixFq, $file): ?string {
    if ($depth > 12 || $expr === null) {
        return null;
    }
    if ($expr instanceof Node\Scalar\String_) {
        return $expr->value;
    }
    if ($expr instanceof Node\Scalar\MagicConst\File) {
        return str_replace('\\', '/', $file);
    }
    if ($expr instanceof Node\Scalar\MagicConst\Dir) {
        $dir = dirname(str_replace('\\', '/', $file));
        return $dir === '.' ? '.' : $dir;
    }
    if ($expr instanceof Node\Expr\BinaryOp\Concat) {
        $left = $resolveLiteral($expr->left, $classScope, $depth + 1, $visited);
        $right = $resolveLiteral($expr->right, $classScope, $depth + 1, $visited);
        return $left !== null && $right !== null ? $left . $right : null;
    }
    if ($expr instanceof Node\Scalar\Encapsed) {
        $value = '';
        foreach ($expr->parts as $part) {
            if (!$part instanceof Node\Scalar\EncapsedStringPart) {
                return null;
            }
            $value .= $part->value;
        }
        return $value;
    }
    if ($expr instanceof Node\Expr\ConstFetch && $expr->name instanceof Node\Name) {
        $name = strtolower($prefixFq($expr->name->toString()));
        if ($name === 'directory_separator') {
            return '/';
        }
        $definition = $constantDefinitions[$name] ?? $constantDefinitions[strtolower($expr->name->toString())] ?? null;
        if (is_array($definition) && !isset($visited[$name])) {
            $visited[$name] = true;
            return $resolveLiteral($definition['expression'], $definition['class_scope'], $depth + 1, $visited);
        }
        return null;
    }
    if ($expr instanceof Node\Expr\ClassConstFetch && $expr->class instanceof Node\Name
        && $expr->name instanceof Node\Identifier) {
        $rawClass = strtolower($expr->class->toString());
        $owner = in_array($rawClass, ['self', 'static'], true)
            ? $classScope
            : $prefixFq($expr->class->toString());
        if ($owner === null) {
            return null;
        }
        if (strtolower($expr->name->toString()) === 'class') {
            return $owner;
        }
        $name = strtolower($owner . '::' . $expr->name->toString());
        $definition = $constantDefinitions[$name] ?? null;
        if (is_array($definition) && !isset($visited[$name])) {
            $visited[$name] = true;
            return $resolveLiteral($definition['expression'], $definition['class_scope'], $depth + 1, $visited);
        }
        return null;
    }
    if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name) {
        $rawName = strtolower(ltrim($expr->name->toString(), '\\'));
        $shortName = substr($rawName, strrpos('\\' . $rawName, '\\'));
        $args = $expr->args;
        if (in_array($shortName, ['plugin_dir_path', 'trailingslashit', 'untrailingslashit', 'dirname'], true)
            && isset($args[0])) {
            $value = $resolveLiteral($args[0]->value, $classScope, $depth + 1, $visited);
            if ($value === null) {
                return null;
            }
            if ($shortName === 'dirname' || $shortName === 'plugin_dir_path') {
                $directory = dirname(str_replace('\\', '/', $value));
                return ($directory === '.' ? '.' : $directory) . '/';
            }
            if ($shortName === 'trailingslashit') {
                return rtrim(str_replace('\\', '/', $value), '/') . '/';
            }
            return rtrim(str_replace('\\', '/', $value), '/');
        }
    }
    return null;
};

$hasPluginRootAnchor = null;
$hasPluginRootAnchor = static function (
    ?Node\Expr $expr,
    ?string $classScope = null,
    int $depth = 0,
    array $visited = [],
) use (&$hasPluginRootAnchor, &$constantDefinitions, $prefixFq): bool {
    if ($depth > 12 || $expr === null) {
        return false;
    }
    if ($expr instanceof Node\Scalar\MagicConst\File || $expr instanceof Node\Scalar\MagicConst\Dir) {
        return true;
    }
    if ($expr instanceof Node\Expr\BinaryOp\Concat) {
        return $hasPluginRootAnchor($expr->left, $classScope, $depth + 1, $visited)
            || $hasPluginRootAnchor($expr->right, $classScope, $depth + 1, $visited);
    }
    if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name) {
        $rawName = strtolower(ltrim($expr->name->toString(), '\\'));
        $shortName = substr($rawName, strrpos('\\' . $rawName, '\\'));
        if ($shortName === 'plugin_dir_path') {
            return true;
        }
        foreach ($expr->args as $arg) {
            if ($hasPluginRootAnchor($arg->value, $classScope, $depth + 1, $visited)) {
                return true;
            }
        }
    }
    if ($expr instanceof Node\Expr\ConstFetch && $expr->name instanceof Node\Name) {
        $name = strtolower($prefixFq($expr->name->toString()));
        $definition = $constantDefinitions[$name] ?? $constantDefinitions[strtolower($expr->name->toString())] ?? null;
        if (is_array($definition) && !isset($visited[$name])) {
            $visited[$name] = true;
            return $hasPluginRootAnchor($definition['expression'], $definition['class_scope'], $depth + 1, $visited);
        }
    }
    if ($expr instanceof Node\Expr\ClassConstFetch && $expr->class instanceof Node\Name
        && $expr->name instanceof Node\Identifier) {
        $owner = in_array(strtolower($expr->class->toString()), ['self', 'static'], true)
            ? $classScope
            : $prefixFq($expr->class->toString());
        $name = $owner !== null ? strtolower($owner . '::' . $expr->name->toString()) : '';
        $definition = $constantDefinitions[$name] ?? null;
        if (is_array($definition) && !isset($visited[$name])) {
            $visited[$name] = true;
            return $hasPluginRootAnchor($definition['expression'], $definition['class_scope'], $depth + 1, $visited);
        }
    }
    return false;
};

$normalizePluginRelativePath = static function (?string $value): ?string {
    if ($value === null) {
        return null;
    }
    $value = str_replace('\\', '/', $value);
    if ($value === '' || str_starts_with($value, '/') || preg_match('/^[A-Za-z]:/', $value)) {
        return null;
    }
    $parts = [];
    foreach (explode('/', $value) as $part) {
        if ($part === '' || $part === '.') {
            continue;
        }
        if ($part === '..') {
            if ($parts === []) {
                return null;
            }
            array_pop($parts);
            continue;
        }
        $parts[] = $part;
    }
    return $parts === [] ? '.' : implode('/', $parts);
};

$extractStringExpr = static function (?Node\Expr $expr, ?string $classScope = null) use ($resolveLiteral): array {
    $value = $resolveLiteral($expr, $classScope);
    return [$value ?? '', $value === null];
};

$extractInclude = static function (Node\Expr $expr, ?string $classScope) use (
    $resolveLiteral,
    $hasPluginRootAnchor,
    $normalizePluginRelativePath,
    $printer,
): array {
    $target = $resolveLiteral($expr->expr, $classScope);
    $anchored = $hasPluginRootAnchor($expr->expr, $classScope);
    $normalized = $anchored ? $normalizePluginRelativePath($target) : null;
    if ($target === null) {
        $status = 'dynamic_unresolved';
    } elseif (!$anchored) {
        $status = 'constant_relative_base_unknown';
    } elseif ($normalized === null) {
        $status = 'unsafe_or_out_of_root';
    } else {
        $status = 'resolved_plugin_relative';
    }
    $operation = match ($expr->type) {
        Node\Expr\Include_::TYPE_INCLUDE => 'include',
        Node\Expr\Include_::TYPE_INCLUDE_ONCE => 'include_once',
        Node\Expr\Include_::TYPE_REQUIRE => 'require',
        Node\Expr\Include_::TYPE_REQUIRE_ONCE => 'require_once',
        default => 'include_unknown',
    };
    return [
        'operation' => $operation,
        'target_path' => $normalized,
        'raw_expression' => substr($printer->prettyPrintExpr($expr->expr), 0, 1000),
        'resolution_status' => $status,
        'is_dynamic_unresolved' => $status !== 'resolved_plugin_relative',
        'line' => $expr->getStartLine(),
        'source_hash' => hash('sha256', $printer->prettyPrintExpr($expr)),
    ];
};

$extractCallback = static function (?Node\Expr $expr, ?string $clsFq) use ($prefixFq, $fileHash8, $printer, &$symbols): array {
    if ($expr === null) {
        return ['kind' => 'unknown', 'fqname' => null, 'raw' => ''];
    }
    if ($expr instanceof Node\Scalar\String_) {
        $raw = $expr->value;
        $fq = (str_contains($raw, '::') || str_contains($raw, '\\'))
            ? ltrim($raw, '\\')
            : $prefixFq($raw);
        return ['kind' => 'function', 'fqname' => $fq, 'raw' => $raw];
    }
    if ($expr instanceof Node\Expr\Array_ && count($expr->items) >= 2) {
        $first = $expr->items[0]->value ?? null;
        $second = $expr->items[1]->value ?? null;
        if ($second instanceof Node\Scalar\String_) {
            $method = $second->value;
            if ($first instanceof Node\Expr\Variable && $first->name === 'this' && $clsFq !== null) {
                return ['kind' => 'method', 'fqname' => $clsFq . '::' . $method, 'raw' => "[\$this, '{$method}']"];
            }
            if ($first instanceof Node\Expr\ClassConstFetch && $first->class instanceof Node\Name) {
                $cls = $first->class->isFullyQualified()
                    ? ltrim($first->class->toString(), '\\')
                    : $prefixFq($first->class->toString());
                if (in_array(strtolower($first->class->toString()), ['self', 'static'], true) && $clsFq !== null) {
                    $cls = $clsFq;
                }
                return ['kind' => 'method', 'fqname' => $cls . '::' . $method, 'raw' => "[{$first->class->toString()}::class, '{$method}']"];
            }
            if ($first instanceof Node\Scalar\String_) {
                $cls = str_contains($first->value, '\\')
                    ? ltrim($first->value, '\\')
                    : $prefixFq($first->value);
                return ['kind' => 'method', 'fqname' => $cls . '::' . $method, 'raw' => "['{$first->value}', '{$method}']"];
            }
        }
        return ['kind' => 'dynamic', 'fqname' => null, 'raw' => $printer->prettyPrintExpr($expr)];
    }
    if ($expr instanceof Node\Expr\Closure || $expr instanceof Node\Expr\ArrowFunction) {
        $startLine = $expr->getStartLine();
        $endLine = $expr->getEndLine();
        $fq = ($clsFq !== null ? $clsFq . '::' : 'closure::') . "closure_{$fileHash8}_{$startLine}";
        $symbols[] = [
            'fqname' => $fq,
            'type' => 'closure',
            'start_line' => $startLine,
            'end_line' => $endLine,
            'ast_hash' => hash('sha256', $printer->prettyPrintExpr($expr)),
            'superglobals' => [],
        ];
        return [
            'kind' => 'closure',
            'fqname' => $fq,
            'raw' => 'closure',
            'start_line' => $startLine,
            'end_line' => $endLine,
        ];
    }
    return ['kind' => 'dynamic', 'fqname' => null, 'raw' => $printer->prettyPrintExpr($expr)];
};

$extractArrayKv = static function (?Node\Expr $expr): array {
    $kv = [];
    if (!$expr instanceof Node\Expr\Array_) {
        return $kv;
    }
    foreach ($expr->items as $item) {
        if ($item !== null && $item->key instanceof Node\Scalar\String_) {
            $kv[$item->key->value] = $item->value;
        }
    }
    return $kv;
};

// Collect symbols, inheritance, hooks, calls, superglobals, and data flow assignments.
$visitor = new class(
    $prefixFq,
    $declarationFq,
    $printer,
    $extractStringExpr,
    $extractInclude,
    $extractCallback,
    $extractArrayKv,
    $symbols,
    $inheritance,
    $hooks,
    $calls,
    $includes,
    $superglobals,
) extends NodeVisitorAbstract {
    /** @var list<string|null> */
    private array $classStack = [];
    /** @var list<string|null> */
    private array $callerStack = [];
    /** @var array<string, list<array>> */
    private array $assignmentsByCaller = [];

    public function __construct(
        private $prefixFq,
        private $declarationFq,
        private Standard $printer,
        private $extractStringExpr,
        private $extractInclude,
        private $extractCallback,
        private $extractArrayKv,
        public array &$symbols,
        public array &$inheritance,
        public array &$hooks,
        public array &$calls,
        public array &$includes,
        public array &$superglobals,
    ) {}

    private function currentClass(): ?string {
        return $this->classStack ? end($this->classStack) : null;
    }

    private function currentCaller(): ?string {
        return $this->callerStack ? end($this->callerStack) : null;
    }

    public function enterNode(Node $node) {
        $prefixFq = $this->prefixFq;
        $printer = $this->printer;

        if ($node instanceof Node\Stmt\ClassLike) {
            if ($node->name) {
                $fq = ($this->declarationFq)($node->name->toString());
                $type = $node instanceof Node\Stmt\Trait_ ? 'trait' : ($node instanceof Node\Stmt\Interface_ ? 'interface' : 'class');
                $this->symbols[] = [
                    'fqname' => $fq,
                    'type' => $type,
                    'start_line' => $node->getStartLine(),
                    'end_line' => $node->getEndLine(),
                    'ast_hash' => hash('sha256', $printer->prettyPrint([$node])),
                    'superglobals' => [],
                ];
                if ($node instanceof Node\Stmt\Class_) {
                    if ($node->extends) {
                        $this->inheritance[] = ['child' => $fq, 'parent' => $prefixFq($node->extends->toString()), 'kind' => 'extends'];
                    }
                    foreach ($node->implements as $iface) {
                        $this->inheritance[] = ['child' => $fq, 'parent' => $prefixFq($iface->toString()), 'kind' => 'implements'];
                    }
                }
                foreach ($node->stmts ?? [] as $stmt) {
                    if ($stmt instanceof Node\Stmt\TraitUse) {
                        foreach ($stmt->traits as $trait) {
                            $this->inheritance[] = ['child' => $fq, 'parent' => $prefixFq($trait->toString()), 'kind' => 'use'];
                        }
                    }
                }
                $this->classStack[] = $fq;
            } else {
                $this->classStack[] = null;
            }
            return null;
        }

        if ($node instanceof Node\Stmt\ClassMethod) {
            $cls = $this->currentClass();
            $fq = ($cls !== null ? $cls . '::' : '') . $node->name->toString();
            $this->symbols[] = [
                'fqname' => $fq,
                'type' => 'method',
                'start_line' => $node->getStartLine(),
                'end_line' => $node->getEndLine(),
                'ast_hash' => hash('sha256', $printer->prettyPrint([$node])),
                'superglobals' => [],
            ];
            $this->callerStack[] = $fq;
            return null;
        }

        if ($node instanceof Node\Stmt\Function_) {
            $fq = ($this->declarationFq)($node->name->toString());
            $this->symbols[] = [
                'fqname' => $fq,
                'type' => 'function',
                'start_line' => $node->getStartLine(),
                'end_line' => $node->getEndLine(),
                'ast_hash' => hash('sha256', $printer->prettyPrint([$node])),
                'superglobals' => [],
            ];
            $this->callerStack[] = $fq;
            return null;
        }

        if ($node instanceof Node\Expr\Variable && is_string($node->name) && in_array($node->name, ['_GET', '_POST', '_REQUEST', '_FILES'], true)) {
            $this->superglobals[] = ['name' => '$' . $node->name, 'line' => $node->getStartLine()];
            return null;
        }

        $clsFq = $this->currentClass();
        $callerFq = $this->currentCaller();

        if ($node instanceof Node\Expr\Include_) {
            $this->includes[] = ($this->extractInclude)($node, $clsFq);
            return null;
        }

        if ($node instanceof Node\Expr\FuncCall && $node->name instanceof Node\Name) {
            $rawName = $node->name->toString();
            $fnName = strtolower(ltrim($rawName, '\\'));
            $args = $node->args;
            $srcHash = hash('sha256', $printer->prettyPrintExpr($node));

            if (in_array($fnName, ['add_action', 'add_filter'], true) && count($args) >= 2 && $args[0] instanceof Node\Arg && $args[1] instanceof Node\Arg) {
                [$hookName, $isDyn] = ($this->extractStringExpr)($args[0]->value, $clsFq);
                $cb = ($this->extractCallback)($args[1]->value, $clsFq);
                $this->hooks[] = [
                    'api' => $fnName,
                    'hook_name' => $hookName,
                    'is_dynamic_hook' => $isDyn,
                    'callback' => $cb,
                    'permission_callback' => null,
                    'line' => $node->getStartLine(),
                    'source_hash' => $srcHash,
                    'caller' => $callerFq,
                ];
            } elseif ($fnName === 'register_rest_route' && count($args) >= 3 && $args[0] instanceof Node\Arg && $args[1] instanceof Node\Arg && $args[2] instanceof Node\Arg) {
                [$restNs, ] = ($this->extractStringExpr)($args[0]->value, $clsFq);
                [$route, $isDyn] = ($this->extractStringExpr)($args[1]->value, $clsFq);
                $kv = ($this->extractArrayKv)($args[2]->value);
                $cb = ($this->extractCallback)($kv['callback'] ?? null, $clsFq);
                $permStr = null;
                if (isset($kv['permission_callback'])) {
                    $permCb = ($this->extractCallback)($kv['permission_callback'], $clsFq);
                    $permStr = ($permCb['raw'] ?? '') !== '' ? $permCb['raw'] : null;
                }
                $this->hooks[] = [
                    'api' => 'register_rest_route',
                    'hook_name' => trim(trim($restNs, '/') . '/' . ltrim($route, '/'), '/'),
                    'is_dynamic_hook' => $isDyn,
                    'callback' => $cb,
                    'permission_callback' => $permStr,
                    'line' => $node->getStartLine(),
                    'source_hash' => $srcHash,
                    'caller' => $callerFq,
                ];
            } elseif ($fnName === 'add_shortcode' && count($args) >= 2 && $args[0] instanceof Node\Arg && $args[1] instanceof Node\Arg) {
                [$tag, $isDyn] = ($this->extractStringExpr)($args[0]->value, $clsFq);
                $cb = ($this->extractCallback)($args[1]->value, $clsFq);
                $this->hooks[] = [
                    'api' => 'add_shortcode',
                    'hook_name' => $tag,
                    'is_dynamic_hook' => $isDyn,
                    'callback' => $cb,
                    'permission_callback' => null,
                    'line' => $node->getStartLine(),
                    'source_hash' => $srcHash,
                    'caller' => $callerFq,
                ];
            } elseif ($fnName === 'register_block_type' && count($args) >= 1 && $args[0] instanceof Node\Arg) {
                [$blockName, $isDyn] = ($this->extractStringExpr)($args[0]->value, $clsFq);
                $cb = ['kind' => 'unknown', 'fqname' => null, 'raw' => ''];
                if (count($args) >= 2 && $args[1] instanceof Node\Arg) {
                    $kv = ($this->extractArrayKv)($args[1]->value);
                    if (isset($kv['render_callback'])) {
                        $cb = ($this->extractCallback)($kv['render_callback'], $clsFq);
                    }
                }
                $this->hooks[] = [
                    'api' => 'register_block_type',
                    'hook_name' => $blockName,
                    'is_dynamic_hook' => $isDyn,
                    'callback' => $cb,
                    'permission_callback' => null,
                    'line' => $node->getStartLine(),
                    'source_hash' => $srcHash,
                    'caller' => $callerFq,
                ];
            }

            if ($callerFq !== null) {
                $isDynamicDispatch = in_array(
                    $fnName,
                    ['call_user_func', 'call_user_func_array', 'forward_static_call', 'forward_static_call_array'],
                    true,
                );
                $this->calls[] = [
                    'caller' => $callerFq,
                    'callee' => $isDynamicDispatch ? null : $prefixFq($rawName),
                    'raw_callee' => $rawName,
                    'arguments' => array_map(
                        function (Node\Arg $arg) use ($printer): string {
                            return $printer->prettyPrintExpr($arg->value);
                        },
                        $args,
                    ),
                    'line' => $node->getStartLine(),
                    'is_dynamic_unresolved' => $isDynamicDispatch,
                ];
            }
            return null;
        }

        if ($callerFq !== null && $node instanceof Node\Expr\MethodCall) {
            $varName = $node->var instanceof Node\Expr\Variable && is_string($node->var->name) ? '$' . $node->var->name : '$expr';
            if ($node->name instanceof Node\Identifier) {
                $method = $node->name->toString();
                if ($varName === '$this' && $clsFq !== null) {
                    $this->calls[] = [
                        'caller' => $callerFq,
                        'callee' => $clsFq . '::' . $method,
                        'raw_callee' => '$this->' . $method,
                        'arguments' => array_map(
                            function (Node\Arg $arg) use ($printer): string {
                                return $printer->prettyPrintExpr($arg->value);
                            },
                            $node->args,
                        ),
                        'line' => $node->getStartLine(),
                        'is_dynamic_unresolved' => false,
                    ];
                } else {
                    $this->calls[] = [
                        'caller' => $callerFq,
                        'callee' => null,
                        'raw_callee' => $varName . '->' . $method,
                        'arguments' => array_map(
                            function (Node\Arg $arg) use ($printer): string {
                                return $printer->prettyPrintExpr($arg->value);
                            },
                            $node->args,
                        ),
                        'line' => $node->getStartLine(),
                        'is_dynamic_unresolved' => $method === '__call',
                    ];
                }
            } else {
                $this->calls[] = [
                    'caller' => $callerFq,
                    'callee' => null,
                    'raw_callee' => $varName . '->$dynamic',
                    'line' => $node->getStartLine(),
                    'is_dynamic_unresolved' => true,
                ];
            }
            return null;
        }

        if ($callerFq !== null && $node instanceof Node\Expr\StaticCall) {
            $clsRaw = $node->class instanceof Node\Name ? $node->class->toString() : '$dynamic';
            $resolvedCls = null;
            if ($node->class instanceof Node\Name) {
                $resolvedCls = in_array(strtolower($clsRaw), ['self', 'static'], true) && $clsFq !== null
                    ? $clsFq
                    : $prefixFq($clsRaw);
            }
            if ($node->name instanceof Node\Identifier && $resolvedCls !== null) {
                $method = $node->name->toString();
                $this->calls[] = [
                    'caller' => $callerFq,
                    'callee' => $resolvedCls . '::' . $method,
                    'raw_callee' => $clsRaw . '::' . $method,
                    'arguments' => array_map(
                        function (Node\Arg $arg) use ($printer): string {
                            return $printer->prettyPrintExpr($arg->value);
                        },
                        $node->args,
                    ),
                    'line' => $node->getStartLine(),
                    'is_dynamic_unresolved' => false,
                ];
            } else {
                $this->calls[] = [
                    'caller' => $callerFq,
                    'callee' => null,
                    'raw_callee' => $clsRaw . '::$dynamic',
                    'line' => $node->getStartLine(),
                    'is_dynamic_unresolved' => true,
                ];
            }
        }

        // Intra-procedural data flow tracking: $var = ...
        if ($callerFq !== null && $node instanceof Node\Expr\Assign) {
            $target = $printer->prettyPrintExpr($node->var);
            $rhs = $printer->prettyPrintExpr($node->expr);
            $isSanitized = false;
            $sanitizer = null;

            if ($node->expr instanceof Node\Expr\FuncCall && $node->expr->name instanceof Node\Name) {
                $fnName = strtolower(ltrim($node->expr->name->toString(), '\\'));
                if (preg_match('/^(absint|intval|floatval|esc_html|esc_attr|sanitize_\w+|wp_kses)/', $fnName)) {
                    $isSanitized = true;
                    $sanitizer = $fnName;
                }
            }

            $this->assignmentsByCaller[$callerFq][] = [
                'target' => $target,
                'rhs' => $rhs,
                'line' => $node->getStartLine(),
                'is_sanitized' => $isSanitized,
                'sanitizer' => $sanitizer,
            ];
        }

        return null;
    }

    public function leaveNode(Node $node) {
        if ($node instanceof Node\Stmt\ClassLike) {
            array_pop($this->classStack);
        } elseif ($node instanceof Node\Stmt\ClassMethod || $node instanceof Node\Stmt\Function_) {
            $finishedCaller = array_pop($this->callerStack);
            if ($finishedCaller !== null && isset($this->assignmentsByCaller[$finishedCaller])) {
                foreach ($this->symbols as &$sym) {
                    if ($sym['fqname'] === $finishedCaller) {
                        $sym['assignments'] = $this->assignmentsByCaller[$finishedCaller];
                        break;
                    }
                }
                unset($this->assignmentsByCaller[$finishedCaller]);
            }
        }
        return null;
    }
};

$traverser = new NodeTraverser();
$traverser->addVisitor($visitor);
$traverser->traverse($ast);

    return [
        'engine' => 'nikic/php-parser-5',
        'file' => $file,
        'content_hash' => $contentHash,
        'ast_hash' => $astHash,
        'parse_errors' => count($errorHandler->getErrors()),
        'parse_error_messages' => array_map(
            static fn(PhpParser\Error $error): array => [
                'line' => $error->getStartLine(),
                'message' => substr($error->getMessage(), 0, 500),
            ],
            $errorHandler->getErrors(),
        ),
        'symbols' => $symbols,
        'inheritance' => $inheritance,
        'hooks' => $hooks,
        'calls' => $calls,
        'includes' => $includes,
        'superglobals' => $superglobals,
    ];
}

if ($argv[1] === '--worker') {
    ini_set('display_errors', '0');
    ini_set('log_errors', '1');
    error_reporting(E_ALL);
    $parserVersion = class_exists(Composer\InstalledVersions::class)
        ? (Composer\InstalledVersions::getPrettyVersion('nikic/php-parser') ?? 'unknown')
        : 'unknown';
    $handshake = [
        'frame_type' => 'handshake',
        'protocol_version' => '1.0.0',
        'php_version' => PHP_VERSION,
        'parser_version' => $parserVersion,
        'memory_limit' => (string)ini_get('memory_limit'),
        'cgroup_mode' => getenv('COG3_CGROUP_MODE') ?: 'php_memory_limit_only',
        'capabilities' => ['analyze_file_source_bytes', 'length_prefixed_json', 'no_plugin_execution'],
    ];
    try {
        FrameIO::writeFrame(
            STDOUT,
            json_encode($handshake, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE),
            FrameIO::MAX_RESPONSE_BYTES,
        );
    } catch (Throwable $exception) {
        error_log('PHP bridge handshake failed: ' . substr($exception->getMessage(), 0, 300));
        exit(3);
    }

    for ($requestCount = 0; $requestCount < 250; $requestCount++) {
        try {
            $payload = FrameIO::readFrame(STDIN, FrameIO::MAX_REQUEST_BYTES);
            if ($payload === null) {
                exit(0);
            }
            $request = json_decode($payload, true);
            $requestId = is_array($request) && is_string($request['request_id'] ?? null)
                ? $request['request_id']
                : null;
            $startedAt = hrtime(true);
            $errorCode = null;
            $errorMessage = null;
            $analysis = null;
            $status = 'error';

            $requestKeys = is_array($request) ? array_keys($request) : [];
            sort($requestKeys);
            $expectedRequestKeys = [
                'attempt', 'bytes', 'deadline_ms', 'operation', 'options', 'path', 'plugin',
                'protocol_version', 'request_id', 'sha256', 'source_b64',
            ];
            sort($expectedRequestKeys);
            if (!is_array($request) || $requestKeys !== $expectedRequestKeys) {
                $errorCode = 'E_BAD_REQUEST';
                $errorMessage = 'Request fields do not match the protocol schema.';
            } elseif (($request['protocol_version'] ?? null) !== '1.0.0') {
                $errorCode = 'E_PROTOCOL_MISMATCH';
                $errorMessage = 'Invalid or unsupported request protocol.';
            } elseif (($request['operation'] ?? null) !== 'analyze_file') {
                $errorCode = 'E_BAD_REQUEST';
                $errorMessage = 'Unsupported bridge operation.';
            } elseif (!is_string($requestId) || !preg_match('/^req_[a-f0-9]{32}$/', $requestId)) {
                $errorCode = 'E_BAD_REQUEST';
                $errorMessage = 'Invalid request_id.';
            } else {
                $plugin = $request['plugin'] ?? null;
                $relativePath = $request['path'] ?? null;
                $sourceBase64 = $request['source_b64'] ?? null;
                $byteCount = $request['bytes'] ?? null;
                $sourceHash = $request['sha256'] ?? null;
                $deadline = $request['deadline_ms'] ?? null;
                $safePath = is_string($relativePath)
                    && $relativePath !== ''
                    && !str_contains($relativePath, '\\')
                    && !str_starts_with($relativePath, '/')
                    && !preg_match('/^[A-Za-z]:/', $relativePath)
                    && !preg_match('#(^|/)(?:\.|\.\.)(?:/|$)#', $relativePath)
                    && str_ends_with(strtolower($relativePath), '.php');
                $validIdentity = is_array($plugin)
                    && count($plugin) === 2
                    && isset($plugin['slug'], $plugin['version'])
                    && is_string($plugin['slug'] ?? null)
                    && $plugin['slug'] !== ''
                    && strlen($plugin['slug']) <= 128
                    && is_string($plugin['version'] ?? null)
                    && $plugin['version'] !== ''
                    && strlen($plugin['version']) <= 128;
                $options = $request['options'] ?? null;
                if (!$validIdentity || !$safePath || !is_string($sourceBase64)
                    || !is_int($byteCount) || $byteCount < 0 || $byteCount > 12582912
                    || !is_int($request['attempt'] ?? null) || $request['attempt'] < 1
                    || !is_string($sourceHash) || !preg_match('/^[a-f0-9]{64}$/', $sourceHash)
                    || !is_int($deadline) || $deadline < 100 || $deadline > 30000
                    || !is_array($options) || $options !== []) {
                    $errorCode = 'E_BAD_REQUEST';
                    $errorMessage = 'Request fields do not match the analyze_file contract.';
                } else {
                    $source = base64_decode($sourceBase64, true);
                    if ($source === false || strlen($source) !== $byteCount) {
                        $errorCode = 'E_BAD_REQUEST';
                        $errorMessage = 'source_b64 and bytes do not match.';
                    } elseif (!hash_equals($sourceHash, hash('sha256', $source))) {
                        $errorCode = 'E_HASH_MISMATCH';
                        $errorMessage = 'Source SHA-256 does not match the request.';
                    } else {
                        try {
                            $analysis = parse_php_source($relativePath, $source, $parser, $printer, $finder);
                            if (isset($analysis['error']) && !isset($analysis['symbols'])) {
                                $errorCode = 'E_PHP_FATAL';
                                $errorMessage = substr((string)$analysis['error'], 0, 500);
                            } elseif (($analysis['parse_errors'] ?? 0) > 0) {
                                $status = 'partial';
                                $errorCode = 'E_PARSE_SYNTAX';
                                $errorMessage = 'PHP parser reported one or more syntax errors.';
                            } else {
                                $status = 'ok';
                            }
                        } catch (Throwable $exception) {
                            $errorCode = 'E_PHP_FATAL';
                            $errorMessage = substr($exception->getMessage(), 0, 500);
                        }
                    }
                }
            }

            $response = [
                'protocol_version' => '1.0.0',
                'request_id' => $requestId,
                'status' => $status,
                'parser' => $parserVersion,
                'error_code' => $errorCode,
                'error' => $errorMessage,
                'timing_ms' => (int)((hrtime(true) - $startedAt) / 1000000),
                'analysis' => $analysis,
                'memory_usage_bytes' => memory_get_usage(true),
                'memory_peak_bytes' => memory_get_peak_usage(true),
            ];
            FrameIO::writeFrame(
                STDOUT,
                json_encode($response, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE),
                FrameIO::MAX_RESPONSE_BYTES,
            );
        } catch (BridgeFrameException $exception) {
            error_log($exception->errorCode . ': ' . substr($exception->getMessage(), 0, 300));
            exit(4);
        } catch (Throwable $exception) {
            error_log('E_PHP_FATAL: ' . substr($exception->getMessage(), 0, 300));
            exit(5);
        }
    }
    exit(0);
}

$file = $argv[1];
$output = parse_single_php_file($file, $parser, $printer, $finder);
if (isset($output['error'])) {
    fwrite(STDERR, $output['error'] . "\n");
    exit(1);
}
fwrite(STDOUT, json_encode($output, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n");
