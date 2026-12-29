<?php
declare(strict_types=1);

namespace WpAudit;

use PhpParser\Node;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Function_;
use PhpParser\Node\Stmt\Return_;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\NameResolver;
use PhpParser\NodeVisitorAbstract;
use PhpParser\Parser;
use PhpParser\ParserFactory;

final class SymbolVisitor extends NodeVisitorAbstract
{
    public string $file = '';
    /** @var array<string,array<string,mixed>> */
    public array $functions = [];
    /** @var array<string,array<string,mixed>> */
    public array $methods = [];
    /** @var array<string,array<string,mixed>> */
    public array $closureAssignments = [];
    /** @var string[] */
    private array $classStack = [];

    public function enterNode(Node $node)
    {
        if ($node instanceof Class_) {
            $this->classStack[] = $this->resolvedName($node);
        } elseif ($node instanceof Function_) {
            $name = $this->resolvedName($node);
            if ($name !== '') {
                $this->functions[strtolower($name)] = [
                    'node' => $node,
                    'stmts' => $node->stmts ?? [],
                    'params' => SymbolIndex::paramNames($node->params),
                    'name' => $name,
                    'file' => $this->file,
                    'class' => null,
                ];
            }
        } elseif ($node instanceof ClassMethod) {
            $class = end($this->classStack) ?: '';
            $method = $node->name->toString();
            if ($class !== '') {
                $this->methods[strtolower($class . '::' . $method)] = [
                    'node' => $node,
                    'stmts' => $node->stmts ?? [],
                    'params' => SymbolIndex::paramNames($node->params),
                    'name' => $class . '::' . $method,
                    'file' => $this->file,
                    'class' => $class,
                ];
            }
        } elseif ($node instanceof Assign && $node->var instanceof Variable && is_string($node->var->name)
            && ($node->expr instanceof Closure || $node->expr instanceof ArrowFunction)) {
            $this->closureAssignments[$node->var->name] = [
                'node' => $node->expr,
                'file' => $this->file,
                'class' => end($this->classStack) ?: null,
            ];
        }
        return null;
    }

    public function leaveNode(Node $node)
    {
        if ($node instanceof Class_) {
            array_pop($this->classStack);
        }
        return null;
    }

    private function resolvedName(Node $node): string
    {
        if (isset($node->namespacedName) && $node->namespacedName instanceof Node\Name) {
            return ltrim($node->namespacedName->toString(), '\\');
        }
        if (isset($node->name) && $node->name instanceof Node\Identifier) {
            return $node->name->toString();
        }
        return '';
    }
}

final class SymbolIndex
{
    /** @var array<string,array<string,mixed>> */
    public array $functions = [];
    /** @var array<string,array<string,mixed>> */
    public array $methods = [];
    /** @var array<string,array<string,mixed>> */
    public array $closureAssignments = [];
    /** @var EntryPoint[] */
    public array $entryPoints = [];
    /** @var array<int,array<string,mixed>> */
    public array $settingsRegistrations = [];
    /** @var array<string,array<int,array<string,mixed>>> */
    public array $settingsByOption = [];
    /** @var string[] */
    public array $files = [];
    /** @var array<int,array{file:string,error:string}> */
    public array $parseErrors = [];
    /** @var array<string,string[]> */
    private array $sourceLines = [];
    private Parser $parser;
    private string $baseDir;

    public function __construct(string $baseDir)
    {
        $this->baseDir = rtrim($baseDir, DIRECTORY_SEPARATOR);
        $this->parser = (new ParserFactory())->createForNewestSupportedVersion();
    }

    public function parseDirectory(): void
    {
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($this->baseDir, \FilesystemIterator::SKIP_DOTS)
        );
        foreach ($iterator as $fileInfo) {
            /** @var \SplFileInfo $fileInfo */
            if (!$fileInfo->isFile() || strtolower($fileInfo->getExtension()) !== 'php') {
                continue;
            }
            $path = $fileInfo->getPathname();
            $rel = $this->relative($path);
            $parts = explode('/', str_replace('\\', '/', $rel));
            if (array_intersect($parts, ['vendor', 'node_modules', '.git'])) {
                continue;
            }
            if ($fileInfo->getSize() > 2_000_000) {
                continue;
            }
            $code = (string)file_get_contents($path);
            $this->files[] = $rel;
            $this->sourceLines[$rel] = explode("\n", $code);
            try {
                $stmts = $this->parser->parse($code);
            } catch (\Throwable $e) {
                $this->parseErrors[] = ['file' => $rel, 'error' => $e->getMessage()];
                continue;
            }
            if ($stmts === null) {
                continue;
            }
            $symbols = new SymbolVisitor();
            $symbols->file = $rel;
            $indexer = new EntryPointIndexer();
            $indexer->file = $rel;
            $traverser = new NodeTraverser();
            $traverser->addVisitor(new NameResolver(null, ['replaceNodes' => true]));
            $traverser->addVisitor($symbols);
            $traverser->addVisitor($indexer);
            try {
                $traverser->traverse($stmts);
            } catch (\Throwable $e) {
                $this->parseErrors[] = ['file' => $rel, 'error' => $e->getMessage()];
                continue;
            }
            $this->functions += $symbols->functions;
            $this->methods += $symbols->methods;
            $this->closureAssignments += $symbols->closureAssignments;
            foreach ($indexer->entryPoints as $entry) {
                $this->entryPoints[] = $entry;
            }
            foreach ($indexer->settingsRegistrations as $registration) {
                $this->settingsRegistrations[] = $registration;
                $option = $registration['option_name'] ?? null;
                if (is_string($option) && $option !== '') {
                    $this->settingsByOption[$option][] = $registration;
                }
            }
        }
        sort($this->files);
    }

    /**
     * @param array<string,mixed> $callback
     * @return array<string,mixed>|null symbol: node, stmts, params, name, file, class
     */
    public function resolveCallback(array $callback): ?array
    {
        $type = (string)($callback['type'] ?? 'unresolved');
        if ($type === 'function') {
            $name = strtolower(ltrim((string)($callback['name'] ?? ''), '\\'));
            if (isset($this->functions[$name])) {
                return $this->functions[$name];
            }
            $matches = [];
            foreach ($this->functions as $key => $symbol) {
                if (str_ends_with($key, '\\' . $name)) {
                    $matches[] = $symbol;
                }
            }
            return count($matches) === 1 ? $matches[0] : null;
        }
        if ($type === 'method') {
            $class = (string)($callback['class'] ?? '');
            $method = (string)($callback['method'] ?? '');
            if ($class !== '' && $method !== '') {
                $key = strtolower(ltrim($class, '\\') . '::' . $method);
                if (isset($this->methods[$key])) {
                    return $this->methods[$key];
                }
                // Short class name vs namespaced definition.
                $matches = [];
                foreach ($this->methods as $k => $symbol) {
                    if (str_ends_with($k, '\\' . $key) || str_ends_with($k, '::' . strtolower($method)) && str_contains($k, strtolower($class))) {
                        $matches[] = $symbol;
                    }
                }
                if (count($matches) === 1) {
                    return $matches[0];
                }
            }
            $byName = $this->findMethods($method);
            return count($byName) === 1 ? $byName[0] : null;
        }
        if ($type === 'closure' && isset($callback['node'])) {
            return $this->closureSymbol($callback['node'], (string)($callback['file'] ?? ''), $callback['class'] ?? null);
        }
        if ($type === 'variable') {
            $name = (string)($callback['name'] ?? '');
            if (isset($this->closureAssignments[$name])) {
                $found = $this->closureAssignments[$name];
                return $this->closureSymbol($found['node'], (string)$found['file'], $found['class'] ?? null);
            }
        }
        return null;
    }

    /** @return array<int,array<string,mixed>> */
    public function findMethods(string $method): array
    {
        $out = [];
        $suffix = '::' . strtolower($method);
        foreach ($this->methods as $key => $symbol) {
            if (str_ends_with($key, $suffix)) {
                $out[] = $symbol;
            }
        }
        return $out;
    }

    public function slice(string $file, int $line, int $radius = 3): string
    {
        $lines = $this->sourceLines[$file] ?? [];
        if ($lines === []) {
            return $file . ':' . $line;
        }
        $start = max(1, $line - $radius);
        $end = min(count($lines), $line + $radius);
        $out = [$file . ':' . $line];
        for ($i = $start; $i <= $end; $i++) {
            $marker = $i === $line ? '>' : ' ';
            $out[] = $marker . ' ' . $i . ': ' . rtrim($lines[$i - 1]);
        }
        return implode("\n", $out);
    }

    /** @param Node\Param[] $params @return string[] */
    public static function paramNames(array $params): array
    {
        $out = [];
        foreach ($params as $param) {
            if ($param->var instanceof Variable && is_string($param->var->name)) {
                $out[] = $param->var->name;
            } else {
                $out[] = 'arg' . count($out);
            }
        }
        return $out;
    }

    /** @return array<string,mixed> */
    private function closureSymbol(Node $node, string $file, ?string $class): array
    {
        if ($node instanceof ArrowFunction) {
            return [
                'node' => $node,
                'stmts' => [new Return_($node->expr)],
                'params' => self::paramNames($node->params),
                'name' => 'closure',
                'file' => $file,
                'class' => $class,
            ];
        }
        /** @var Closure $node */
        return [
            'node' => $node,
            'stmts' => $node->stmts,
            'params' => self::paramNames($node->params),
            'name' => 'closure',
            'file' => $file,
            'class' => $class,
        ];
    }

    private function relative(string $path): string
    {
        $rel = str_starts_with($path, $this->baseDir)
            ? ltrim(substr($path, strlen($this->baseDir)), DIRECTORY_SEPARATOR)
            : basename($path);
        return str_replace('\\', '/', $rel);
    }
}
