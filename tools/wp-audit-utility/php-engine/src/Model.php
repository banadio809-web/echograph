<?php
declare(strict_types=1);

namespace WpAudit;

use PhpParser\Node;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;

enum Privilege: string
{
    case Unauth = 'unauth';
    case Subscriber = 'subscriber';
    case Contributor = 'contributor';
    case Author = 'author';
    case Editor = 'editor';
    case ShopManager = 'shop_manager';
    case Admin = 'admin';

    public function rank(): int
    {
        return match ($this) {
            self::Unauth => 0,
            self::Subscriber => 1,
            self::Contributor => 2,
            self::Author => 3,
            self::Editor => 4,
            self::ShopManager => 5,
            self::Admin => 6,
        };
    }

    public static function fromRank(int $rank): self
    {
        return match (max(0, min(6, $rank))) {
            0 => self::Unauth,
            1 => self::Subscriber,
            2 => self::Contributor,
            3 => self::Author,
            4 => self::Editor,
            5 => self::ShopManager,
            default => self::Admin,
        };
    }
}

final class EntryPoint
{
    /**
     * @param array<string,mixed> $callback
     * @param array<string,mixed>|null $permissionCallback
     * @param array<string,mixed> $extra
     */
    public function __construct(
        public string $kind,
        public string $hook,
        public array $callback,
        public string $file,
        public int $line,
        public ?array $permissionCallback = null,
        public array $extra = [],
    ) {
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        return [
            'kind' => $this->kind,
            'hook' => $this->hook,
            'file' => $this->file,
            'line' => $this->line,
            'callback' => [
                'type' => $this->callback['type'] ?? 'unresolved',
                'name' => $this->callback['name'] ?? null,
                'class' => $this->callback['class'] ?? null,
                'method' => $this->callback['method'] ?? null,
            ],
            'permission_callback' => $this->permissionCallback === null ? null : [
                'type' => $this->permissionCallback['type'] ?? 'unresolved',
                'name' => $this->permissionCallback['name'] ?? null,
                'class' => $this->permissionCallback['class'] ?? null,
                'method' => $this->permissionCallback['method'] ?? null,
            ],
            'extra' => $this->extra,
        ];
    }
}

/**
 * Taint is typed by sink context. A sanitizer clears only the contexts it
 * actually neutralizes: esc_html does not make a value safe in href, and
 * sanitize_text_field does not make it safe in an attribute or in SQL.
 *
 * Shape: ['ctx' => [context => true], 'sources' => [label => true],
 *         'flags' => [flag => true], 'floor_rank' => int]
 * floor_rank is the lowest privilege that can supply the value. It matters
 * for shortcode attributes (contributor-supplied, unauth-rendered) and for
 * stored values (writer privilege, not reader privilege).
 */
final class Taint
{
    public const ALL = ['sql', 'html', 'attr', 'url', 'path', 'file', 'object', 'option', 'user', 'ssrf', 'authz'];

    /** @return array<string,mixed> */
    public static function clean(): array
    {
        return ['ctx' => [], 'sources' => [], 'flags' => [], 'floor_rank' => 0];
    }

    /** @return array<string,mixed> */
    public static function source(string $label, int $floorRank = 0, bool $stored = false): array
    {
        $ctx = [];
        foreach (self::ALL as $c) {
            $ctx[$c] = true;
        }
        return [
            'ctx' => $ctx,
            'sources' => [$label => true],
            'flags' => $stored ? ['stored' => true] : [],
            'floor_rank' => $floorRank,
        ];
    }

    /** @param array<string,mixed> ...$taints @return array<string,mixed> */
    public static function union(array ...$taints): array
    {
        $out = self::clean();
        $floor = null;
        foreach ($taints as $t) {
            if (empty($t['ctx'])) {
                continue;
            }
            $out['ctx'] += $t['ctx'];
            $out['sources'] += ($t['sources'] ?? []);
            $out['flags'] += ($t['flags'] ?? []);
            $floor = $floor === null ? (int)($t['floor_rank'] ?? 0) : min($floor, (int)($t['floor_rank'] ?? 0));
        }
        $out['floor_rank'] = $floor ?? 0;
        return $out;
    }

    /**
     * @param array<string,mixed> $taint
     * @param string[] $contexts
     * @return array<string,mixed>
     */
    public static function without(array $taint, array $contexts): array
    {
        foreach ($contexts as $c) {
            unset($taint['ctx'][$c]);
        }
        return $taint;
    }

    /** @param array<string,mixed> $taint @return array<string,mixed> */
    public static function authzOnly(array $taint): array
    {
        if (empty($taint['ctx'])) {
            return self::clean();
        }
        $taint['ctx'] = ['authz' => true];
        return $taint;
    }

    /** @param array<string,mixed> $taint @return array<string,mixed> */
    public static function withFlag(array $taint, string $flag): array
    {
        $taint['flags'][$flag] = true;
        return $taint;
    }

    /** @param array<string,mixed> $taint */
    public static function has(array $taint, string $context): bool
    {
        return !empty($taint['ctx'][$context]);
    }

    /** @param array<string,mixed> $taint */
    public static function isTainted(array $taint): bool
    {
        return !empty($taint['ctx']);
    }

    /** @param array<string,mixed> $taint @return string[] */
    public static function labels(array $taint): array
    {
        return array_keys($taint['sources'] ?? []);
    }
}

final class AstUtil
{
    public static function funcName(Node $node): ?string
    {
        if ($node instanceof FuncCall && $node->name instanceof Name) {
            return strtolower(ltrim($node->name->toString(), '\\'));
        }
        return null;
    }

    public static function methodName(Node $node): ?string
    {
        if (($node instanceof MethodCall || $node instanceof StaticCall) && $node->name instanceof Node\Identifier) {
            return strtolower($node->name->toString());
        }
        return null;
    }

    public static function staticClass(Node $node): ?string
    {
        if ($node instanceof StaticCall && $node->class instanceof Name) {
            return ltrim($node->class->toString(), '\\');
        }
        return null;
    }

    public static function literalString(?Node $node): ?string
    {
        return $node instanceof String_ ? $node->value : null;
    }

    public static function literalBool(?Node $node): ?bool
    {
        if ($node instanceof ConstFetch) {
            $n = $node->name->toLowerString();
            if ($n === 'true') {
                return true;
            }
            if ($n === 'false') {
                return false;
            }
        }
        return null;
    }

    /** @return array<string,Node> literal string key => value node */
    public static function arrayByKey(Array_ $node): array
    {
        $out = [];
        foreach ($node->items as $item) {
            if ($item === null || $item->key === null) {
                continue;
            }
            $key = self::literalString($item->key);
            if ($key !== null) {
                $out[$key] = $item->value;
            }
        }
        return $out;
    }

    public static function line(Node $node): int
    {
        return max(1, $node->getStartLine());
    }

    /** Concatenated literal string parts anywhere inside an expression. */
    public static function stringParts(?Node $node): string
    {
        if ($node === null) {
            return '';
        }
        $parts = [];
        $walk = static function (Node $n) use (&$walk, &$parts): void {
            if ($n instanceof String_) {
                $parts[] = $n->value;
            }
            if ($n instanceof Node\Scalar\EncapsedStringPart) {
                $parts[] = $n->value;
            }
            foreach ($n->getSubNodeNames() as $name) {
                $v = $n->$name;
                if ($v instanceof Node) {
                    $walk($v);
                } elseif (is_array($v)) {
                    foreach ($v as $item) {
                        if ($item instanceof Node) {
                            $walk($item);
                        }
                    }
                }
            }
        };
        $walk($node);
        return implode(' ', $parts);
    }
}
