<?php
declare(strict_types=1);

namespace WpAuditor\Slicing;

use PhpParser\Node;
use PhpParser\NodeFinder;

final class BackwardSlicer {
    private NodeFinder $finder;

    public function __construct() {
        $this->finder = new NodeFinder();
    }

    /**
     * @param list<string> $sourceLines
     * @return array{status: string, reason: ?string, lines: list<array{file: string, line: int, source_line: string, role: string}>}
     */
    public function slice(Node\FunctionLike $function, Node $sink, string $file, array $sourceLines, int $maxLines = 35): array {
        $statements = $function->getStmts() ?? [];
        if ($statements === []) {
            return ['status' => 'incomplete', 'reason' => 'function_body_unavailable', 'lines' => []];
        }
        $sinkStatement = $this->findContainingStatement($statements, $sink);
        if ($sinkStatement === null) {
            return ['status' => 'incomplete', 'reason' => 'sink_statement_not_found', 'lines' => []];
        }

        $included = [$sinkStatement->getStartLine() => ['node' => $sinkStatement, 'role' => 'sink']];
        $relevant = $this->readVariables($sink);
        $this->collectBackward($statements, $sink->getStartLine(), $relevant, $included);

        $lineRoles = [];
        $signatureEnd = $function->getStmts()[0]->getStartLine() ?? $function->getEndLine();
        for ($line = $function->getStartLine(); $line < $signatureEnd; $line++) {
            $lineRoles[$line] = 'signature';
        }
        foreach ($included as $entry) {
            $node = $entry['node'];
            $role = $entry['role'];
            $end = $node->getEndLine();
            if ($node instanceof Node\Stmt\If_) {
                $end = $node->cond->getEndLine();
            }
            for ($line = $node->getStartLine(); $line <= $end; $line++) {
                $lineRoles[$line] = $line === $node->getStartLine() ? $role : 'continuation';
            }
        }
        ksort($lineRoles);
        $sliceLines = [];
        foreach ($lineRoles as $line => $role) {
            $text = $sourceLines[$line - 1] ?? null;
            if (!is_string($text)) {
                continue;
            }
            $sliceLines[] = ['file' => $file, 'line' => $line, 'source_line' => $text, 'role' => $role];
        }

        $unsupported = $this->unsupportedConstruct($statements);
        $reason = $unsupported;
        if (count($sliceLines) > $maxLines) {
            $sliceLines = array_slice($sliceLines, 0, $maxLines);
            $reason = 'slice_line_limit_reached';
        }
        return [
            'status' => $reason === null ? 'complete' : 'incomplete',
            'reason' => $reason,
            'lines' => $sliceLines,
        ];
    }

    private function findContainingStatement(array $statements, Node $target): ?Node\Stmt {
        $matches = [];
        foreach ($statements as $statement) {
            if ($statement->getStartLine() > $target->getStartLine() || $statement->getEndLine() < $target->getEndLine()) {
                continue;
            }
            $nested = [];
            if ($statement instanceof Node\Stmt\If_) {
                $nested = array_merge($statement->stmts, $statement->else?->stmts ?? []);
                foreach ($statement->elseifs as $elseif) {
                    $nested = array_merge($nested, $elseif->stmts);
                }
            } elseif (property_exists($statement, 'stmts') && is_array($statement->stmts)) {
                $nested = $statement->stmts;
            }
            $child = $this->findContainingStatement($nested, $target);
            $matches[] = $child ?? $statement;
        }
        if ($matches === []) {
            return null;
        }
        usort($matches, static fn(Node\Stmt $a, Node\Stmt $b): int =>
            ($a->getEndLine() - $a->getStartLine()) <=> ($b->getEndLine() - $b->getStartLine())
        );
        return $matches[0];
    }

    /**
     * @param array<string, true> $relevant
     * @param array<int, array{node: Node\Stmt, role: string}> $included
     */
    private function collectBackward(array $statements, int $sinkLine, array &$relevant, array &$included): void {
        for ($index = count($statements) - 1; $index >= 0; $index--) {
            $statement = $statements[$index];
            if ($statement->getStartLine() > $sinkLine) {
                continue;
            }
            if ($statement instanceof Node\Stmt\If_) {
                $before = count($included);
                $this->collectBackward($statement->stmts, $sinkLine, $relevant, $included);
                if ($statement->else !== null) {
                    $this->collectBackward($statement->else->stmts, $sinkLine, $relevant, $included);
                }
                foreach ($statement->elseifs as $elseif) {
                    $this->collectBackward($elseif->stmts, $sinkLine, $relevant, $included);
                }
                $isGuard = $this->containsSecurityGuard($statement);
                if (count($included) > $before || $isGuard) {
                    $included[$statement->getStartLine()] = ['node' => $statement, 'role' => $isGuard ? 'control' : 'dependency'];
                    $this->addVariables($relevant, $this->readVariables($statement->cond));
                }
                continue;
            }
            if ($this->containsSecurityGuard($statement)) {
                $included[$statement->getStartLine()] = ['node' => $statement, 'role' => 'control'];
            }
            if ($statement instanceof Node\Stmt\Expression && $statement->expr instanceof Node\Expr\Assign) {
                $assigned = $this->rootVariable($statement->expr->var);
                if ($assigned !== null && isset($relevant[$assigned])) {
                    $included[$statement->getStartLine()] = ['node' => $statement, 'role' => 'dependency'];
                    if ($statement->expr->var instanceof Node\Expr\Variable) {
                        unset($relevant[$assigned]);
                    }
                    $this->addVariables($relevant, $this->readVariables($statement->expr->expr));
                }
            }
        }
    }

    private function containsSecurityGuard(Node $node): bool {
        foreach ($this->finder->findInstanceOf($node, Node\Expr\FuncCall::class) as $call) {
            if (!$call->name instanceof Node\Name) {
                continue;
            }
            if (in_array(strtolower($call->name->toString()), [
                'current_user_can', 'wp_verify_nonce', 'check_ajax_referer', 'check_admin_referer', 'wp_die',
            ], true)) {
                return true;
            }
        }
        return false;
    }

    /** @return array<string, true> */
    private function readVariables(Node $node): array {
        $variables = [];
        foreach ($this->finder->findInstanceOf($node, Node\Expr\Variable::class) as $variable) {
            if (is_string($variable->name) && $variable->name !== 'this') {
                $variables['$' . $variable->name] = true;
            }
        }
        return $variables;
    }

    /** @param array<string, true> $target @param array<string, true> $source */
    private function addVariables(array &$target, array $source): void {
        foreach ($source as $name => $_) {
            $target[$name] = true;
        }
    }

    private function rootVariable(Node\Expr $expression): ?string {
        while ($expression instanceof Node\Expr\ArrayDimFetch) {
            $expression = $expression->var;
        }
        return $expression instanceof Node\Expr\Variable && is_string($expression->name)
            ? '$' . $expression->name
            : null;
    }

    private function unsupportedConstruct(array $statements): ?string {
        $unsupported = [
            Node\Stmt\For_::class,
            Node\Stmt\Foreach_::class,
            Node\Stmt\While_::class,
            Node\Stmt\Do_::class,
            Node\Stmt\Switch_::class,
            Node\Stmt\TryCatch::class,
        ];
        foreach ($unsupported as $class) {
            if ($this->finder->findInstanceOf($statements, $class) !== []) {
                return 'unsupported_control_flow_in_slice_scope';
            }
        }
        return null;
    }
}