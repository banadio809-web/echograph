<?php
declare(strict_types=1);

namespace WpAudit;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Scalar;
use PhpParser\Node\Stmt;
use PhpParser\NodeFinder;

/**
 * Pass 3: inter-procedural taint tracking with guard state.
 *
 * The walker carries three things through every statement:
 *  - env: variable => typed taint
 *  - guards: dominating guard set at this program point
 *  - guardVars: variable => guard facts, for $ok = current_user_can(...);
 *    if (!$ok) exit;
 *
 * Sinks are checked in RuleEngine at the moment the walker reaches them,
 * with the guard set that actually dominates that point. Local function
 * and method calls are analyzed inline with argument taint seeded into
 * parameters and call-site guards inherited. Depth cap 3, visited-set on
 * (symbol, taint signature, guard signature, entry) to stop recursion and
 * loop re-analysis from duplicating findings.
 */
final class TaintTracker
{
    /** @var array<string,array{rank:int,entry:string}> meta/option key => writer */
    private array $storeIndex = [];
    /** @var array<string,array<string,mixed>> property name => taint */
    private array $propertyTaint = [];
    /** @var array<int,array<string,mixed>> */
    private array $returnStack = [];
    /** @var array<string,array<string,mixed>> signature => return taint */
    private array $visited = [];

    public function __construct(
        private SymbolIndex $index,
        private RuleEngine $rules,
    ) {
    }

    /** @param array<string,array{rank:int,entry:string}> $storeIndex */
    public function setStoreIndex(array $storeIndex): void
    {
        $this->storeIndex = $storeIndex;
    }

    /**
     * @param array<string,mixed> $symbol
     * @param array<string,mixed> $seedGuards
     */
    public function analyzeEntry(EntryPoint $entry, array $symbol, array $seedGuards): void
    {
        $this->visited = [];
        $this->propertyTaint = [];
        $this->returnStack = [Taint::clean()];

        $env = [];
        $requestVars = [];
        $params = $symbol['params'] ?? [];
        if ($entry->kind === 'rest' && isset($params[0])) {
            $requestVars[] = $params[0];
        }
        if (($entry->kind === 'shortcode' || $entry->kind === 'block_render') && isset($params[0])) {
            // Attributes are written by a content author, rendered to anyone.
            $env[$params[0]] = Taint::source('shortcode $atts', 2);
            if (isset($params[1])) {
                $env[$params[1]] = Taint::source('shortcode $content', 2);
            }
        }
        $requestVars[] = 'request';

        $state = [
            'env' => $env,
            'guards' => $seedGuards,
            'guardVars' => [],
            'html' => 'body',
        ];
        $ctx = [
            'entry' => $entry,
            'file' => (string)($symbol['file'] ?? $entry->file),
            'depth' => 0,
            'class' => $symbol['class'] ?? null,
            'function_node' => $symbol['node'] ?? null,
            'function_name' => (string)($symbol['name'] ?? 'closure'),
            'request_vars' => $requestVars,
            'call_graph' => [[
                'file' => $entry->file,
                'line' => $entry->line,
                'function' => $entry->kind . ':' . $entry->hook,
            ]],
        ];
        $this->processStmts($symbol['stmts'] ?? [], $state, $ctx);
    }

    // ------------------------------------------------------------ statements

    /**
     * @param Node[] $stmts
     * @param array<string,mixed> $state
     * @param array<string,mixed> $ctx
     * @return array<string,mixed>
     */
    private function processStmts(array $stmts, array $state, array $ctx): array
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Stmt\InlineHTML) {
                $state['html'] = $this->htmlContext($stmt->value);
            } elseif ($stmt instanceof Stmt\Echo_) {
                $taints = [];
                foreach ($stmt->exprs as $expr) {
                    $taints[] = $this->evalExpr($expr, $state, $ctx);
                }
                $this->rules->checkEcho($taints, $this->ctxAt($ctx, $state, $stmt), 'echo');
            } elseif ($stmt instanceof Stmt\If_) {
                $state = $this->processIf($stmt, $state, $ctx);
            } elseif ($stmt instanceof Stmt\Foreach_) {
                $taint = $this->evalExpr($stmt->expr, $state, $ctx);
                $bodyState = $state;
                if ($stmt->valueVar instanceof Expr\Variable && is_string($stmt->valueVar->name)) {
                    $bodyState['env'][$stmt->valueVar->name] = $taint;
                }
                if ($stmt->keyVar instanceof Expr\Variable && is_string($stmt->keyVar->name)) {
                    $bodyState['env'][$stmt->keyVar->name] = $taint;
                }
                $state = $this->processLoopBody($stmt->stmts, $bodyState, $state, $ctx);
            } elseif ($stmt instanceof Stmt\While_) {
                $this->evalExpr($stmt->cond, $state, $ctx);
                $bodyState = $state;
                $bodyState['guards'] = GuardAnalyzer::mergeGuards($state['guards'], GuardAnalyzer::factsWhenTrue($stmt->cond, $state['guardVars']));
                $state = $this->processLoopBody($stmt->stmts, $bodyState, $state, $ctx);
            } elseif ($stmt instanceof Stmt\Do_) {
                $state = $this->processLoopBody($stmt->stmts, $state, $state, $ctx);
                $this->evalExpr($stmt->cond, $state, $ctx);
            } elseif ($stmt instanceof Stmt\For_) {
                foreach ($stmt->init as $expr) {
                    $this->evalExpr($expr, $state, $ctx);
                }
                foreach ($stmt->cond as $expr) {
                    $this->evalExpr($expr, $state, $ctx);
                }
                $state = $this->processLoopBody($stmt->stmts, $state, $state, $ctx);
                foreach ($stmt->loop as $expr) {
                    $this->evalExpr($expr, $state, $ctx);
                }
            } elseif ($stmt instanceof Stmt\Switch_) {
                $this->evalExpr($stmt->cond, $state, $ctx);
                $merged = $state;
                foreach ($stmt->cases as $case) {
                    if ($case->cond !== null) {
                        $caseState = $state;
                        $this->evalExpr($case->cond, $caseState, $ctx);
                    }
                    $caseOut = $this->processStmts($case->stmts, $state, $ctx);
                    $merged = $this->mergeStates($merged, $caseOut);
                }
                $merged['guards'] = $state['guards'];
                $state = $merged;
            } elseif ($stmt instanceof Stmt\TryCatch) {
                $tryOut = $this->processStmts($stmt->stmts, $state, $ctx);
                $merged = $tryOut;
                foreach ($stmt->catches as $catch) {
                    $catchOut = $this->processStmts($catch->stmts, $state, $ctx);
                    $merged = $this->mergeStates($merged, $catchOut);
                }
                $merged['guards'] = $state['guards'];
                if ($stmt->finally !== null) {
                    $merged = $this->processStmts($stmt->finally->stmts, $merged, $ctx);
                }
                $state = $merged;
            } elseif ($stmt instanceof Stmt\Return_) {
                if ($stmt->expr !== null) {
                    $taint = $this->evalExpr($stmt->expr, $state, $ctx);
                    $entryKind = ($ctx['entry'] ?? null) instanceof EntryPoint ? $ctx['entry']->kind : '';
                    if (in_array($entryKind, ['shortcode', 'block_render'], true) && (int)($ctx['depth'] ?? 0) === 0) {
                        // Shortcode/block return values are rendered output.
                        $this->rules->checkEcho([$taint], $this->ctxAt($ctx, $state, $stmt), 'return');
                    }
                    $top = count($this->returnStack) - 1;
                    if ($top >= 0) {
                        $this->returnStack[$top] = Taint::union($this->returnStack[$top], $taint);
                    }
                }
            } elseif ($stmt instanceof Stmt\Expression) {
                $this->evalExpr($stmt->expr, $state, $ctx);
                $state = $this->applyBareRefererCheck($stmt->expr, $state);
            } elseif ($stmt instanceof Stmt\Namespace_ || $stmt instanceof Stmt\Declare_) {
                if ($stmt->stmts !== null) {
                    $state = $this->processStmts($stmt->stmts, $state, $ctx);
                }
            } elseif ($stmt instanceof Stmt\Static_) {
                foreach ($stmt->vars as $var) {
                    if ($var->default !== null && $var->var instanceof Expr\Variable && is_string($var->var->name)) {
                        $state['env'][$var->var->name] = $this->evalExpr($var->default, $state, $ctx);
                    }
                }
            } elseif ($stmt instanceof Stmt\Unset_) {
                foreach ($stmt->vars as $var) {
                    if ($var instanceof Expr\Variable && is_string($var->name)) {
                        unset($state['env'][$var->name]);
                    }
                }
            } elseif ($stmt instanceof Stmt\Function_ || $stmt instanceof Stmt\Class_) {
                continue; // Declarations are indexed separately.
            } elseif (isset($stmt->stmts) && is_array($stmt->stmts)) {
                $state = $this->processStmts($stmt->stmts, $state, $ctx);
            }
        }
        return $state;
    }

    /**
     * @param array<string,mixed> $state
     * @param array<string,mixed> $ctx
     * @return array<string,mixed>
     */
    private function processIf(Stmt\If_ $node, array $state, array $ctx): array
    {
        $this->evalExpr($node->cond, $state, $ctx);
        $trueFacts = GuardAnalyzer::factsWhenTrue($node->cond, $state['guardVars']);
        $falseFacts = GuardAnalyzer::factsWhenFalse($node->cond, $state['guardVars']);

        $thenState = $state;
        $thenState['guards'] = GuardAnalyzer::mergeGuards($state['guards'], $trueFacts);
        $thenState = $this->applyAllowlist($thenState);
        $thenOut = $this->processStmts($node->stmts, $thenState, $ctx);

        $elseState = $state;
        $elseState['guards'] = GuardAnalyzer::mergeGuards($state['guards'], $falseFacts);
        $elseState = $this->applyAllowlist($elseState);

        if ($node->elseifs !== []) {
            $first = $node->elseifs[0];
            $synthetic = new Stmt\If_($first->cond, [
                'stmts' => $first->stmts,
                'elseifs' => array_slice($node->elseifs, 1),
                'else' => $node->else,
            ]);
            $elseOut = $this->processIf($synthetic, $elseState, $ctx);
            $hasElse = true;
        } elseif ($node->else !== null) {
            $elseOut = $this->processStmts($node->else->stmts, $elseState, $ctx);
            $hasElse = true;
        } else {
            $elseOut = $elseState;
            $hasElse = false;
        }

        $merged = $this->mergeStates($thenOut, $elseOut);
        $merged['guards'] = $state['guards'];
        $merged['html'] = $thenOut['html'] ?? $state['html'];

        // Early-exit dominance: the only way past this if is the branch
        // that did not exit, so its facts hold for everything after.
        if (!$hasElse && GuardAnalyzer::isExitStmts($node->stmts)) {
            $merged['guards'] = GuardAnalyzer::mergeGuards($state['guards'], $falseFacts);
            $merged = $this->applyAllowlist($merged);
        } elseif ($hasElse && $node->else !== null && GuardAnalyzer::isExitStmts($node->else->stmts)
            && !GuardAnalyzer::isExitStmts($node->stmts)) {
            $merged['guards'] = GuardAnalyzer::mergeGuards($state['guards'], $trueFacts);
            $merged = $this->applyAllowlist($merged);
        }
        // check_ajax_referer() inside a condition still dies on failure
        // unless the second argument is false.
        if ($this->containsDyingRefererCheck($node->cond)) {
            $merged['guards']['nonce'] = true;
            $merged['guards']['referer'] = true;
        }
        return $merged;
    }

    /**
     * Two passes so loop-carried taint ($x .= $_GET in iteration 1, sink in
     * iteration 2) is seen. RuleEngine dedupes identical sink hits.
     *
     * @param Node[] $stmts
     * @param array<string,mixed> $bodyState
     * @param array<string,mixed> $outerState
     * @param array<string,mixed> $ctx
     * @return array<string,mixed>
     */
    private function processLoopBody(array $stmts, array $bodyState, array $outerState, array $ctx): array
    {
        $first = $this->processStmts($stmts, $bodyState, $ctx);
        $secondIn = $this->mergeStates($bodyState, $first);
        $secondIn['guards'] = $bodyState['guards'];
        $second = $this->processStmts($stmts, $secondIn, $ctx);
        $merged = $this->mergeStates($outerState, $second);
        $merged['guards'] = $outerState['guards'];
        return $merged;
    }

    /**
     * @param array<string,mixed> $a
     * @param array<string,mixed> $b
     * @return array<string,mixed>
     */
    private function mergeStates(array $a, array $b): array
    {
        $env = $a['env'] ?? [];
        foreach (($b['env'] ?? []) as $var => $taint) {
            $env[$var] = isset($env[$var]) ? Taint::union($env[$var], $taint) : $taint;
        }
        $guardVars = $a['guardVars'] ?? [];
        foreach (($b['guardVars'] ?? []) as $var => $facts) {
            $guardVars[$var] = isset($guardVars[$var])
                ? GuardAnalyzer::mergeGuards($guardVars[$var], $facts)
                : $facts;
        }
        return [
            'env' => $env,
            'guards' => $a['guards'] ?? GuardAnalyzer::emptyGuards(),
            'guardVars' => $guardVars,
            'html' => $b['html'] ?? ($a['html'] ?? 'body'),
        ];
    }

    /** @param array<string,mixed> $state @return array<string,mixed> */
    private function applyAllowlist(array $state): array
    {
        foreach (array_keys($state['guards']['allowlist_vars'] ?? []) as $var) {
            if (isset($state['env'][$var])) {
                $state['env'][$var] = Taint::authzOnly($state['env'][$var]);
            }
        }
        return $state;
    }

    /**
     * Bare check_ajax_referer('action'); dies on failure, so it dominates
     * everything after it. Bare wp_verify_nonce(...); does not: its return
     * value is discarded. That asymmetry is a classic false-negative trap.
     *
     * @param array<string,mixed> $state
     * @return array<string,mixed>
     */
    private function applyBareRefererCheck(Node $expr, array $state): array
    {
        $call = null;
        if ($expr instanceof Expr\FuncCall) {
            $call = $expr;
        } elseif ($expr instanceof Expr\Assign && $expr->expr instanceof Expr\FuncCall) {
            $call = $expr->expr;
        }
        if ($call !== null && $this->isDyingRefererCheck($call)) {
            $state['guards']['nonce'] = true;
            $state['guards']['referer'] = true;
        }
        return $state;
    }

    private function containsDyingRefererCheck(Node $node): bool
    {
        $finder = new NodeFinder();
        foreach ($finder->findInstanceOf([$node], Expr\FuncCall::class) as $call) {
            if ($this->isDyingRefererCheck($call)) {
                return true;
            }
        }
        return false;
    }

    private function isDyingRefererCheck(Expr\FuncCall $call): bool
    {
        $name = AstUtil::funcName($call);
        $short = $name !== null && str_contains($name, '\\') ? substr($name, strrpos($name, '\\') + 1) : $name;
        if (!in_array($short, ['check_ajax_referer', 'check_admin_referer'], true)) {
            return false;
        }
        // check_ajax_referer($action, false) returns instead of dying.
        if (isset($call->args[1]) && AstUtil::literalBool($call->args[1]->value) === false) {
            return false;
        }
        return true;
    }

    private function htmlContext(string $html): string
    {
        $tail = substr($html, -600);
        if (preg_match('/<script\b[^>]*>[^<]*$/i', $tail)) {
            return 'script';
        }
        if (preg_match('/\b(?:href|src|action|formaction)\s*=\s*["\'][^"\']*$/i', $tail)) {
            return 'href';
        }
        if (preg_match('/<[a-z][^>]*\b[a-z-]+\s*=\s*["\'][^"\']*$/i', $tail)) {
            return 'attr';
        }
        if (preg_match('/<[a-z][^>]*$/i', $tail)) {
            return 'tag';
        }
        return 'body';
    }

    // ------------------------------------------------------------ expressions

    /**
     * @param array<string,mixed> $state
     * @param array<string,mixed> $ctx
     * @return array<string,mixed> taint of the expression value
     */
    private function evalExpr(Node $node, array &$state, array $ctx): array
    {
        if ($node instanceof Expr\Assign) {
            $taint = $this->evalExpr($node->expr, $state, $ctx);
            $this->assignTo($node->var, $taint, $state, $node->expr);
            return $taint;
        }
        if ($node instanceof Expr\AssignOp) {
            $rhs = $this->evalExpr($node->expr, $state, $ctx);
            $old = $this->evalExpr($node->var, $state, $ctx);
            $taint = $node instanceof Expr\AssignOp\Concat ? Taint::union($old, $rhs) : Taint::authzOnly(Taint::union($old, $rhs));
            $this->assignTo($node->var, $taint, $state, null);
            return $taint;
        }
        if ($node instanceof Expr\FuncCall) {
            return $this->evalFuncCall($node, $state, $ctx);
        }
        if ($node instanceof Expr\MethodCall) {
            return $this->evalMethodCall($node, $state, $ctx);
        }
        if ($node instanceof Expr\StaticCall) {
            return $this->evalStaticCall($node, $state, $ctx);
        }
        if ($node instanceof Expr\Variable) {
            if (is_string($node->name)) {
                $source = $this->superglobalSource($node->name, null);
                if ($source !== null) {
                    return $source;
                }
                if ($node->name === 'this') {
                    return Taint::clean();
                }
                return $state['env'][$node->name] ?? Taint::clean();
            }
            return $this->evalExpr($node->name, $state, $ctx);
        }
        if ($node instanceof Expr\ArrayDimFetch) {
            $root = $node;
            $firstKey = null;
            while ($root instanceof Expr\ArrayDimFetch) {
                if ($root->dim !== null) {
                    $firstKey = AstUtil::literalString($root->dim) ?? $firstKey;
                }
                $root = $root->var;
            }
            if ($root instanceof Expr\Variable && is_string($root->name)) {
                $source = $this->superglobalSource($root->name, $firstKey);
                if ($source !== null) {
                    if ($node->dim !== null) {
                        $this->evalExpr($node->dim, $state, $ctx);
                    }
                    return $source;
                }
            }
            $taint = $this->evalExpr($node->var, $state, $ctx);
            if ($node->dim !== null) {
                $taint = Taint::union($taint, $this->evalExpr($node->dim, $state, $ctx));
            }
            return $taint;
        }
        if ($node instanceof Expr\PropertyFetch) {
            $objectTaint = $this->evalExpr($node->var, $state, $ctx);
            $prop = $node->name instanceof Node\Identifier ? $node->name->toString() : '';
            return Taint::union($objectTaint, $this->propertyTaint[$prop] ?? Taint::clean());
        }
        if ($node instanceof Expr\StaticPropertyFetch) {
            $prop = $node->name instanceof Node\VarLikeIdentifier ? $node->name->toString() : '';
            return $this->propertyTaint['static:' . $prop] ?? Taint::clean();
        }
        if ($node instanceof Expr\BinaryOp\Concat || $node instanceof Expr\BinaryOp\Coalesce) {
            return Taint::union(
                $this->evalExpr($node->left, $state, $ctx),
                $this->evalExpr($node->right, $state, $ctx)
            );
        }
        if ($node instanceof Expr\Ternary) {
            $this->evalExpr($node->cond, $state, $ctx);
            $ifTaint = $node->if !== null ? $this->evalExpr($node->if, $state, $ctx) : $this->evalExpr($node->cond, $state, $ctx);
            return Taint::union($ifTaint, $this->evalExpr($node->else, $state, $ctx));
        }
        if ($node instanceof Expr\Cast\Int_ || $node instanceof Expr\Cast\Double || $node instanceof Expr\Cast\Bool_) {
            return Taint::authzOnly($this->evalExpr($node->expr, $state, $ctx));
        }
        if ($node instanceof Expr\Cast) {
            return $this->evalExpr($node->expr, $state, $ctx);
        }
        if ($node instanceof Scalar\Encapsed) {
            $taints = [];
            foreach ($node->parts as $part) {
                if (!$part instanceof Scalar\EncapsedStringPart) {
                    $taints[] = $this->evalExpr($part, $state, $ctx);
                }
            }
            return Taint::union(...$taints);
        }
        if ($node instanceof Expr\Array_) {
            $taints = [];
            foreach ($node->items as $item) {
                if ($item === null) {
                    continue;
                }
                if ($item->key !== null) {
                    $taints[] = $this->evalExpr($item->key, $state, $ctx);
                }
                $taints[] = $this->evalExpr($item->value, $state, $ctx);
            }
            return Taint::union(...$taints);
        }
        if ($node instanceof Expr\Match_) {
            $this->evalExpr($node->cond, $state, $ctx);
            $taints = [];
            foreach ($node->arms as $arm) {
                $taints[] = $this->evalExpr($arm->body, $state, $ctx);
            }
            return Taint::union(...$taints);
        }
        if ($node instanceof Expr\Include_) {
            $taint = $this->evalExpr($node->expr, $state, $ctx);
            $kind = match ($node->type) {
                Expr\Include_::TYPE_REQUIRE, Expr\Include_::TYPE_REQUIRE_ONCE => 'require',
                default => 'include',
            };
            $this->rules->checkInclude($kind, $taint, $this->ctxAt($ctx, $state, $node));
            return $taint;
        }
        if ($node instanceof Expr\Eval_) {
            $taint = $this->evalExpr($node->expr, $state, $ctx);
            $this->rules->checkEval($taint, $this->ctxAt($ctx, $state, $node));
            return $taint;
        }
        if ($node instanceof Expr\ShellExec) {
            $taints = [];
            foreach ($node->parts as $part) {
                if (!$part instanceof Scalar\EncapsedStringPart) {
                    $taints[] = $this->evalExpr($part, $state, $ctx);
                }
            }
            $taint = Taint::union(...$taints);
            $this->rules->checkFunction('shell_exec', [$node], [$taint], $this->ctxAt($ctx, $state, $node));
            return $taint;
        }
        if ($node instanceof Expr\Print_) {
            $taint = $this->evalExpr($node->expr, $state, $ctx);
            $this->rules->checkEcho([$taint], $this->ctxAt($ctx, $state, $node), 'print');
            return Taint::clean();
        }
        if ($node instanceof Expr\Exit_) {
            if ($node->expr !== null) {
                $taint = $this->evalExpr($node->expr, $state, $ctx);
                if (Taint::has($taint, 'html')) {
                    $this->rules->checkEcho([$taint], $this->ctxAt($ctx, $state, $node), 'wp_die/exit');
                }
            }
            return Taint::clean();
        }
        if ($node instanceof Expr\Throw_) {
            $this->evalExpr($node->expr, $state, $ctx);
            return Taint::clean();
        }
        if ($node instanceof Expr\New_) {
            [$argTaints] = $this->evalArgs($node->args, $state, $ctx);
            if ($node->class instanceof Node\Name) {
                $symbol = $this->index->resolveCallback([
                    'type' => 'method',
                    'class' => ltrim($node->class->toString(), '\\'),
                    'method' => '__construct',
                ]);
                if ($symbol !== null) {
                    $this->analyzeSymbol($symbol, $argTaints, $state, $ctx, $node);
                }
            }
            return Taint::union(...$argTaints);
        }
        if ($node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction) {
            // Merely creating a closure does not execute it. Call sites
            // ($fn(...), call_user_func($fn, ...), IIFEs) resolve and
            // analyze it below; a closure passed as a callback to an
            // unknown function is conservatively assumed to run.
            return Taint::clean();
        }
        if ($node instanceof Expr\Isset_ || $node instanceof Expr\Empty_
            || $node instanceof Expr\BooleanNot || $node instanceof Expr\Instanceof_) {
            foreach ($node->getSubNodeNames() as $name) {
                $v = $node->$name;
                if ($v instanceof Node && !$v instanceof Node\Name) {
                    $this->evalExpr($v, $state, $ctx);
                } elseif (is_array($v)) {
                    foreach ($v as $item) {
                        if ($item instanceof Node) {
                            $this->evalExpr($item, $state, $ctx);
                        }
                    }
                }
            }
            return Taint::clean();
        }
        if ($node instanceof Expr\BinaryOp) {
            $left = $this->evalExpr($node->left, $state, $ctx);
            $right = $this->evalExpr($node->right, $state, $ctx);
            $comparison = $node instanceof Expr\BinaryOp\Equal || $node instanceof Expr\BinaryOp\NotEqual
                || $node instanceof Expr\BinaryOp\Identical || $node instanceof Expr\BinaryOp\NotIdentical
                || $node instanceof Expr\BinaryOp\Smaller || $node instanceof Expr\BinaryOp\Greater
                || $node instanceof Expr\BinaryOp\SmallerOrEqual || $node instanceof Expr\BinaryOp\GreaterOrEqual
                || $node instanceof Expr\BinaryOp\BooleanAnd || $node instanceof Expr\BinaryOp\BooleanOr
                || $node instanceof Expr\BinaryOp\LogicalAnd || $node instanceof Expr\BinaryOp\LogicalOr
                || $node instanceof Expr\BinaryOp\LogicalXor || $node instanceof Expr\BinaryOp\Spaceship;
            return $comparison ? Taint::clean() : Taint::authzOnly(Taint::union($left, $right));
        }
        if ($node instanceof Expr\ErrorSuppress || $node instanceof Expr\UnaryMinus || $node instanceof Expr\UnaryPlus) {
            $taint = $this->evalExpr($node->expr, $state, $ctx);
            return $node instanceof Expr\ErrorSuppress ? $taint : Taint::authzOnly($taint);
        }
        if ($node instanceof Scalar\String_ || $node instanceof Scalar\LNumber || $node instanceof Scalar\DNumber
            || $node instanceof Expr\ConstFetch || $node instanceof Expr\ClassConstFetch
            || $node instanceof Scalar\MagicConst) {
            return Taint::clean();
        }
        // Generic fallback: union of child expression taints. Covers
        // pre/post inc, yield, clone, list, references, and future nodes.
        $taints = [];
        foreach ($node->getSubNodeNames() as $name) {
            $v = $node->$name;
            if ($v instanceof Node && !$v instanceof Stmt\Function_ && !$v instanceof Stmt\Class_) {
                $taints[] = $this->evalExpr($v, $state, $ctx);
            } elseif (is_array($v)) {
                foreach ($v as $item) {
                    if ($item instanceof Node) {
                        $taints[] = $this->evalExpr($item, $state, $ctx);
                    }
                }
            }
        }
        return Taint::union(...$taints);
    }

    /**
     * @param Node\Arg[] $args
     * @param array<string,mixed> $state
     * @param array<string,mixed> $ctx
     * @return array{0:array<int,array<string,mixed>>,1:Node[]}
     */
    private function evalArgs(array $args, array &$state, array $ctx): array
    {
        $taints = [];
        $nodes = [];
        foreach ($args as $arg) {
            $nodes[] = $arg->value;
            $taints[] = $arg->value instanceof Expr\VariadicPlaceholder
                ? Taint::clean()
                : $this->evalExpr($arg->value, $state, $ctx);
        }
        return [$taints, $nodes];
    }

    /**
     * @param array<string,mixed> $state
     * @param array<string,mixed> $ctx
     * @return array<string,mixed>
     */
    private function evalFuncCall(Expr\FuncCall $node, array &$state, array $ctx): array
    {
        $name = AstUtil::funcName($node);
        if ($name === null) {
            [$argTaints, $argNodes] = $this->evalArgs($node->args, $state, $ctx);
            // Closure variable / inline closure / IIFE: $fn(...) or
            // (function (...) { ... })(...). Resolve and analyze inline.
            $closureSymbol = $this->resolveClosureCallee($node->name, $state, $ctx);
            if ($closureSymbol !== null) {
                return $this->analyzeSymbol($closureSymbol, $argTaints, $state, $ctx, $node);
            }
            if ($node->name instanceof Expr\Variable && is_string($node->name->name) && isset($state['env'][$node->name->name])) {
                // Variable holding a locally-known closure that could not
                // be resolved (e.g. defined in another scope): still walk
                // the state env entry as taint pass-through below.
            }
            // Variable function: $fn(...) with tainted $fn is code execution.
            $fnTaint = $this->evalExpr($node->name, $state, $ctx);
            if (Taint::isTainted($fnTaint)) {
                $this->rules->checkFunction('call_user_func', $argNodes, array_merge([$fnTaint], $argTaints), $this->ctxAt($ctx, $state, $node));
            }
            return Taint::union($fnTaint, ...$argTaints);
        }
        $short = str_contains($name, '\\') ? substr($name, strrpos($name, '\\') + 1) : $name;
        [$argTaints, $argNodes] = $this->evalArgs($node->args, $state, $ctx);
        $union = Taint::union(...$argTaints);

        $this->rules->checkFunction($short, $argNodes, $argTaints, $this->ctxAt($ctx, $state, $node));

        // Sources and second-order loads.
        if ($short === 'file_get_contents' && isset($argNodes[0])) {
            $literal = AstUtil::stringParts($argNodes[0]);
            if (str_contains($literal, 'php://input')) {
                return Taint::source('php://input');
            }
            return $union;
        }
        $loadKeyIndex = ['get_option' => 0, 'get_site_option' => 0, 'get_transient' => 0,
            'get_post_meta' => 1, 'get_user_meta' => 1, 'get_comment_meta' => 1];
        if (isset($loadKeyIndex[$short])) {
            $key = isset($argNodes[$loadKeyIndex[$short]])
                ? AstUtil::literalString($argNodes[$loadKeyIndex[$short]])
                : null;
            if ($key !== null && isset($this->storeIndex[$key])) {
                $store = $this->storeIndex[$key];
                $storedTaint = Taint::source(
                    'stored:' . $key . ' via ' . $store['entry'],
                    $store['rank'],
                    true
                );
                if (!empty($store['settings_registrations'])) {
                    $storedTaint['flags']['registered_option_settings'] =
                        $store['settings_registrations'];
                    $storedTaint['flags']['registered_sanitizers'] = array_values(
                        array_filter(array_map(
                            static fn (array $registration): ?array =>
                                $registration['sanitize_callback'] ?? null,
                            $store['settings_registrations']
                        ))
                    );
                }
                return $storedTaint;
            }
            // Admin-set option/meta with no low-priv write path in this
            // plugin is not attacker-controlled. Key taint still flows.
            return isset($argTaints[$loadKeyIndex[$short]]) && Taint::isTainted($argTaints[$loadKeyIndex[$short]])
                ? $argTaints[$loadKeyIndex[$short]]
                : Taint::clean();
        }

        $sanitized = $this->applySanitizer($short, $union);
        if ($sanitized !== null) {
            return $sanitized;
        }
        if ($this->isCleanFunction($short)) {
            return Taint::clean();
        }
        if (($short === 'array_map' || $short === 'array_filter') && isset($argNodes[0], $argTaints[1])) {
            $callback = AstUtil::literalString($argNodes[0]);
            if ($callback !== null) {
                $cbSanitized = $this->applySanitizer(strtolower($callback), $argTaints[1]);
                if ($cbSanitized !== null) {
                    return $cbSanitized;
                }
                $symbol = $this->index->resolveCallback(['type' => 'function', 'name' => $callback]);
                if ($symbol !== null) {
                    return $this->analyzeSymbol($symbol, [$argTaints[1]], $state, $ctx, $node);
                }
            }
            if ($argNodes[0] instanceof Expr\Closure || $argNodes[0] instanceof Expr\ArrowFunction) {
                $symbol = $this->index->resolveCallback(['type' => 'closure', 'node' => $argNodes[0], 'file' => $ctx['file'], 'class' => $ctx['class'] ?? null]);
                if ($symbol !== null) {
                    return $this->analyzeSymbol($symbol, [$argTaints[1]], $state, $ctx, $node);
                }
            }
            return $argTaints[1];
        }
        if (($short === 'call_user_func' || $short === 'call_user_func_array') && isset($argNodes[0])) {
            $callback = AstUtil::literalString($argNodes[0]);
            if ($callback !== null && !Taint::isTainted($argTaints[0])) {
                $symbol = $this->index->resolveCallback(['type' => 'function', 'name' => $callback]);
                if ($symbol !== null) {
                    return $this->analyzeSymbol($symbol, array_slice($argTaints, 1), $state, $ctx, $node);
                }
            }
            if ($argNodes[0] instanceof Expr\Array_ && !Taint::isTainted($argTaints[0])) {
                $parsed = (new EntryPointIndexer())->parseCallback($argNodes[0]);
                $symbol = $this->index->resolveCallback($parsed);
                if ($symbol !== null) {
                    return $this->analyzeSymbol($symbol, array_slice($argTaints, 1), $state, $ctx, $node);
                }
            }
            if ($argNodes[0] instanceof Expr\Closure || $argNodes[0] instanceof Expr\ArrowFunction
                || $argNodes[0] instanceof Expr\Variable) {
                $closureSymbol = $this->resolveClosureCallee($argNodes[0], $state, $ctx);
                if ($closureSymbol !== null) {
                    $rest = $short === 'call_user_func_array' && isset($argNodes[1])
                        ? [$argTaints[1]]
                        : array_slice($argTaints, 1);
                    return $this->analyzeSymbol($closureSymbol, $rest, $state, $ctx, $node);
                }
            }
            return $union;
        }

        // Local function: analyze inline with seeded parameters.
        $symbol = $this->index->resolveCallback(['type' => 'function', 'name' => $name]);
        if ($symbol !== null) {
            return $this->analyzeSymbol($symbol, $argTaints, $state, $ctx, $node);
        }
        // Unknown function: conservative pass-through. wp_unslash, trim,
        // base64_decode, json_decode, sprintf all land here correctly.
        return $union;
    }

    /**
     * @param array<string,mixed> $state
     * @param array<string,mixed> $ctx
     * @return array<string,mixed>
     */
    private function evalMethodCall(Expr\MethodCall $node, array &$state, array $ctx): array
    {
        $method = AstUtil::methodName($node) ?? '';
        $objectVar = $node->var instanceof Expr\Variable && is_string($node->var->name) ? $node->var->name : null;
        $objectTaint = $this->evalExpr($node->var, $state, $ctx);
        [$argTaints, $argNodes] = $this->evalArgs($node->args, $state, $ctx);
        $union = Taint::union($objectTaint, ...$argTaints);

        $this->rules->checkMethod($objectVar, $method, $argNodes, $argTaints, $this->ctxAt($ctx, $state, $node));

        $requestMethods = ['get_param', 'get_params', 'get_json_params', 'get_body_params',
            'get_url_params', 'get_file_params', 'get_header', 'get_headers'];
        if (in_array($method, $requestMethods, true)
            && ($objectVar !== null && in_array($objectVar, $ctx['request_vars'] ?? [], true))) {
            $key = isset($argNodes[0]) ? AstUtil::literalString($argNodes[0]) : null;
            return Taint::source('$request->' . $method . '(' . ($key ?? '*') . ')');
        }
        if ($objectVar === 'wpdb' && $method === 'prepare') {
            $format = isset($argNodes[0]) ? AstUtil::stringParts($argNodes[0]) : '';
            $formatTaint = $argTaints[0] ?? Taint::clean();
            $formatWithoutEscapedPercents = str_replace('%%', '', $format);
            preg_match_all('/(?<!%)%(?:\d+\$)?[sdfi]/',
                $formatWithoutEscapedPercents, $placeholderMatches);
            $placeholderCount = count($placeholderMatches[0] ?? []);
            $remainingFormat = preg_replace(
                '/(?<!%)%(?:\d+\$)?[sdfi]/', '',
                $formatWithoutEscapedPercents) ?? $formatWithoutEscapedPercents;
            $hasUnknownPlaceholder = str_contains($remainingFormat, '%');

            $providedCount = 0;
            $argumentCountKnown = true;
            foreach (array_slice($argNodes, 1) as $argument) {
                if ($argument instanceof Expr\Array_) {
                    foreach ($argument->items as $item) {
                        if ($item === null || $item->value instanceof Expr\VariadicPlaceholder) {
                            $argumentCountKnown = false;
                            continue;
                        }
                        $providedCount++;
                    }
                } elseif ($argument instanceof Expr\VariadicPlaceholder) {
                    $argumentCountKnown = false;
                } else {
                    $providedCount++;
                }
            }
            $formatSafe = !Taint::has($formatTaint, 'sql')
                && !$hasUnknownPlaceholder
                && $argumentCountKnown
                && $providedCount === $placeholderCount;
            if ($formatSafe) {
                // Bound values do not become SQL grammar. Keep other taint
                // contexts and preserve a separate static modeling flag.
                $prepared = Taint::without($union, ['sql']);
                $prepared['flags']['wpdb_prepared'] = true;
                return $prepared;
            }
            $union['flags']['wpdb_prepare_misuse'] = true;
            return $union;
        }
        $sanitized = $this->applySanitizer($method, $union);
        if ($sanitized !== null) {
            return $sanitized;
        }
        if (str_starts_with($method, 'is_') || in_array($method, ['count', 'exists'], true)) {
            return Taint::clean();
        }
        // Local method: $this->m() resolves exactly; $obj->m() only when
        // the method name is unique in the plugin, to avoid analyzing every
        // save()/get()/render() in the codebase at every call site.
        $symbol = null;
        if ($objectVar === 'this' && !empty($ctx['class'])) {
            $symbol = $this->index->resolveCallback(['type' => 'method', 'class' => $ctx['class'], 'method' => $method]);
        } else {
            $matches = $this->index->findMethods($method);
            if (count($matches) === 1) {
                $symbol = $matches[0];
            }
        }
        if ($symbol !== null) {
            return $this->analyzeSymbol($symbol, $argTaints, $state, $ctx, $node);
        }
        return $union;
    }

    /**
     * @param array<string,mixed> $state
     * @param array<string,mixed> $ctx
     * @return array<string,mixed>
     */
    private function evalStaticCall(Expr\StaticCall $node, array &$state, array $ctx): array
    {
        $method = AstUtil::methodName($node) ?? '';
        $class = AstUtil::staticClass($node) ?? '';
        if (in_array(strtolower($class), ['self', 'static', 'parent'], true)) {
            $class = (string)($ctx['class'] ?? '');
        }
        [$argTaints, $argNodes] = $this->evalArgs($node->args, $state, $ctx);
        $union = Taint::union(...$argTaints);
        $this->rules->checkStatic($class, $method, $argNodes, $argTaints, $this->ctxAt($ctx, $state, $node));
        $sanitized = $this->applySanitizer($method, $union);
        if ($sanitized !== null) {
            return $sanitized;
        }
        if ($class !== '') {
            $symbol = $this->index->resolveCallback(['type' => 'method', 'class' => $class, 'method' => $method]);
            if ($symbol !== null) {
                return $this->analyzeSymbol($symbol, $argTaints, $state, $ctx, $node);
            }
        }
        return $union;
    }

    /**
     * Analyze a local callee with argument taint and inherited guards.
     *
     * @param array<string,mixed> $symbol
     * @param array<int,array<string,mixed>> $argTaints
     * @param array<string,mixed> $state call-site state
     * @param array<string,mixed> $ctx
     * @return array<string,mixed> return taint
     */
    private function analyzeSymbol(array $symbol, array $argTaints, array $state, array $ctx, Node $callNode): array
    {
        if ((int)($ctx['depth'] ?? 0) >= 3) {
            return Taint::union(...$argTaints);
        }
        $signature = $this->signature($symbol, $argTaints, $state['guards'], $ctx);
        if (isset($this->visited[$signature])) {
            return $this->visited[$signature];
        }
        // Mark before recursing so self-recursive helpers terminate.
        $this->visited[$signature] = Taint::union(...$argTaints);

        $env = [];
        foreach (($symbol['params'] ?? []) as $i => $param) {
            $env[$param] = $argTaints[$i] ?? Taint::clean();
        }
        if (($symbol['node'] ?? null) instanceof Expr\Closure) {
            foreach ($symbol['node']->uses as $use) {
                if ($use->var instanceof Expr\Variable && is_string($use->var->name)) {
                    $env[$use->var->name] = $state['env'][$use->var->name] ?? Taint::clean();
                }
            }
        } elseif (($symbol['node'] ?? null) instanceof Expr\ArrowFunction) {
            $env = array_merge($state['env'], $env);
        }
        $calleeState = [
            'env' => $env,
            'guards' => $state['guards'],
            'guardVars' => [],
            'html' => 'body',
        ];
        $calleeCtx = $ctx;
        $calleeCtx['depth'] = (int)($ctx['depth'] ?? 0) + 1;
        $calleeCtx['file'] = (string)($symbol['file'] ?? $ctx['file']);
        $calleeCtx['class'] = $symbol['class'] ?? ($ctx['class'] ?? null);
        $calleeCtx['function_node'] = $symbol['node'] ?? null;
        $calleeCtx['function_name'] = (string)($symbol['name'] ?? 'closure');
        $calleeCtx['call_graph'] = array_merge($ctx['call_graph'] ?? [], [[
            'file' => (string)$ctx['file'],
            'line' => AstUtil::line($callNode),
            'function' => (string)($symbol['name'] ?? 'closure'),
        ]]);

        $this->returnStack[] = Taint::clean();
        $this->processStmts($symbol['stmts'] ?? [], $calleeState, $calleeCtx);
        $returnTaint = array_pop($this->returnStack) ?? Taint::clean();
        $this->visited[$signature] = $returnTaint;
        return $returnTaint;
    }

    /**
     * Resolve a closure callee expression ($fn, an inline Closure /
     * ArrowFunction, or an IIFE) to an analyzable symbol, or null when
     * the callee is not a locally-known closure. Variable callees are
     * looked up in the SymbolIndex closure-assignment map (populated for
     * every $x = function() {...} / $x = fn() => ... in the plugin), so
     * sinks inside them are counted at the actual call site with the
     * call-site guards and argument taint. Merely creating the closure
     * (evalExpr returning clean) is not treated as execution.
     *
     * @param array<string,mixed> $state
     * @param array<string,mixed> $ctx
     * @return array<string,mixed>|null
     */
    private function resolveClosureCallee(Node $callee, array $state, array $ctx): ?array
    {
        if ($callee instanceof Expr\Closure || $callee instanceof Expr\ArrowFunction) {
            return $this->index->resolveCallback(['type' => 'closure', 'node' => $callee, 'file' => (string)($ctx['file'] ?? ''), 'class' => $ctx['class'] ?? null]);
        }
        if ($callee instanceof Expr\Variable && is_string($callee->name)) {
            return $this->index->resolveCallback(['type' => 'variable', 'name' => $callee->name]);
        }
        return null;
    }

    /**
     * @param array<string,mixed> $symbol
     * @param array<int,array<string,mixed>> $argTaints
     * @param array<string,mixed> $guards
     * @param array<string,mixed> $ctx
     */
    private function signature(array $symbol, array $argTaints, array $guards, array $ctx): string
    {
        $taintSig = [];
        foreach ($argTaints as $t) {
            $ctxKeys = array_keys($t['ctx'] ?? []);
            sort($ctxKeys);
            $taintSig[] = implode(',', $ctxKeys) . '@' . (int)($t['floor_rank'] ?? 0);
        }
        $caps = array_keys($guards['caps'] ?? []);
        sort($caps);
        $metaCaps = array_keys($guards['meta_caps'] ?? []);
        sort($metaCaps);
        $caps = array_merge($caps, array_map(static fn (string $c): string => 'meta:' . $c, $metaCaps));
        $entry = $ctx['entry'] ?? null;
        $nodeKey = '';
        if (($symbol['node'] ?? null) instanceof Node) {
            $nodeKey = (string)$symbol['node']->getStartLine();
        }
        return implode('|', [
            (string)($symbol['file'] ?? ''),
            (string)($symbol['name'] ?? '') . '#' . $nodeKey,
            implode(';', $taintSig),
            implode(',', $caps),
            !empty($guards['nonce']) ? 'nonce' : 'nononce',
            $entry instanceof EntryPoint ? $entry->kind . ':' . $entry->hook : '',
        ]);
    }

    // ------------------------------------------------------------ helpers

    /**
     * @param array<string,mixed> $taint
     * @param array<string,mixed> $state
     */
    private function assignTo(Node $lhs, array $taint, array &$state, ?Node $rhs): void
    {
        if ($lhs instanceof Expr\Variable && is_string($lhs->name)) {
            $state['env'][$lhs->name] = $taint;
            if ($rhs !== null) {
                $facts = GuardAnalyzer::factsWhenTrue($rhs, $state['guardVars']);
                if ($facts['caps'] !== [] || $facts['meta_caps'] !== [] || $facts['nonce'] || $facts['logged_in']) {
                    $state['guardVars'][$lhs->name] = $facts;
                } else {
                    unset($state['guardVars'][$lhs->name]);
                }
            }
            return;
        }
        if ($lhs instanceof Expr\ArrayDimFetch) {
            $root = $lhs;
            while ($root instanceof Expr\ArrayDimFetch) {
                $root = $root->var;
            }
            if ($root instanceof Expr\Variable && is_string($root->name)) {
                $existing = $state['env'][$root->name] ?? Taint::clean();
                $state['env'][$root->name] = Taint::union($existing, $taint);
            }
            return;
        }
        if ($lhs instanceof Expr\PropertyFetch && $lhs->name instanceof Node\Identifier) {
            $prop = $lhs->name->toString();
            $this->propertyTaint[$prop] = Taint::union($this->propertyTaint[$prop] ?? Taint::clean(), $taint);
            return;
        }
        if ($lhs instanceof Expr\StaticPropertyFetch && $lhs->name instanceof Node\VarLikeIdentifier) {
            $prop = 'static:' . $lhs->name->toString();
            $this->propertyTaint[$prop] = Taint::union($this->propertyTaint[$prop] ?? Taint::clean(), $taint);
            return;
        }
        if ($lhs instanceof Expr\List_) {
            foreach ($lhs->items as $item) {
                if ($item !== null) {
                    $this->assignTo($item->value, $taint, $state, null);
                }
            }
        }
    }

    /** @return array<string,mixed>|null */
    private function superglobalSource(string $name, ?string $key): ?array
    {
        $label = '$' . $name . ($key !== null ? "['" . $key . "']" : '');
        switch ($name) {
            case '_GET':
            case '_POST':
            case '_REQUEST':
            case '_COOKIE':
            case '_FILES':
                return Taint::source($label);
            case '_SESSION':
                return Taint::source($label, 1, true);
            case '_SERVER':
                $taintedKeys = ['REQUEST_URI', 'PHP_SELF', 'QUERY_STRING', 'HTTP_HOST',
                    'HTTP_REFERER', 'HTTP_USER_AGENT', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED_HOST'];
                if ($key === null || in_array($key, $taintedKeys, true) || str_starts_with((string)$key, 'HTTP_')) {
                    return Taint::source($label);
                }
                return Taint::clean();
            default:
                return null;
        }
    }

    /**
     * Context-specific sanitizers. Returns null when $name is not one.
     *
     * @param array<string,mixed> $taint
     * @return array<string,mixed>|null
     */
    private function applySanitizer(string $name, array $taint): ?array
    {
        switch ($name) {
            case 'intval':
            case 'absint':
            case 'floatval':
            case 'doubleval':
            case 'boolval':
                return Taint::authzOnly($taint);
            case 'sanitize_text_field':
            case 'sanitize_textarea_field':
                // Strips tags, so body HTML is largely neutralized. Quotes,
                // href/javascript: contexts, and SQL are not.
                return Taint::without($taint, ['html']);
            case 'sanitize_key':
            case 'sanitize_title':
            case 'sanitize_email':
            case 'sanitize_user':
            case 'sanitize_hex_color':
            case 'sanitize_html_class':
                return Taint::without($taint, ['sql', 'html', 'attr', 'url', 'path', 'file', 'object', 'ssrf']);
            case 'sanitize_file_name':
                // Extension survives sanitize_file_name('shell.php').
                return Taint::without($taint, ['path']);
            case 'sanitize_url':
            case 'esc_url':
            case 'esc_url_raw':
                return Taint::without($taint, ['url', 'attr', 'html', 'ssrf']);
            case 'esc_html':
            case 'esc_textarea':
            case 'wp_kses_post':
            case 'wp_kses_data':
            case 'wp_kses':
                return Taint::without($taint, ['html']);
            case 'esc_attr':
                return Taint::without($taint, ['html', 'attr']);
            case 'esc_sql':
                // Only safe when quoted in the final SQL string. RuleEngine
                // checks quoting at the sink; the flag carries that duty.
                return Taint::withFlag($taint, 'esc_sql');
            case 'basename':
            case 'wp_basename':
                return Taint::without($taint, ['path']);
            case 'md5':
            case 'sha1':
            case 'hash':
            case 'wp_hash':
                return Taint::clean();
            default:
                return null;
        }
    }

    private function isCleanFunction(string $name): bool
    {
        if (str_starts_with($name, 'is_')) {
            return true;
        }
        return in_array($name, [
            'count', 'strlen', 'mb_strlen', 'get_current_user_id', 'current_user_can',
            'wp_verify_nonce', 'check_ajax_referer', 'check_admin_referer',
            'wp_create_nonce', 'time', 'date', 'in_array', 'array_key_exists',
            'defined', 'function_exists', 'class_exists', 'method_exists',
            'get_the_id', 'get_post_type', 'abs', 'round', 'ceil', 'floor',
            'number_format', 'get_current_blog_id', 'is_multisite',
        ], true);
    }

    /**
     * @param array<string,mixed> $ctx
     * @param array<string,mixed> $state
     * @return array<string,mixed>
     */
    private function ctxAt(array $ctx, array $state, Node $node): array
    {
        $ctx['guards'] = $state['guards'];
        $ctx['html_context'] = $state['html'] ?? 'body';
        $ctx['line'] = AstUtil::line($node);
        return $ctx;
    }
}
