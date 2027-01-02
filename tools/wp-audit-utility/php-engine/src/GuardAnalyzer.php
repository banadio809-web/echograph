<?php
declare(strict_types=1);

namespace WpAudit;

use PhpParser\Node;
use PhpParser\Node\Expr\BinaryOp\BooleanAnd;
use PhpParser\Node\Expr\BinaryOp\BooleanOr;
use PhpParser\Node\Expr\BinaryOp\Equal;
use PhpParser\Node\Expr\BinaryOp\Identical;
use PhpParser\Node\Expr\BinaryOp\NotEqual;
use PhpParser\Node\Expr\BinaryOp\NotIdentical;
use PhpParser\Node\Expr\BooleanNot;
use PhpParser\Node\Expr\Exit_;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Throw_;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Stmt\Expression;
use PhpParser\Node\Stmt\If_;
use PhpParser\Node\Stmt\Return_;
use PhpParser\NodeFinder;

/**
 * Pass 2: guard dominance.
 *
 * Presence of current_user_can() in a file means nothing. A guard counts
 * only when it dominates the sink: every path to the sink passes a check
 * that exits on failure, or the sink sits inside the positive branch.
 *
 * Guard set shape:
 * ['caps' => [cap => true], 'meta_caps' => [cap => true],
 *  'meta_cap_objects' => [cap => true],
 *  'nonce' => bool, 'referer' => bool, 'logged_in' => bool,
 *  'self_check' => bool, 'traps' => [string => true],
 *  'allowlist_vars' => [var => true]]
 *
 * is_admin() is recorded as a trap, never as a guard. It checks the URL
 * path, not the user. is_user_logged_in() is authentication, not
 * authorization. A nonce is CSRF protection, not authorization.
 */
final class GuardAnalyzer
{
    /** @return array<string,mixed> */
    public static function emptyGuards(): array
    {
        return [
            'caps' => [],
            'meta_caps' => [],
            'meta_cap_objects' => [],
            'nonce' => false,
            'referer' => false,
            'logged_in' => false,
            'self_check' => false,
            'traps' => [],
            'allowlist_vars' => [],
        ];
    }

    /**
     * @param array<string,mixed> $a
     * @param array<string,mixed> $b
     * @return array<string,mixed>
     */
    public static function mergeGuards(array $a, array $b): array
    {
        $out = self::emptyGuards();
        foreach (['caps', 'meta_caps', 'meta_cap_objects', 'traps', 'allowlist_vars'] as $key) {
            $out[$key] = ($a[$key] ?? []) + ($b[$key] ?? []);
        }
        foreach (['nonce', 'referer', 'logged_in', 'self_check'] as $key) {
            $out[$key] = !empty($a[$key]) || !empty($b[$key]);
        }
        return $out;
    }

    /** Lowest role rank that normally holds this capability. */
    public static function capRank(string $cap): int
    {
        $map = [
            'read' => 1, 'access_admin' => 1, 'level_0' => 1, 'level_1' => 2,
            'edit_posts' => 2, 'delete_posts' => 2, 'read_private_posts' => 4,
            'publish_posts' => 3, 'upload_files' => 3, 'edit_published_posts' => 3,
            'level_2' => 3, 'level_3' => 3, 'level_4' => 3, 'level_5' => 3,
            'edit_others_posts' => 4, 'publish_pages' => 4, 'edit_pages' => 4,
            'delete_pages' => 4, 'moderate_comments' => 4, 'edit_comment' => 4,
            'level_6' => 4, 'level_7' => 4,
            'manage_woocommerce' => 5, 'view_woocommerce_reports' => 5,
            'manage_options' => 6, 'install_plugins' => 6, 'activate_plugins' => 6,
            'edit_users' => 6, 'promote_users' => 6, 'promote_user' => 6,
            'create_users' => 6, 'remove_users' => 6, 'delete_users' => 6,
            'update_core' => 6, 'edit_theme_options' => 6, 'switch_themes' => 6,
            'edit_files' => 6, 'unfiltered_html' => 4, 'level_8' => 6,
            'level_9' => 6, 'level_10' => 6,
            // Meta caps: object-specific, rank is nominal. RuleEngine checks
            // meta_caps separately before suppressing.
            'edit_user' => 3, 'edit_post' => 3, 'delete_post' => 3,
            'edit_page' => 3, 'delete_page' => 3,
        ];
        return $map[strtolower($cap)] ?? 3;
    }

    /** Attacker privilege implied by the entry point alone, before guards. */
    public static function baselineRank(EntryPoint $entry): int
    {
        return match ($entry->kind) {
            'ajax_nopriv', 'admin_post_nopriv', 'shortcode', 'public_hook',
            'rest_api_init', 'block_render' => 0,
            'rest' => self::restBaselineRank($entry),
            'activation' => 6,
            // ajax_priv, admin_post, admin_init, admin_hook, unknown hooks:
            // any logged-in user can reach these. admin_init is Subscriber+,
            // not Admin, no matter how admin-looking the URL is.
            default => 1,
        };
    }

    private static function restBaselineRank(EntryPoint $entry): int
    {
        $perm = $entry->permissionCallback;
        if ($perm === null) {
            return 0; // Missing permission_callback: public for triage.
        }
        return match ((string)($perm['type'] ?? '')) {
            'return_true' => 0,
            'return_false' => 6,
            default => 1,
        };
    }

    /**
     * Guards contributed by a REST permission_callback. The callback body is
     * scanned for capability checks; the weakest cap found is what an
     * attacker needs, so privilegeFor() takes the minimum cap rank.
     *
     * @return array<string,mixed>
     */
    public static function permissionGuards(EntryPoint $entry, SymbolIndex $index): array
    {
        $guards = self::emptyGuards();
        $perm = $entry->permissionCallback;
        if ($perm === null || ($perm['type'] ?? '') === 'return_true') {
            return $guards;
        }
        if (($perm['type'] ?? '') === 'return_false') {
            $guards['caps']['manage_options'] = true;
            return $guards;
        }
        $symbol = $index->resolveCallback($perm);
        if ($symbol === null) {
            $guards['traps']['unresolved_permission_callback'] = true;
            return $guards;
        }

        // Only infer authorization facts that hold on every truthy return
        // path. A capability call elsewhere in the callback is not enough:
        // it may be discarded or unrelated to the permission result.
        $analysis = self::permissionReturns($symbol['stmts'] ?? [], [self::emptyGuards()]);
        if ($analysis['truthy'] === []) {
            return $guards;
        }
        $guards = array_shift($analysis['truthy']);
        foreach ($analysis['truthy'] as $pathGuards) {
            $guards = self::intersectGuards($guards, $pathGuards);
        }
        return $guards;
    }

    /**
     * Collect guards that are guaranteed on every truthy permission return.
     * False returns and WP_Error returns do not grant access.
     *
     * @param Node[] $stmts
     * @param array<int,array<string,mixed>> $paths
     * @return array{truthy:array<int,array<string,mixed>>,continuing:array<int,array<string,mixed>>}
     */
    private static function permissionReturns(array $stmts, array $paths): array
    {
        $truthy = [];
        foreach ($stmts as $stmt) {
            $next = [];
            foreach ($paths as $path) {
                if ($stmt instanceof If_) {
                    $truePath = self::mergeGuards($path, self::factsWhenTrue($stmt->cond, []));
                    $then = self::permissionReturns($stmt->stmts, [$truePath]);
                    $truthy = array_merge($truthy, $then['truthy']);
                    $next = array_merge($next, $then['continuing']);

                    $falsePath = self::mergeGuards($path, self::factsWhenFalse($stmt->cond, []));
                    if ($stmt->elseifs !== []) {
                        // Treat elseif chains as separate guarded branches.
                        $remaining = [$falsePath];
                        foreach ($stmt->elseifs as $elseif) {
                            $branchIn = [];
                            foreach ($remaining as $rem) {
                                $branchIn[] = self::mergeGuards($rem, self::factsWhenTrue($elseif->cond, []));
                                $branchIn[] = self::mergeGuards($rem, self::factsWhenFalse($elseif->cond, []));
                            }
                            $branch = self::permissionReturns($elseif->stmts, [$branchIn[0]]);
                            $truthy = array_merge($truthy, $branch['truthy']);
                            $next = array_merge($next, $branch['continuing']);
                            $remaining = array_slice($branchIn, 1);
                        }
                        if ($stmt->else !== null) {
                            $branch = self::permissionReturns($stmt->else->stmts, $remaining);
                            $truthy = array_merge($truthy, $branch['truthy']);
                            $next = array_merge($next, $branch['continuing']);
                        } else {
                            $next = array_merge($next, $remaining);
                        }
                    } elseif ($stmt->else !== null) {
                        $else = self::permissionReturns($stmt->else->stmts, [$falsePath]);
                        $truthy = array_merge($truthy, $else['truthy']);
                        $next = array_merge($next, $else['continuing']);
                    } else {
                        $next[] = $falsePath;
                    }
                    continue;
                }
                if ($stmt instanceof Return_) {
                    if ($stmt->expr !== null && self::permissionReturnIsTruthy($stmt->expr)) {
                        $truthy[] = self::mergeGuards($path, self::factsWhenTrue($stmt->expr, []));
                    }
                    continue;
                }
                $next[] = $path;
            }
            $paths = $next;
            if ($paths === []) {
                break;
            }
        }
        return ['truthy' => $truthy, 'continuing' => $paths];
    }

    private static function permissionReturnIsTruthy(Node $expr): bool
    {
        if (AstUtil::literalBool($expr) === false) {
            return false;
        }
        if ($expr instanceof Node\Expr\ConstFetch && in_array($expr->name->toLowerString(), ['false', 'null'], true)) {
            return false;
        }
        if ($expr instanceof Node\Scalar\String_ && $expr->value === '') {
            return false;
        }
        if (($expr instanceof Node\Scalar\LNumber || $expr instanceof Node\Scalar\DNumber) && (float)$expr->value === 0.0) {
            return false;
        }
        if ($expr instanceof Node\Expr\New_ && $expr->class instanceof Node\Name
            && strtolower(ltrim($expr->class->toString(), '\\')) === 'wp_error') {
            return false;
        }
        return true;
    }

    /**
     * Facts guaranteed across both execution alternatives.
     *
     * @param array<string,mixed> $a
     * @param array<string,mixed> $b
     * @return array<string,mixed>
     */
    private static function intersectGuards(array $a, array $b): array
    {
        $out = self::emptyGuards();
        foreach (['caps', 'meta_caps', 'meta_cap_objects', 'traps', 'allowlist_vars'] as $key) {
            $out[$key] = array_intersect_key($a[$key] ?? [], $b[$key] ?? []);
        }
        foreach (['nonce', 'referer', 'logged_in', 'self_check'] as $key) {
            $out[$key] = !empty($a[$key]) && !empty($b[$key]);
        }
        return $out;
    }

    /**
     * Facts guaranteed true when $cond evaluates true.
     *
     * @param array<string,array<string,mixed>> $guardVars var name => guard set from assignment
     * @return array<string,mixed>
     */
    public static function factsWhenTrue(Node $cond, array $guardVars): array
    {
        if ($cond instanceof BooleanNot) {
            return self::factsWhenFalse($cond->expr, $guardVars);
        }
        if ($cond instanceof BooleanAnd) {
            return self::mergeGuards(
                self::factsWhenTrue($cond->left, $guardVars),
                self::factsWhenTrue($cond->right, $guardVars)
            );
        }
        if ($cond instanceof BooleanOr) {
            // A true OR may come from either side; retain only facts true
            // for both alternatives.
            return self::intersectGuards(
                self::factsWhenTrue($cond->left, $guardVars),
                self::factsWhenTrue($cond->right, $guardVars)
            );
        }
        if ($cond instanceof Variable && is_string($cond->name)) {
            return $guardVars[$cond->name] ?? self::emptyGuards();
        }
        if (($cond instanceof Identical || $cond instanceof Equal) && self::isSelfCheck($cond->left, $cond->right)) {
            $g = self::emptyGuards();
            $g['self_check'] = true;
            return $g;
        }
        if ($cond instanceof FuncCall) {
            return self::funcCallFacts($cond);
        }
        return self::emptyGuards();
    }

    /**
     * Facts guaranteed true when $cond evaluates false. This is what makes
     * early-exit guards work: if (!cap || !nonce) exit;  =>  after the if,
     * cap and nonce both hold.
     *
     * @param array<string,array<string,mixed>> $guardVars
     * @return array<string,mixed>
     */
    public static function factsWhenFalse(Node $cond, array $guardVars): array
    {
        if ($cond instanceof BooleanNot) {
            return self::factsWhenTrue($cond->expr, $guardVars);
        }
        if ($cond instanceof BooleanOr) {
            return self::mergeGuards(
                self::factsWhenFalse($cond->left, $guardVars),
                self::factsWhenFalse($cond->right, $guardVars)
            );
        }
        if (($cond instanceof NotIdentical || $cond instanceof NotEqual) && self::isSelfCheck($cond->left, $cond->right)) {
            $g = self::emptyGuards();
            $g['self_check'] = true;
            return $g;
        }
        if ($cond instanceof FuncCall) {
            $name = AstUtil::funcName($cond);
            $short = $name !== null && str_contains($name, '\\') ? substr($name, strrpos($name, '\\') + 1) : $name;
            if ($short === 'is_admin') {
                $g = self::emptyGuards();
                $g['traps']['is_admin_only'] = true;
                return $g;
            }
        }
        // !(A && B) guarantees neither A nor B. Return nothing.
        return self::emptyGuards();
    }

    /** @return array<string,mixed> */
    private static function funcCallFacts(FuncCall $call): array
    {
        $g = self::emptyGuards();
        $name = AstUtil::funcName($call);
        if ($name === null) {
            return $g;
        }
        $short = str_contains($name, '\\') ? substr($name, strrpos($name, '\\') + 1) : $name;
        switch ($short) {
            case 'current_user_can':
            case 'current_user_can_for_blog':
                $cap = isset($call->args[0]) ? AstUtil::literalString($call->args[0]->value) : null;
                if ($cap !== null) {
                    if (isset($call->args[1])) {
                        $g['meta_caps'][$cap] = true;
                        $g['meta_cap_objects'][$cap] = true;
                    } else {
                        $g['caps'][$cap] = true;
                    }
                } else {
                    $g['traps']['dynamic_capability'] = true;
                }
                break;
            case 'user_can':
                $cap = isset($call->args[1]) ? AstUtil::literalString($call->args[1]->value) : null;
                if ($cap !== null) {
                    $g['caps'][$cap] = true;
                }
                break;
            case 'wp_verify_nonce':
                $g['nonce'] = true;
                break;
            case 'check_ajax_referer':
            case 'check_admin_referer':
                $g['nonce'] = true;
                $g['referer'] = true;
                break;
            case 'is_admin':
                $g['traps']['is_admin_only'] = true;
                break;
            case 'is_user_logged_in':
                $g['logged_in'] = true;
                $g['traps']['logged_in_is_not_authorization'] = true;
                break;
            case 'is_super_admin':
                $g['caps']['manage_options'] = true;
                break;
            case 'in_array':
                if (isset($call->args[0], $call->args[1])
                    && $call->args[0]->value instanceof Variable
                    && is_string($call->args[0]->value->name)
                    && $call->args[1]->value instanceof Node\Expr\Array_) {
                    $g['allowlist_vars'][$call->args[0]->value->name] = true;
                }
                break;
        }
        return $g;
    }

    private static function isSelfCheck(Node $a, Node $b): bool
    {
        $isCurrentUser = static function (Node $n): bool {
            return $n instanceof FuncCall && AstUtil::funcName($n) === 'get_current_user_id';
        };
        return $isCurrentUser($a) || $isCurrentUser($b);
    }

    /**
     * Does this statement list guarantee exit from the handler?
     * return / throw / exit / wp_die / wp_send_json_error at top level,
     * or an if/else where both branches exit.
     *
     * @param Node[] $stmts
     */
    public static function isExitStmts(array $stmts): bool
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Return_) {
                return true;
            }
            if ($stmt instanceof Expression) {
                $expr = $stmt->expr;
                if ($expr instanceof Throw_ || $expr instanceof Exit_) {
                    return true;
                }
                if ($expr instanceof FuncCall) {
                    $name = AstUtil::funcName($expr);
                    $short = $name !== null && str_contains($name, '\\') ? substr($name, strrpos($name, '\\') + 1) : $name;
                    if (in_array($short, ['wp_die', 'wp_send_json_error', 'wp_send_json', 'die'], true)) {
                        return true;
                    }
                }
            }
            if ($stmt instanceof If_ && $stmt->else !== null
                && self::isExitStmts($stmt->stmts) && self::isExitStmts($stmt->else->stmts)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Effective attacker privilege at a sink.
     *
     * @param array<string,mixed> $guards dominating guard set at the sink
     * @param array<string,mixed> $taint taint reaching the sink
     */
    public static function privilegeFor(EntryPoint $entry, array $guards, array $taint): Privilege
    {
        $rank = self::baselineRank($entry);
        $caps = array_keys($guards['caps'] ?? []);
        if ($caps !== []) {
            $minCapRank = min(array_map(static fn (string $c): int => self::capRank($c), $caps));
            $rank = max($rank, $minCapRank);
        }
        // Meta caps do NOT lift rank here: accessControl() decides whether a
        // meta cap satisfies the sink. Unconditional lift mis-actors unauth
        // routes guarded by an unrelated meta cap. Objects are emitted as
        // meta_cap_objects_dominating evidence instead.
        if (!empty($guards['logged_in'])) {
            $rank = max($rank, 1);
        }
        $rank = max($rank, (int)($taint['floor_rank'] ?? 0));
        return Privilege::fromRank($rank);
    }

    /** @param array<string,mixed> $guards */
    public static function hasCapAtLeast(array $guards, string $requiredCap): bool
    {
        $required = self::capRank($requiredCap);
        foreach (array_keys($guards['caps'] ?? []) as $cap) {
            if (self::capRank($cap) >= $required) {
                return true;
            }
        }
        return false;
    }

    /** @param array<string,mixed> $guards */
    public static function nonceDominates(array $guards): bool
    {
        return !empty($guards['nonce']) || !empty($guards['referer']);
    }
}
