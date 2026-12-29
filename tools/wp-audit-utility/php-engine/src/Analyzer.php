<?php
declare(strict_types=1);

namespace WpAudit;

use PhpParser\Node;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\NodeFinder;

/**
 * Orchestrates one plugin: index, build the stored-value index, then run
 * every entry point through taint tracking and rules.
 */
final class Analyzer
{
    /**
     * @param array{slug?:string,include_oos?:bool} $options
     */
    public function __construct(
        private string $pluginDir,
        private array $options = [],
    ) {
    }

    /** @return array<string,mixed> */
    public function run(): array
    {
        $started = microtime(true);
        $index = new SymbolIndex($this->pluginDir);
        $index->parseDirectory();

        $rules = new RuleEngine($index);
        $tracker = new TaintTracker($index, $rules);
        $tracker->setStoreIndex($this->buildStoreIndex($index));

        $unresolved = [];
        foreach ($index->entryPoints as $entry) {
            $symbol = $index->resolveCallback($entry->callback);
            if ($symbol === null) {
                $unresolved[] = $entry->toArray();
                continue;
            }
            $seedGuards = GuardAnalyzer::permissionGuards($entry, $index);
            if (!empty($entry->extra['capability']) && is_string($entry->extra['capability'])) {
                // add_menu_page(..., $capability, ...) gates the render
                // callback behind that capability.
                $seedGuards['caps'][$entry->extra['capability']] = true;
            }
            $tracker->analyzeEntry($entry, $symbol, $seedGuards);
        }

        $findings = $this->dedupeStrongest($rules->findings);
        if (empty($this->options['include_oos'])) {
            $findings = array_values(array_filter(
                $findings,
                static fn (array $f): bool => ($f['bounty_tier'] ?? 'info') !== 'info'
            ));
        }
        usort($findings, static function (array $a, array $b): int {
            $byScore = ($b['cvss_score'] ?? 0) <=> ($a['cvss_score'] ?? 0);
            if ($byScore !== 0) {
                return $byScore;
            }
            return ($a['privilege_rank'] ?? 9) <=> ($b['privilege_rank'] ?? 9);
        });

        $byCategory = [];
        $byPrivilege = [];
        foreach ($findings as $finding) {
            $byCategory[$finding['category']] = ($byCategory[$finding['category']] ?? 0) + 1;
            $byPrivilege[$finding['privilege']] = ($byPrivilege[$finding['privilege']] ?? 0) + 1;
        }

        return [
            'plugin' => array_merge(
                ['slug' => $this->options['slug'] ?? basename(rtrim($this->pluginDir, DIRECTORY_SEPARATOR))],
                $this->metadata()
            ),
            'stats' => [
                'files' => count($index->files),
                'entry_points' => count($index->entryPoints),
                'unresolved_callbacks' => count($unresolved),
                'unresolved' => $unresolved,
                'settings_registrations' => count($index->settingsRegistrations),
                'parse_errors' => $index->parseErrors,
                'suppressed_out_of_scope' => $rules->suppressedOutOfScope,
                'findings' => count($findings),
                'by_category' => $byCategory,
                'by_privilege' => $byPrivilege,
                'elapsed_ms' => (int)round((microtime(true) - $started) * 1000),
            ],
            'findings' => $findings,
            'handlers' => $this->handlerInventory($index),
            'settings_registrations' => $index->settingsRegistrations,
        ];
    }

    /** @return array<int,array<string,mixed>> */
    private function handlerInventory(SymbolIndex $index): array
    {
        $handlers = [];
        foreach ($index->entryPoints as $entry) {
            $permission = GuardAnalyzer::permissionGuards($entry, $index);
            $caps = array_keys($permission['caps'] ?? []);
            $action = '';
            foreach (['wp_ajax_nopriv_', 'wp_ajax_', 'admin_post_nopriv_', 'admin_post_'] as $prefix) {
                if (str_starts_with($entry->hook, $prefix)) {
                    $action = substr($entry->hook, strlen($prefix));
                    break;
                }
            }
            $handlers[] = [
                'plugin' => (string)($this->options['slug'] ?? basename(rtrim($this->pluginDir, DIRECTORY_SEPARATOR))),
                'kind' => $entry->kind,
                'hook' => $entry->hook,
                'route' => $entry->kind === 'rest' ? $entry->hook : '',
                'action' => $action,
                'file' => $entry->file,
                'line' => $entry->line,
                'required_capability' => $caps[0] ?? '',
                'callback' => $entry->toArray()['callback'],
                'permission_callback' => $entry->toArray()['permission_callback'],
                'conditional_registration' => (bool)($entry->extra[
                    'conditional_registration'] ?? false),
                'condition_context' => $entry->extra['condition_context'] ?? [],
            ];
        }
        return $handlers;
    }

    /**
     * Second-order index: meta/option keys a low-privilege entry point can
     * write. Loads of those keys elsewhere become stored taint at the
     * writer's privilege. Admin-only writes are excluded, which is what
     * keeps admin-set options echoed unescaped from flooding the queue.
     *
     * @return array<string,array{rank:int,entry:string,settings_registrations?:array}>
     */
    private function buildStoreIndex(SymbolIndex $index): array
    {
        $storeKeyIndex = [
            'update_option' => 0, 'add_option' => 0, 'update_site_option' => 0,
            'add_site_option' => 0, 'set_transient' => 0,
            'update_post_meta' => 1, 'add_post_meta' => 1,
            'update_user_meta' => 1, 'add_user_meta' => 1,
            'update_comment_meta' => 1, 'add_comment_meta' => 1,
        ];
        $finder = new NodeFinder();
        $store = [];
        foreach ($index->entryPoints as $entry) {
            $symbol = $index->resolveCallback($entry->callback);
            if ($symbol === null) {
                continue;
            }
            $rank = GuardAnalyzer::baselineRank($entry);
            $permGuards = GuardAnalyzer::permissionGuards($entry, $index);
            $permCaps = array_keys($permGuards['caps'] ?? []);
            if ($permCaps !== []) {
                $rank = max($rank, min(array_map(
                    static fn (string $c): int => GuardAnalyzer::capRank($c),
                    $permCaps
                )));
            }
            if ($rank >= 5) {
                continue;
            }
            $stmts = $symbol['stmts'] ?? [];
            $hasSource = in_array($entry->kind, ['shortcode', 'block_render'], true);
            $adminGuarded = false;
            foreach ($finder->findInstanceOf($stmts, Variable::class) as $var) {
                if (is_string($var->name) && in_array($var->name, ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES'], true)) {
                    $hasSource = true;
                    break;
                }
            }
            if (!$hasSource) {
                foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                    if (in_array(AstUtil::methodName($call), ['get_param', 'get_params', 'get_json_params'], true)) {
                        $hasSource = true;
                        break;
                    }
                }
            }
            if (!$hasSource) {
                continue;
            }
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                $name = AstUtil::funcName($call);
                $short = $name !== null && str_contains($name, '\\') ? substr($name, strrpos($name, '\\') + 1) : $name;
                if ($short === 'current_user_can' && isset($call->args[0])) {
                    $cap = AstUtil::literalString($call->args[0]->value);
                    if ($cap !== null && GuardAnalyzer::capRank($cap) >= 6) {
                        $adminGuarded = true;
                    }
                }
            }
            if ($adminGuarded) {
                continue;
            }
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                $name = AstUtil::funcName($call);
                $short = $name !== null && str_contains($name, '\\') ? substr($name, strrpos($name, '\\') + 1) : $name;
                if ($short === null || !isset($storeKeyIndex[$short])) {
                    continue;
                }
                $keyArg = $call->args[$storeKeyIndex[$short]] ?? null;
                $key = $keyArg !== null ? AstUtil::literalString($keyArg->value) : null;
                if ($key === null) {
                    continue;
                }
                if (!isset($store[$key]) || $rank < $store[$key]['rank']) {
                    $store[$key] = ['rank' => $rank, 'entry' => $entry->kind . ':' . $entry->hook];
                }
            }
        }
        foreach ($index->settingsByOption as $key => $registrations) {
            if (isset($store[$key])) {
                $store[$key]['settings_registrations'] = $registrations;
            }
        }
        return $store;
    }

    /**
     * Same sink reached from several entries: keep the lowest-privilege,
     * highest-score report. A BAC report for a sink supersedes a CSRF
     * report for the same sink.
     *
     * @param array<int,array<string,mixed>> $findings
     * @return array<int,array<string,mixed>>
     */
    private function dedupeStrongest(array $findings): array
    {
        $bacSinks = [];
        foreach ($findings as $f) {
            if ($f['category'] !== 'CSRF') {
                $bacSinks[$f['sink']['file'] . ':' . $f['sink']['line']] = true;
            }
        }
        $best = [];
        foreach ($findings as $f) {
            $sinkKey = $f['sink']['file'] . ':' . $f['sink']['line'];
            if ($f['category'] === 'CSRF' && isset($bacSinks[$sinkKey])) {
                continue;
            }
            $key = $f['category'] . '|' . $sinkKey;
            if (!isset($best[$key])) {
                $best[$key] = $f;
                continue;
            }
            $existing = $best[$key];
            if ($f['privilege_rank'] < $existing['privilege_rank']
                || ($f['privilege_rank'] === $existing['privilege_rank'] && $f['cvss_score'] > $existing['cvss_score'])) {
                $best[$key] = $f;
            }
        }
        return array_values($best);
    }

    /** @return array<string,mixed> */
    private function metadata(): array
    {
        $meta = [
            'name' => null,
            'version' => null,
            'tested_up_to' => null,
            'requires_at_least' => null,
            'stable_tag' => null,
        ];
        $readme = $this->pluginDir . DIRECTORY_SEPARATOR . 'readme.txt';
        if (is_file($readme)) {
            $text = (string)file_get_contents($readme);
            if (preg_match('/^Tested up to:\s*(.+)$/mi', $text, $m)) {
                $meta['tested_up_to'] = trim($m[1]);
            }
            if (preg_match('/^Requires at least:\s*(.+)$/mi', $text, $m)) {
                $meta['requires_at_least'] = trim($m[1]);
            }
            if (preg_match('/^Stable tag:\s*(.+)$/mi', $text, $m)) {
                $meta['stable_tag'] = trim($m[1]);
            }
            if (preg_match('/^===\s*(.+?)\s*===/m', $text, $m)) {
                $meta['name'] = trim($m[1]);
            }
        }
        foreach (glob($this->pluginDir . DIRECTORY_SEPARATOR . '*.php') ?: [] as $file) {
            $head = (string)file_get_contents($file, false, null, 0, 8192);
            if (preg_match('/Plugin Name:\s*(.+)/i', $head, $m)) {
                $meta['name'] = trim($m[1]);
                if (preg_match('/^\s*\*?\s*Version:\s*(.+)$/mi', $head, $v)) {
                    $meta['version'] = trim($v[1]);
                }
                break;
            }
        }
        if ($meta['version'] === null) {
            $meta['version'] = $meta['stable_tag'];
        }
        return $meta;
    }
}
