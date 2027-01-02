<?php
declare(strict_types=1);

namespace WpAudit;

use PhpParser\Node;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Scalar\String_;
use PhpParser\NodeFinder;

/**
 * Pass 4: sink rules.
 *
 * Every rule is entry privilege + dominating guards + sink + typed taint.
 * BAC and CSRF need no taint. SQLi/File/POI/SSRF/XSS need the right taint
 * context, not just any taint. Admin-guarded sinks are suppressed and
 * counted as out-of-scope; shop-manager sinks are INFO. That suppression
 * is the product: it is what keeps the queue worth reading.
 */
final class RuleEngine
{
    /** @var array<int,array<string,mixed>> */
    public array $findings = [];
    public int $suppressedOutOfScope = 0;
    /** @var array<string,bool> */
    private array $seen = [];

    private const CRITICAL_OPTIONS = [
        'users_can_register', 'default_role', 'admin_email', 'siteurl', 'home',
        'blogname', 'template', 'stylesheet', 'active_plugins', 'wp_user_roles',
        'permalink_structure', 'woocommerce_currency', 'woocommerce_default_country',
    ];

    public function __construct(private SymbolIndex $index)
    {
    }

    /**
     * @param Node[] $args
     * @param array<int,array<string,mixed>> $taints
     * @param array<string,mixed> $ctx
     */
    public function checkFunction(string $name, array $args, array $taints, array $ctx): void
    {
        $ctx['sink_name'] = $name;

        // ---- Options: the classic unauth/subscriber BAC sink.
        if (in_array($name, ['update_option', 'add_option', 'delete_option',
            'update_site_option', 'add_site_option', 'delete_site_option'], true)) {
            $key = isset($args[0]) ? AstUtil::literalString($args[0]) : null;
            $keyTaint = $taints[0] ?? Taint::clean();
            $valueTaint = $taints[1] ?? Taint::clean();
            $critical = $key !== null && in_array($key, self::CRITICAL_OPTIONS, true);
            if (!Taint::isTainted($keyTaint) && !Taint::isTainted($valueTaint) && !$critical) {
                return; // Fixed migration/cleanup write. Not a finding.
            }
            $this->accessControl(
                'Broken Access Control',
                ($critical ? 'Critical option update' : 'Arbitrary option update') . ' via ' . $name . ($key !== null ? "('" . $key . "')" : ''),
                $ctx,
                Taint::union($keyTaint, $valueTaint),
                'manage_options',
                ['confidence' => $critical ? 0.95 : 0.9, 'evidence' => ['option_key' => $key, 'critical_option' => $critical]]
            );
            return;
        }

        // ---- Meta writes.
        if (in_array($name, ['update_user_meta', 'add_user_meta', 'update_post_meta',
            'add_post_meta', 'update_comment_meta', 'add_comment_meta'], true)) {
            $isUser = str_contains($name, 'user_meta');
            $idTaint = $taints[0] ?? Taint::clean();
            $key = isset($args[1]) ? AstUtil::literalString($args[1]) : null;
            $keyTaint = $taints[1] ?? Taint::clean();
            $valueTaint = $taints[2] ?? Taint::clean();
            $criticalKey = $key !== null && (str_contains($key, 'capabilities') || $key === 'wp_user_level');
            if ($criticalKey || Taint::isTainted($keyTaint)) {
                $this->accessControl(
                    'Broken Access Control',
                    'Privilege escalation via ' . $name . ($key !== null ? "('" . $key . "')" : ' with tainted meta key'),
                    $ctx,
                    Taint::union($idTaint, $keyTaint, $valueTaint),
                    $isUser ? 'edit_users' : 'edit_others_posts',
                    ['confidence' => 0.95, 'evidence' => ['meta_key' => $key], 'meta_caps' => [$isUser ? 'edit_user' : 'edit_post']]
                );
            } elseif (Taint::isTainted($idTaint)) {
                // Updating your own profile meta is legitimate. Updating a
                // request-supplied user/post ID without a meta cap is not.
                $this->accessControl(
                    'Broken Access Control',
                    'Arbitrary ' . ($isUser ? 'user' : 'post') . ' meta update via ' . $name . ' with tainted object ID',
                    $ctx,
                    Taint::union($idTaint, $valueTaint),
                    $isUser ? 'edit_users' : 'edit_others_posts',
                    ['confidence' => 0.65, 'evidence' => ['meta_key' => $key], 'meta_caps' => [$isUser ? 'edit_user' : 'edit_post']]
                );
            }
            return;
        }

        // ---- User writes / auth.
        if (in_array($name, ['wp_update_user', 'wp_insert_user', 'wp_create_user'], true)) {
            $taint = Taint::union(...$taints);
            if (!Taint::isTainted($taint)) {
                return;
            }
            $keys = isset($args[0]) ? $this->arrayKeys($args[0]) : [];
            $dangerous = array_intersect($keys, ['role', 'user_pass', 'ID', 'user_login', 'user_email']);
            $guards = $ctx['guards'] ?? GuardAnalyzer::emptyGuards();
            if (!empty($guards['self_check']) && !in_array('role', $keys, true)) {
                return; // Own-profile update with self-check, no role field.
            }
            $this->accessControl(
                'Broken Access Control',
                'User update via ' . $name . ($dangerous !== [] ? ' controlling ' . implode(', ', $dangerous) : ' with tainted user data'),
                $ctx,
                $taint,
                'promote_users',
                ['confidence' => $dangerous !== [] ? 0.95 : 0.75,
                 'evidence' => ['user_fields' => $keys], 'meta_caps' => ['edit_user']]
            );
            return;
        }
        if (in_array($name, ['wp_set_auth_cookie', 'wp_set_current_user'], true)) {
            $taint = Taint::union(...$taints);
            $entry = $ctx['entry'];
            if (!Taint::isTainted($taint) && GuardAnalyzer::baselineRank($entry) > 1) {
                return;
            }
            $this->accessControl(
                'Auth Bypass',
                'Authentication state set via ' . $name . ' without authorization check',
                $ctx,
                $taint,
                'manage_options',
                ['confidence' => Taint::isTainted($taint) ? 0.85 : 0.55, 'state_changing' => false]
            );
            return;
        }
        if (in_array($name, ['delete_user', 'wp_delete_user', 'remove_user_from_blog'], true)) {
            $taint = Taint::union(...$taints);
            if (Taint::isTainted($taint)) {
                $this->accessControl('Broken Access Control', 'User deletion via ' . $name, $ctx, $taint, 'delete_users',
                    ['confidence' => 0.9, 'meta_caps' => ['delete_user']]);
            }
            return;
        }
        if (in_array($name, ['add_role', 'remove_role'], true)) {
            $taint = Taint::union(...$taints);
            if (Taint::isTainted($taint)) {
                $this->accessControl('Broken Access Control', 'Role modification via ' . $name, $ctx, $taint, 'create_users',
                    ['confidence' => 0.9]);
            }
            return;
        }

        // ---- Post writes/deletes.
        if (in_array($name, ['wp_delete_post', 'wp_trash_post', 'delete_post'], true)) {
            $taint = $taints[0] ?? Taint::clean();
            if (Taint::isTainted($taint)) {
                $this->accessControl('Broken Access Control', 'Post deletion via ' . $name . ' with tainted post ID',
                    $ctx, $taint, 'delete_others_posts',
                    ['confidence' => 0.85, 'meta_caps' => ['delete_post']]);
            }
            return;
        }
        if (in_array($name, ['wp_insert_post', 'wp_update_post'], true)) {
            $taint = $taints[0] ?? Taint::clean();
            if (!Taint::isTainted($taint)) {
                return;
            }
            $keys = isset($args[0]) ? $this->arrayKeys($args[0]) : [];
            $dangerous = array_intersect($keys, ['post_author', 'post_status', 'post_type']);
            if ($dangerous !== [] || $keys === []) {
                $this->accessControl('Broken Access Control',
                    'Post write via ' . $name . ($dangerous !== [] ? ' controlling ' . implode(', ', $dangerous) : ' with tainted post array'),
                    $ctx, $taint, 'publish_posts',
                    ['confidence' => $dangerous !== [] ? 0.8 : 0.6, 'evidence' => ['post_fields' => $keys]]);
            }
            return;
        }

        // ---- File upload / write / delete / read.
        if ($name === 'move_uploaded_file') {
            $validation = $this->uploadValidation($ctx);
            if ($validation['strong']) {
                return;
            }
            $taint = Taint::union(...$taints);
            $this->accessControl('Arbitrary File Upload',
                'File upload via move_uploaded_file without dominating extension/MIME allowlist',
                $ctx, $taint, 'upload_files',
                ['confidence' => $validation['weak'] ? 0.65 : 0.9,
                 'evidence' => ['upload_validation' => $validation['signals']]]);
            return;
        }
        if (in_array($name, ['wp_handle_upload', 'wp_handle_sideload'], true)) {
            $overrides = isset($args[1]) && $args[1] instanceof Array_ ? AstUtil::arrayByKey($args[1]) : [];
            $unsafe = false;
            foreach (['test_type', 'test_form'] as $k) {
                if (isset($overrides[$k]) && AstUtil::literalBool($overrides[$k]) === false) {
                    $unsafe = true;
                }
            }
            if (isset($overrides['mimes']) && Taint::isTainted($taints[1] ?? Taint::clean())) {
                $unsafe = true;
            }
            if ($unsafe) {
                $this->accessControl('Arbitrary File Upload',
                    $name . ' with type/form checks disabled or tainted mime allowlist',
                    $ctx, Taint::union(...$taints), 'upload_files', ['confidence' => 0.85]);
            }
            return;
        }
        if (in_array($name, ['media_handle_sideload', 'media_handle_upload'], true)) {
            $taint = Taint::union(...$taints);
            if (Taint::isTainted($taint)) {
                $this->accessControl(
                    $name === 'media_handle_sideload' ? 'SSRF' : 'Arbitrary File Upload',
                    $name . ' with tainted input and no upload capability check',
                    $ctx, $taint, 'upload_files', ['confidence' => 0.7]);
            }
            return;
        }
        if (in_array($name, ['file_put_contents', 'fwrite', 'fputs'], true)) {
            $pathTaint = $taints[0] ?? Taint::clean();
            $contentTaint = $taints[1] ?? Taint::clean();
            if (Taint::has($pathTaint, 'path') || Taint::has($pathTaint, 'file')) {
                $this->accessControl('Arbitrary File Write', 'Arbitrary file write via ' . $name . ' with tainted path',
                    $ctx, Taint::union($pathTaint, $contentTaint), 'manage_options', ['confidence' => 0.9]);
            } elseif (Taint::isTainted($contentTaint)) {
                $this->accessControl('Arbitrary File Write', 'File write via ' . $name . ' with tainted content',
                    $ctx, $contentTaint, 'manage_options', ['confidence' => 0.65]);
            }
            return;
        }
        if (in_array($name, ['unlink', 'wp_delete_file', 'rmdir'], true)) {
            $taint = $taints[0] ?? Taint::clean();
            if (Taint::has($taint, 'path')) {
                $this->accessControl('Arbitrary File Deletion', 'Arbitrary file deletion via ' . $name . ' with tainted path',
                    $ctx, $taint, 'manage_options', ['confidence' => 0.9]);
            }
            return;
        }
        if (in_array($name, ['file_get_contents', 'readfile', 'file', 'fopen'], true)) {
            $taint = $taints[0] ?? Taint::clean();
            if (!Taint::isTainted($taint)) {
                return;
            }
            $literal = isset($args[0]) ? AstUtil::stringParts($args[0]) : '';
            if (str_contains($literal, 'php://input')) {
                return;
            }
            if ($name === 'fopen') {
                $mode = isset($args[1]) ? AstUtil::literalString($args[1]) : null;
                if ($mode !== null && preg_match('/[wax+]/', $mode)) {
                    $this->accessControl('Arbitrary File Write', 'File opened for writing via fopen with tainted path',
                        $ctx, $taint, 'manage_options', ['confidence' => 0.85]);
                    return;
                }
            }
            if (preg_match('#https?://#i', $literal) || Taint::has($taint, 'ssrf') && str_contains($literal, '://')) {
                $this->accessControl('SSRF', 'Server-side request via ' . $name . ' with tainted URL',
                    $ctx, $taint, 'manage_options', ['confidence' => 0.85, 'state_changing' => false]);
            } elseif (Taint::has($taint, 'path')) {
                $this->accessControl('Path Traversal', 'Arbitrary file read via ' . $name . ' with tainted path',
                    $ctx, $taint, 'manage_options', ['confidence' => 0.85, 'state_changing' => false]);
            }
            return;
        }

        // ---- Object injection.
        if (in_array($name, ['unserialize', 'maybe_unserialize'], true)) {
            $taint = $taints[0] ?? Taint::clean();
            if (!Taint::has($taint, 'object')) {
                return;
            }
            if (isset($args[1]) && $args[1] instanceof Array_) {
                $opts = AstUtil::arrayByKey($args[1]);
                if (isset($opts['allowed_classes']) && AstUtil::literalBool($opts['allowed_classes']) === false) {
                    return;
                }
            }
            $this->accessControl('PHP Object Injection', 'PHP object injection via ' . $name . ' on tainted data',
                $ctx, $taint, 'manage_options', ['confidence' => 0.9, 'state_changing' => false]);
            return;
        }

        // ---- SSRF.
        if (in_array($name, ['wp_remote_get', 'wp_remote_post', 'wp_remote_head', 'wp_remote_request'], true)) {
            $taint = $taints[0] ?? Taint::clean();
            if (Taint::has($taint, 'ssrf') || Taint::has($taint, 'url')) {
                $this->accessControl('SSRF', 'SSRF via ' . $name . ' with tainted URL',
                    $ctx, $taint, 'manage_options', ['confidence' => 0.9, 'state_changing' => false]);
            }
            return;
        }
        if (in_array($name, ['wp_safe_remote_get', 'wp_safe_remote_post', 'wp_safe_remote_head', 'wp_safe_remote_request'], true)) {
            $taint = $taints[0] ?? Taint::clean();
            if (Taint::isTainted($taint)) {
                // wp_safe_remote_* blocks private IPs. INFO only, for review
                // of response handling, not as a submittable SSRF.
                $this->emit('SSRF', 'Tainted URL passed to ' . $name . ' (safe variant, review only)',
                    $ctx, $taint, 'manage_options',
                    ['confidence' => 0.4, 'force_info' => true, 'evidence' => ['safe_remote' => true]]);
            }
            return;
        }
        if ($name === 'curl_setopt' && isset($args[1], $args[2])) {
            $const = $args[1] instanceof ConstFetch ? $args[1]->name->toString() : '';
            $taint = $taints[2] ?? Taint::clean();
            if ($const === 'CURLOPT_URL' && Taint::isTainted($taint)) {
                $this->accessControl('SSRF', 'SSRF via curl_setopt CURLOPT_URL with tainted URL',
                    $ctx, $taint, 'manage_options', ['confidence' => 0.9, 'state_changing' => false]);
            }
            return;
        }

        // ---- Code execution.
        if (in_array($name, ['system', 'exec', 'shell_exec', 'passthru', 'proc_open', 'popen', 'assert', 'create_function'], true)) {
            $taint = Taint::union(...$taints);
            if (Taint::isTainted($taint)) {
                $this->accessControl('Remote Code Execution', 'Code/command execution via ' . $name . ' with tainted input',
                    $ctx, $taint, 'manage_options', ['confidence' => 0.95, 'state_changing' => false]);
            }
            return;
        }
        if (in_array($name, ['call_user_func', 'call_user_func_array'], true)) {
            $callbackTaint = $taints[0] ?? Taint::clean();
            if (Taint::isTainted($callbackTaint)) {
                $this->accessControl('Remote Code Execution', 'Tainted callback passed to ' . $name,
                    $ctx, $callbackTaint, 'manage_options', ['confidence' => 0.9, 'state_changing' => false]);
            }
            return;
        }

        // ---- Output / redirect.
        if (in_array($name, ['printf', 'vprintf', '_e'], true)) {
            $this->checkEcho($taints, $ctx, $name);
            return;
        }
        if ($name === 'wp_redirect') {
            $taint = $taints[0] ?? Taint::clean();
            if (Taint::has($taint, 'url')) {
                $this->emit('Open Redirect', 'Open redirect via wp_redirect with tainted location',
                    $ctx, $taint, 'manage_options',
                    ['confidence' => 0.8,
                     'privilege_rank' => (int)($taint['floor_rank'] ?? 0)]);
            }
            return;
        }
        if ($name === 'header') {
            $taint = $taints[0] ?? Taint::clean();
            $literal = isset($args[0]) ? AstUtil::stringParts($args[0]) : '';
            if (Taint::isTainted($taint) && stripos($literal, 'location') !== false) {
                $this->emit('Open Redirect', 'Open redirect via header(Location:) with tainted value',
                    $ctx, $taint, 'manage_options',
                    ['confidence' => 0.75,
                     'privilege_rank' => (int)($taint['floor_rank'] ?? 0)]);
            }
            return;
        }
    }

    /**
     * @param Node[] $args
     * @param array<int,array<string,mixed>> $taints
     * @param array<string,mixed> $ctx
     */
    public function checkMethod(?string $objectVar, string $method, array $args, array $taints, array $ctx): void
    {
        $ctx['sink_name'] = ($objectVar !== null ? '$' . $objectVar . '->' : '->') . $method;

        $wpdbSinks = ['query', 'get_results', 'get_row', 'get_var', 'get_col'];
        if (in_array($method, $wpdbSinks, true) && ($objectVar === 'wpdb' || $method !== 'query')) {
            $taint = $taints[0] ?? Taint::clean();
            if (!Taint::has($taint, 'sql')) {
                return;
            }
            if (!empty($taint['flags']['esc_sql']) && isset($args[0])) {
                $literal = AstUtil::stringParts($args[0]);
                $unquotedContext = (bool)preg_match('/\b(ORDER\s+BY|GROUP\s+BY|LIMIT)\b/i', $literal);
                if (!$unquotedContext && str_contains($literal, "'")) {
                    return; // esc_sql() inside quotes: accepted pattern.
                }
            }
            $this->accessControl('SQL Injection',
                'SQL injection via $wpdb->' . $method . ' with tainted query'
                . (!empty($taint['flags']['esc_sql']) ? ' (esc_sql in unquoted context)' : ''),
                $ctx, $taint, 'manage_options',
                ['confidence' => $objectVar === 'wpdb' ? 0.92 : 0.7, 'state_changing' => false,
                 'evidence' => [
                     'esc_sql_unquoted' => !empty($taint['flags']['esc_sql']),
                     'wpdb_prepare_misuse' => !empty(
                         $taint['flags']['wpdb_prepare_misuse']),
                 ]]);
            return;
        }
        if (in_array($method, ['delete', 'update', 'insert', 'replace'], true) && $objectVar === 'wpdb') {
            $tableTaint = $taints[0] ?? Taint::clean();
            if (Taint::has($tableTaint, 'sql')) {
                $this->accessControl('SQL Injection', 'SQL injection via $wpdb->' . $method . ' with tainted table name',
                    $ctx, $tableTaint, 'manage_options', ['confidence' => 0.85, 'state_changing' => false]);
            }
            // Data/where arrays are escaped by wpdb. No finding for those.
            return;
        }
        if (in_array($method, ['set_role', 'add_role', 'remove_role'], true)) {
            $role = isset($args[0]) ? AstUtil::literalString($args[0]) : null;
            $taint = $taints[0] ?? Taint::clean();
            if ($role !== null && in_array($role, ['subscriber', 'customer'], true)) {
                return;
            }
            if (Taint::isTainted($taint) || in_array($role, ['administrator', 'editor', 'shop_manager'], true)) {
                $this->accessControl('Broken Access Control',
                    'Privilege escalation via ->' . $method . '(' . ($role ?? 'tainted role') . ')',
                    $ctx, $taint, 'promote_users',
                    ['confidence' => 0.95, 'evidence' => ['role' => $role], 'meta_caps' => ['promote_user', 'edit_user']]);
            }
        }
    }

    /**
     * @param Node[] $args
     * @param array<int,array<string,mixed>> $taints
     * @param array<string,mixed> $ctx
     */
    public function checkStatic(string $class, string $method, array $args, array $taints, array $ctx): void
    {
        if (in_array($method, ['set_role', 'add_role', 'remove_role'], true)) {
            $this->checkMethod(null, $method, $args, $taints, $ctx);
        }
    }

    /**
     * @param array<int,array<string,mixed>> $taints
     * @param array<string,mixed> $ctx
     */
    public function checkEcho(array $taints, array $ctx, string $sink): void
    {
        $ctx['sink_name'] = $sink;
        $taint = Taint::union(...$taints);
        $context = (string)($ctx['html_context'] ?? 'body');
        $fires = false;
        if (Taint::has($taint, 'html')) {
            $fires = true;
        } elseif (Taint::has($taint, 'attr') && in_array($context, ['attr', 'href', 'script', 'tag'], true)) {
            $fires = true;
        } elseif (Taint::has($taint, 'url') && $context === 'href') {
            $fires = true;
        }
        if (!$fires) {
            return;
        }
        $stored = !empty($taint['flags']['stored']);
        // Stored: attacker is the writer. Reflected: attacker is whoever
        // crafts the link; the victim's browser supplies the auth. An
        // admin-only page reflecting $_GET is an unauth reflected XSS.
        // Shortcode attributes keep their contributor floor either way.
        $rank = $stored
            ? max(GuardAnalyzer::baselineRank($ctx['entry']), (int)($taint['floor_rank'] ?? 0))
            : (int)($taint['floor_rank'] ?? 0);
        $this->emit(
            $stored ? 'Stored XSS' : 'Reflected XSS',
            ($stored ? 'Stored' : 'Reflected') . ' XSS via ' . $sink . ' in ' . $context . ' context without context-correct escaping',
            $ctx,
            $taint,
            'manage_options',
            ['confidence' => in_array($context, ['script', 'href'], true) ? 0.9 : 0.82,
             'privilege_rank' => $rank,
             'evidence' => [
                 'html_context' => $context,
                 'stored' => $stored,
                 'registered_option_sanitizers' => array_values(
                     $taint['flags']['registered_sanitizers'] ?? []),
                 'settings_registration_conditional' => (bool)array_filter(
                     $taint['flags']['registered_option_settings'] ?? [],
                     static fn (array $registration): bool =>
                         !empty($registration['conditional_registration'])
                 ),
                 'registered_sanitizer_is_output_escaping' => false,
             ]]
        );
    }

    /** @param array<string,mixed> $taint @param array<string,mixed> $ctx */
    public function checkInclude(string $kind, array $taint, array $ctx): void
    {
        $ctx['sink_name'] = $kind;
        if (Taint::has($taint, 'path') || Taint::has($taint, 'file')) {
            $this->accessControl('Local File Inclusion', 'Local file inclusion via ' . $kind . ' with tainted path',
                $ctx, $taint, 'manage_options', ['confidence' => 0.95, 'state_changing' => false]);
        }
    }

    /** @param array<string,mixed> $taint @param array<string,mixed> $ctx */
    public function checkEval(array $taint, array $ctx): void
    {
        $ctx['sink_name'] = 'eval';
        if (Taint::isTainted($taint)) {
            $this->accessControl('Remote Code Execution', 'Code execution via eval with tainted input',
                $ctx, $taint, 'manage_options', ['confidence' => 0.95, 'state_changing' => false]);
        }
    }

    // ------------------------------------------------------------ emission

    /**
     * Capability present + nonce missing on a state-changing sink = CSRF.
     * Capability missing = the underlying BAC/injection finding. Never both.
     *
     * @param array<string,mixed> $ctx
     * @param array<string,mixed> $taint
     * @param array<string,mixed> $options
     */
    private function accessControl(string $category, string $title, array $ctx, array $taint, string $requiredCap, array $options = []): void
    {
        $guards = $ctx['guards'] ?? GuardAnalyzer::emptyGuards();
        $capOk = GuardAnalyzer::hasCapAtLeast($guards, $requiredCap);
        if (!$capOk && !empty($options['meta_caps'])) {
            foreach ($options['meta_caps'] as $metaCap) {
                if (!empty($guards['meta_caps'][$metaCap])) {
                    $capOk = true;
                    break;
                }
            }
        }
        if ($capOk) {
            $stateChanging = $options['state_changing'] ?? true;
            if ($stateChanging && !GuardAnalyzer::nonceDominates($guards) && $this->csrfEligible($ctx['entry'])) {
                $caps = array_keys($guards['caps'] ?? []);
                $victimRank = $caps !== []
                    ? min(array_map(static fn (string $c): int => GuardAnalyzer::capRank($c), $caps))
                    : GuardAnalyzer::capRank($requiredCap);
                if ($victimRank >= 2) {
                    $csrfOptions = $options;
                    $csrfOptions['privilege_rank'] = $victimRank;
                    $csrfOptions['csrf'] = true;
                    $csrfOptions['confidence'] = min((float)($options['confidence'] ?? 0.85), 0.75);
                    $csrfOptions['evidence'] = array_merge($options['evidence'] ?? [], [
                        'victim_capability' => $requiredCap,
                        'attacker' => 'unauthenticated, victim browser',
                        'underlying_sink' => $title,
                    ]);
                    $this->emit('CSRF', 'CSRF: ' . $title . ' (capability check present, no dominating nonce)',
                        $ctx, $taint, $requiredCap, $csrfOptions);
                    return;
                }
            }
            return; // Authorized. This suppression is the precision engine.
        }
        $this->emit($category, $title, $ctx, $taint, $requiredCap, $options);
    }

    private function csrfEligible(EntryPoint $entry): bool
    {
        return in_array($entry->kind, ['ajax_priv', 'admin_init', 'admin_post', 'admin_hook', 'admin_page', 'public_hook', 'hook'], true);
    }

    /**
     * @param array<string,mixed> $ctx
     * @param array<string,mixed> $taint
     * @param array<string,mixed> $options
     */
    private function emit(string $category, string $title, array $ctx, array $taint, string $requiredCap, array $options = []): void
    {
        /** @var EntryPoint $entry */
        $entry = $ctx['entry'];
        $guards = $ctx['guards'] ?? GuardAnalyzer::emptyGuards();
        $rank = isset($options['privilege_rank'])
            ? (int)$options['privilege_rank']
            : GuardAnalyzer::privilegeFor($entry, $guards, $taint)->rank();
        $forceInfo = !empty($options['force_info']);

        if ($rank >= 6 && empty($options['csrf']) && !$forceInfo) {
            $this->suppressedOutOfScope++;
            return;
        }
        $file = (string)($ctx['file'] ?? $entry->file);
        $line = (int)($ctx['line'] ?? $entry->line);
        $dedupeKey = implode('|', [$category, $file, (string)$line, $entry->kind, $entry->hook, (string)$rank]);
        if (isset($this->seen[$dedupeKey])) {
            return;
        }
        $this->seen[$dedupeKey] = true;

        $score = $this->scoreFor($category, $rank);
        $tier = $forceInfo || $rank === 5 ? 'info'
            : ($score >= 9.0 ? 'critical' : ($score >= 7.0 ? 'high' : ($score >= 4.0 ? 'medium' : 'low')));
        $privilege = Privilege::fromRank($rank);

        $callGraph = $ctx['call_graph'] ?? [];
        $callGraph[] = ['file' => $file, 'line' => $line, 'function' => (string)($ctx['sink_name'] ?? 'sink')];

        $missing = [];
        if (($guards['caps'] ?? []) === [] && ($guards['meta_caps'] ?? []) === []) {
            $missing[] = 'capability:' . $requiredCap;
        }
        if (!GuardAnalyzer::nonceDominates($guards)) {
            $missing[] = 'nonce';
        }

        $this->findings[] = [
            'id' => substr(sha1($dedupeKey . '|' . $title), 0, 16),
            'category' => $category,
            'title' => $title,
            'severity' => $tier,
            'bounty_tier' => $tier,
            'privilege' => $privilege->value,
            'privilege_rank' => $rank,
            'cvss_score' => $score,
            'cvss_vector' => $this->vectorFor($category, $rank, !empty($options['csrf'])),
            'confidence' => round((float)($options['confidence'] ?? 0.85), 2),
            'entry' => [
                'kind' => $entry->kind,
                'hook' => $entry->hook,
                'file' => $entry->file,
                'line' => $entry->line,
                'callback' => $entry->toArray()['callback'],
                'permission_callback' => $entry->toArray()['permission_callback'],
                'methods' => $entry->extra['methods'] ?? null,
                'route' => $entry->extra['route'] ?? null,
                'extra' => $entry->extra,
            ],
            'sink' => [
                'name' => (string)($ctx['sink_name'] ?? 'sink'),
                'file' => $file,
                'line' => $line,
            ],
            'guard_analysis' => [
                'caps_dominating' => array_keys($guards['caps'] ?? []),
                'meta_caps_dominating' => array_keys($guards['meta_caps'] ?? []),
                'meta_cap_objects_dominating' => array_keys($guards['meta_cap_objects'] ?? []),
                'nonce_dominating' => !empty($guards['nonce']),
                'referer_dominating' => !empty($guards['referer']),
                'logged_in_only' => !empty($guards['logged_in']),
                'traps' => array_keys($guards['traps'] ?? []),
                'missing' => $missing,
            ],
            'call_graph' => $callGraph,
            'code_slice' => $this->codeSlice($entry, $callGraph, $file, $line),
            'evidence' => array_merge($options['evidence'] ?? [], [
                'taint_sources' => Taint::labels($taint),
                'taint_contexts' => array_keys($taint['ctx'] ?? []),
                'required_capability' => $requiredCap,
            ]),
            'routing' => $this->routingFor($tier, $rank),
        ];
    }

    /** @param array<int,array<string,mixed>> $callGraph */
    private function codeSlice(EntryPoint $entry, array $callGraph, string $sinkFile, int $sinkLine): string
    {
        $parts = [];
        $seen = [];
        $add = function (string $file, int $line) use (&$parts, &$seen): void {
            $key = $file . ':' . $line;
            if (!isset($seen[$key])) {
                $seen[$key] = true;
                $parts[] = $this->index->slice($file, $line, 3);
            }
        };
        $add($entry->file, $entry->line);
        foreach ($callGraph as $node) {
            $add((string)$node['file'], (int)$node['line']);
        }
        $add($sinkFile, $sinkLine);
        return implode("\n\n", $parts);
    }

    private function scoreFor(string $category, int $rank): float
    {
        $table = [
            'Broken Access Control' => [9.8, 8.8, 8.8, 7.2, 6.5, 5.3, 0.0],
            'Auth Bypass' => [9.8, 9.8, 8.8, 7.2, 6.5, 5.3, 0.0],
            'SQL Injection' => [9.8, 8.8, 8.8, 7.2, 6.5, 5.3, 0.0],
            'Arbitrary File Upload' => [9.8, 8.8, 8.8, 7.2, 6.5, 5.3, 0.0],
            'Arbitrary File Write' => [9.8, 8.8, 8.8, 7.2, 6.5, 5.3, 0.0],
            'Local File Inclusion' => [9.8, 8.8, 8.8, 7.2, 6.5, 5.3, 0.0],
            'PHP Object Injection' => [9.8, 8.8, 8.8, 7.2, 6.5, 5.3, 0.0],
            'Remote Code Execution' => [9.8, 8.8, 8.8, 7.2, 6.5, 5.3, 0.0],
            'Arbitrary File Deletion' => [7.5, 6.5, 6.5, 5.3, 4.3, 3.1, 0.0],
            'Path Traversal' => [7.5, 6.5, 6.5, 5.3, 4.3, 3.1, 0.0],
            'SSRF' => [7.5, 6.5, 6.5, 5.3, 4.3, 3.1, 0.0],
            'Stored XSS' => [6.4, 6.4, 6.4, 5.4, 4.8, 3.1, 0.0],
            'Reflected XSS' => [6.1, 5.4, 5.4, 4.8, 4.3, 3.1, 0.0],
            'CSRF' => [8.8, 6.5, 6.5, 5.4, 8.8, 5.3, 8.8],
            'Open Redirect' => [6.1, 5.4, 5.4, 4.8, 4.3, 3.1, 0.0],
        ];
        $row = $table[$category] ?? [5.3, 4.3, 4.3, 3.1, 3.1, 3.1, 0.0];
        return $row[max(0, min(6, $rank))];
    }

    private function vectorFor(string $category, int $rank, bool $csrf): string
    {
        $pr = $csrf || $rank === 0 ? 'N' : ($rank <= 4 ? 'L' : 'H');
        $ui = in_array($category, ['Stored XSS', 'Reflected XSS', 'CSRF'], true) ? 'R' : 'N';
        $impact = match ($category) {
            'Broken Access Control', 'Auth Bypass', 'SQL Injection', 'Arbitrary File Upload',
            'Arbitrary File Write', 'Local File Inclusion', 'PHP Object Injection',
            'Remote Code Execution', 'CSRF' => 'C:H/I:H/A:H',
            'Arbitrary File Deletion' => 'C:N/I:N/A:H',
            'Path Traversal', 'SSRF' => 'C:H/I:N/A:N',
            'Stored XSS', 'Reflected XSS' => 'C:L/I:L/A:N',
            default => 'C:N/I:L/A:N',
        };
        return 'CVSS:3.1/AV:N/AC:L/PR:' . $pr . '/UI:' . $ui . '/S:U/' . $impact;
    }

    /** @return array{wordfence:string,patchstack:string,note:string} */
    private function routingFor(string $tier, int $rank): array
    {
        if ($tier === 'info' || $rank >= 5) {
            return [
                'wordfence' => 'out_of_scope',
                'patchstack' => 'possible',
                'note' => 'Admin/shop-manager level. Route to Patchstack only if still in scope; do not spend a Wordfence slot.',
            ];
        }
        return [
            'wordfence' => 'likely',
            'patchstack' => 'likely',
            'note' => 'Unauth to editor level. Verify install band and scope before submitting.',
        ];
    }

    // ------------------------------------------------------------ helpers

    /** @return string[] literal array keys */
    private function arrayKeys(Node $node): array
    {
        if (!$node instanceof Array_) {
            return [];
        }
        return array_keys(AstUtil::arrayByKey($node));
    }

    /**
     * Upload validation signals in the enclosing function. Strong means an
     * extension allowlist plus a filetype/MIME check. wp_check_filetype()
     * alone, with its result ignored, is weak.
     *
     * @param array<string,mixed> $ctx
     * @return array{strong:bool,weak:bool,signals:string[]}
     */
    private function uploadValidation(array $ctx): array
    {
        $signals = [];
        $node = $ctx['function_node'] ?? null;
        if (!$node instanceof Node) {
            return ['strong' => false, 'weak' => false, 'signals' => []];
        }
        $finder = new NodeFinder();
        $hasFiletypeCheck = false;
        $hasAllowlist = false;
        $hasMime = false;
        foreach ($finder->findInstanceOf([$node], FuncCall::class) as $call) {
            $name = AstUtil::funcName($call);
            $short = $name !== null && str_contains($name, '\\') ? substr($name, strrpos($name, '\\') + 1) : $name;
            if (in_array($short, ['wp_check_filetype', 'wp_check_filetype_and_ext', 'wp_ext2type', 'mime_content_type', 'finfo_file'], true)) {
                $hasFiletypeCheck = true;
                $signals[] = (string)$short;
            }
            if ($short === 'in_array' && isset($call->args[1]) && $call->args[1]->value instanceof Array_) {
                $values = [];
                foreach ($call->args[1]->value->items as $item) {
                    $v = $item !== null ? AstUtil::literalString($item->value) : null;
                    if ($v !== null) {
                        $values[] = strtolower($v);
                    }
                }
                $safe = array_intersect($values, ['jpg', 'jpeg', 'png', 'gif', 'webp', 'pdf', 'txt', 'csv']);
                $dangerous = array_intersect($values, ['php', 'phtml', 'phar', 'html', 'htm', 'svg', 'js']);
                if ($safe !== [] && $dangerous === []) {
                    $hasAllowlist = true;
                    $signals[] = 'extension_allowlist:' . implode(',', $values);
                }
            }
        }
        foreach ($finder->findInstanceOf([$node], String_::class) as $string) {
            if (preg_match('#^(image|application|text)/[a-z0-9.+-]+$#i', $string->value)) {
                $hasMime = true;
                $signals[] = 'mime:' . $string->value;
                break;
            }
        }
        foreach ($finder->findInstanceOf([$node], MethodCall::class) as $call) {
            $method = AstUtil::methodName($call);
            if (in_array($method, ['get_mime_type', 'check_filetype'], true)) {
                $hasFiletypeCheck = true;
                $signals[] = 'method:' . $method;
            }
        }
        return [
            'strong' => $hasAllowlist && ($hasFiletypeCheck || $hasMime),
            'weak' => $hasFiletypeCheck || $hasAllowlist || $hasMime,
            'signals' => array_values(array_unique($signals)),
        ];
    }
}
