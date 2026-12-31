<?php
declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use WpAudit\Analyzer;

final class AnalyzerTest extends TestCase
{
    /** @return array<string,mixed> */
    private function analyze(string $fixture, bool $includeOos = false): array
    {
        $dir = __DIR__ . '/fixtures/' . $fixture;
        return (new Analyzer($dir, ['slug' => $fixture, 'include_oos' => $includeOos]))->run();
    }

    /** @param array<string,mixed> $result @return string[] */
    private function categories(array $result): array
    {
        return array_column($result['findings'], 'category');
    }

    /** @param array<string,mixed> $result @return array<string,mixed>|null */
    private function firstByCategory(array $result, string $category): ?array
    {
        foreach ($result['findings'] as $finding) {
            if ($finding['category'] === $category) {
                return $finding;
            }
        }
        return null;
    }

    public function testIsAdminOnlyIsUnauthBac(): void
    {
        $result = $this->analyze('vuln-is-admin-only');
        $finding = $this->firstByCategory($result, 'Broken Access Control');
        self::assertNotNull($finding);
        // admin_init is reachable by any logged-in user; is_admin() is a
        // trap, not a guard. Baseline is subscriber, never admin.
        self::assertSame('subscriber', $finding['privilege']);
        self::assertContains('is_admin_only', $finding['guard_analysis']['traps']);
    }

    public function testRestReturnTrueIsUnauthBac(): void
    {
        $result = $this->analyze('vuln-rest-return-true');
        $finding = $this->firstByCategory($result, 'Broken Access Control');
        self::assertNotNull($finding);
        self::assertSame('unauth', $finding['privilege']);
        self::assertSame('rest', $finding['entry']['kind']);
    }

    public function testOrGuardOnlyGetsFactsCommonToBothBranches(): void
    {
        $result = $this->analyze('vuln-or-weak-cap');
        $finding = $this->firstByCategory($result, 'Broken Access Control');
        self::assertNotNull($finding);
        self::assertSame('subscriber', $finding['privilege']);
    }

    public function testRestPermissionUnrelatedCapabilityCheckDoesNotAuthorize(): void
    {
        $result = $this->analyze('vuln-rest-unrelated-cap');
        $finding = $this->firstByCategory($result, 'Broken Access Control');
        self::assertNotNull($finding);
        // This analyzer's conservative baseline for non-literal REST
        // permission callbacks is subscriber; the discarded admin check must
        // not promote that baseline or suppress the finding.
        self::assertSame('subscriber', $finding['privilege']);
    }

    public function testNoprivUpload(): void
    {
        $result = $this->analyze('vuln-nopriv-upload');
        $finding = $this->firstByCategory($result, 'Arbitrary File Upload');
        self::assertNotNull($finding);
        self::assertSame('unauth', $finding['privilege']);
    }

    public function testEscSqlOrderByIsSqli(): void
    {
        $result = $this->analyze('vuln-sqli-esc-sql-orderby');
        $finding = $this->firstByCategory($result, 'SQL Injection');
        self::assertNotNull($finding);
        self::assertSame('subscriber', $finding['privilege']);
        self::assertTrue($finding['evidence']['esc_sql_unquoted']);
    }

    public function testStoredXssSecondOrder(): void
    {
        $result = $this->analyze('vuln-stored-xss');
        $finding = $this->firstByCategory($result, 'Stored XSS');
        self::assertNotNull($finding);
        self::assertSame('subscriber', $finding['privilege']);
    }

    public function testCapWithoutNonceIsCsrfNotBac(): void
    {
        $result = $this->analyze('vuln-csrf');
        self::assertContains('CSRF', $this->categories($result));
        self::assertNotContains('Broken Access Control', $this->categories($result));
    }

    public function testMiscSinks(): void
    {
        $categories = $this->categories($this->analyze('vuln-misc-sinks'));
        self::assertContains('PHP Object Injection', $categories);
        self::assertContains('SSRF', $categories);
        self::assertContains('Local File Inclusion', $categories);
        self::assertContains('Reflected XSS', $categories);
    }

    public function testGuardAfterSinkStillFires(): void
    {
        $result = $this->analyze('vuln-guard-after');
        self::assertContains('Broken Access Control', $this->categories($result));
    }

    public function testNonceAloneIsNotAuthorization(): void
    {
        $result = $this->analyze('vuln-nonce-alone');
        $finding = $this->firstByCategory($result, 'Broken Access Control');
        self::assertNotNull($finding);
        self::assertTrue($finding['guard_analysis']['nonce_dominating']);
        self::assertSame('subscriber', $finding['privilege']);
    }

    public function testPatchedAjaxHasNoFindings(): void
    {
        self::assertSame([], $this->analyze('patched-ajax')['findings']);
    }

    public function testPatchedRestMetaCapHasNoFindings(): void
    {
        self::assertSame([], $this->analyze('patched-rest')['findings']);
    }

    public function testPatchedPreparedHasNoFindings(): void
    {
        self::assertSame([], $this->analyze('patched-prepared')['findings']);
    }

    public function testPatchedUploadHasNoFindings(): void
    {
        self::assertSame([], $this->analyze('patched-upload')['findings']);
    }

    public function testShortcodeAttrEscHtmlInHrefIsContributorXss(): void
    {
        $result = $this->analyze('vuln-shortcode-attr-xss');
        $finding = $this->firstByCategory($result, 'Reflected XSS');
        self::assertNotNull($finding);
        self::assertSame('contributor', $finding['privilege']);
        self::assertSame('href', $finding['evidence']['html_context']);
    }

    public function testLoaderPatternRegistration(): void
    {
        $result = $this->analyze('vuln-loader-registration');
        $finding = $this->firstByCategory($result, 'Broken Access Control');
        self::assertNotNull($finding);
        self::assertSame('subscriber', $finding['privilege']);
    }

    public function testAdminPageLowCapability(): void
    {
        $result = $this->analyze('vuln-admin-page-low-cap');
        $finding = $this->firstByCategory($result, 'Broken Access Control');
        self::assertNotNull($finding);
        self::assertSame('subscriber', $finding['privilege']);
        self::assertContains('read', $finding['guard_analysis']['caps_dominating']);
    }

    public function testShopManagerIsInfoAndFilteredByDefault(): void
    {
        self::assertSame([], $this->analyze('vuln-shop-manager-info')['findings']);
        $withOos = $this->analyze('vuln-shop-manager-info', true);
        self::assertNotSame([], $withOos['findings']);
        self::assertSame('info', $withOos['findings'][0]['bounty_tier']);
        self::assertSame('shop_manager', $withOos['findings'][0]['privilege']);
    }

    public function testSettingsRegistrationMetadataIsSeparateAndConditional(): void
    {
        $result = $this->analyze('settings-registration');
        $storedXss = $this->firstByCategory($result, 'Stored XSS');
        self::assertNotNull($storedXss);
        self::assertSame(2, $result['stats']['entry_points']);
        self::assertSame(2, $result['stats']['settings_registrations']);

        $registrations = [];
        foreach ($result['settings_registrations'] as $registration) {
            $registrations[$registration['option_name']] = $registration;
        }
        self::assertSame('string', $registrations['plugin_option']['type']);
        self::assertTrue($registrations['plugin_option']['show_in_rest']);
        self::assertSame(
            'sanitize_text_field',
            $registrations['plugin_option']['sanitize_callback']['name']
        );
        self::assertFalse(
            $registrations['plugin_option']['conditional_registration']
        );
        self::assertTrue(
            $registrations['plugin_conditional_option']['conditional_registration']
        );
        self::assertNotEmpty(
            $registrations['plugin_conditional_option']['condition_context']
        );
        self::assertContains(
            'sanitize_text_field',
            array_column(
                $storedXss['evidence']['registered_option_sanitizers'],
                'name'
            )
        );
        self::assertFalse(
            $storedXss['evidence']['registered_sanitizer_is_output_escaping']
        );
    }

    public function testHeredocCommentAndLiveSinkAfterHeredoc(): void
    {
        // PhpParser (not a hand-rolled stripper) drives this engine, so
        // apostrophes inside heredocs/nowdocs/strings cannot flip comment
        // state: the commented-out sinks must not fire, the live one must.
        $result = $this->analyze('vuln-heredoc-comment');
        self::assertCount(1, $result['findings']);
        $finding = $result['findings'][0];
        self::assertSame('update_option', $finding['sink']['name']);
        // sink.file is already emitted at RuleEngine emit time; prove it.
        self::assertSame('plugin.php', $finding['sink']['file']);
        self::assertSame(19, $finding['sink']['line']);
    }

    public function testClosureAndArrowFunctionEntryPointsCountSinks(): void
    {
        $result = $this->analyze('vuln-closure-sinks');
        self::assertCount(2, $result['findings']);
        $lines = array_column(array_column($result['findings'], 'sink'), 'line');
        sort($lines);
        self::assertSame([8, 12], $lines);
    }

    public function testSinksInsideInvokedClosureVariablesCount(): void
    {
        // $writer(...) via call_user_func, $arrow(...), direct $direct(...),
        // and an IIFE: all four sinks inside closures must be counted.
        $result = $this->analyze('vuln-closure-variable-sinks');
        self::assertCount(4, $result['findings']);
        $lines = array_column(array_column($result['findings'], 'sink'), 'line');
        sort($lines);
        self::assertSame([10, 14, 18, 22], $lines);
    }

    public function testPreparedQueryRequiresMatchingPlaceholders(): void
    {
        $safe = $this->analyze('patched-prepared');
        self::assertNotContains('SQL Injection', $this->categories($safe));

        $misuse = $this->analyze('vuln-prepared-misuse');
        $finding = $this->firstByCategory($misuse, 'SQL Injection');
        self::assertNotNull($finding);
        self::assertTrue($finding['evidence']['wpdb_prepare_misuse']);
    }
}
