<?php
declare(strict_types=1);

/**
 * Engine entry point.
 *
 * Single mode:
 *   php bin/analyze.php --plugin-dir=/path/to/plugin --slug=my-plugin [--include-oos]
 *
 * Worker mode (used by the Go orchestrator, one JSON job per stdin line,
 * one JSON result per stdout line):
 *   php bin/analyze.php --worker
 *   {"id":1,"plugin_dir":"/path","slug":"my-plugin","options":{"include_oos":false}}
 */

$autoload = __DIR__ . '/../vendor/autoload.php';
if (is_file($autoload)) {
    require $autoload;
} else {
    foreach (['Model', 'EntryPointIndexer', 'SymbolIndex', 'GuardAnalyzer', 'RuleEngine', 'TaintTracker', 'Analyzer'] as $file) {
        require __DIR__ . '/../src/' . $file . '.php';
    }
}

if (!class_exists('PhpParser\\ParserFactory')) {
    fwrite(STDERR, "nikic/php-parser not installed. Run: composer install\n");
    exit(3);
}

use WpAudit\Analyzer;

$options = getopt('', ['plugin-dir:', 'slug:', 'worker', 'include-oos']);

if (isset($options['worker'])) {
    while (($line = fgets(STDIN)) !== false) {
        $line = trim($line);
        if ($line === '') {
            continue;
        }
        $job = json_decode($line, true);
        $id = is_array($job) ? ($job['id'] ?? null) : null;
        try {
            if (!is_array($job) || empty($job['plugin_dir']) || !is_dir((string)$job['plugin_dir'])) {
                throw new RuntimeException('plugin_dir missing or not a directory');
            }
            $analyzer = new Analyzer((string)$job['plugin_dir'], [
                'slug' => $job['slug'] ?? null,
                'include_oos' => !empty($job['options']['include_oos']),
            ]);
            $response = ['id' => $id, 'ok' => true, 'result' => $analyzer->run()];
        } catch (Throwable $e) {
            $response = ['id' => $id, 'ok' => false, 'error' => $e->getMessage()];
        }
        fwrite(STDOUT, json_encode($response, JSON_UNESCAPED_SLASHES) . "\n");
        fflush(STDOUT);
    }
    exit(0);
}

$pluginDir = $options['plugin-dir'] ?? null;
if ($pluginDir === null) {
    foreach ($GLOBALS['argv'] as $arg) {
        if (is_string($arg) && is_dir($arg)) {
            $pluginDir = $arg;
            break;
        }
    }
}
if ($pluginDir === null || !is_dir((string)$pluginDir)) {
    fwrite(STDERR, "Usage: php bin/analyze.php --plugin-dir=/path/to/plugin [--slug=name] [--include-oos]\n");
    fwrite(STDERR, "   or: php bin/analyze.php --worker\n");
    exit(2);
}

$analyzer = new Analyzer((string)$pluginDir, [
    'slug' => $options['slug'] ?? null,
    'include_oos' => isset($options['include-oos']),
]);
echo json_encode($analyzer->run(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
