# Context7 verification — EchoGraph assumptions (2026-12-29)

Verified via Context7 (resolve-library-id + query-docs) against
duckdb/duckdb, duckdb/duckdb-python, /websites/duckdb (v2.0 docs),
/websites/developer_wordpress_reference_functions,
/websites/developer_wordpress_reference_hooks, phpstan/phpstan,
vimeo/psalm, nikic/php-parser.

## DuckDB (local pin 1.5.x; installed/verifed locally: 1.5.6)
- Python: duckdb.connect(database=":memory:", read_only=False, config={})
  — read_only connections remain supported (duckdb_python.cpp binding).
  EchoGraph duckdb_store.py uses connect(path) / connect(path, read_only=True)
  — CORRECT.
- Parameterized COPY: con.execute("COPY (SELECT ...) TO ? (FORMAT parquet,
  COMPRESSION zstd, ROW_GROUP_SIZE 122880)", [path]) — matches
  test_write_overwrite.py pattern (FORMAT fmt, PARTITION_BY variant also
  confirmed). OVERWRITE_OR_IGNORE/APPEND ignore existing files; plain
  COPY into non-empty dir errors — EchoGraph writes fresh shard paths,
  consistent.
- read_parquet(?) parameterized scans used in duckdb_store.py — supported.
- ASOF: relational API join(how="asof") confirmed; SQL ASOF JOIN syntax
  exists in DuckDB dialect (needs equality key + single inequality).
  EchoGraph does not currently use SQL ASOF — no assumption violated.
- Local proof: tests/test_duckdb_local_first.py 7 passed on 1.5.6.

## WordPress (developer.wordpress.org reference)
- register_rest_route permission_callback: REQUIRED since WP 5.5
  (missing -> _doing_it_wrong notice). Returning '' grants access;
  '__return_true' preferred for public routes. Dispatch skips check when
  callback empty (!empty()).
  -> FIXED: cog3_graph/indexer.py _classify_hook now treats '', 'null',
  '__return_true' as public; cog4_gates/pipeline.py role attach mirrors
  this. cog3_graph/actor_lattice.py already correct (''/null -> ANONYMOUS).
  NOTE: PHP bridge maps '' callback to null (parse_plugin.php:621), so
  the indexer fix mainly covers the Python fallback parser path
  (php_parser_fallback.py raw or None) and direct DB rows.
- wp_ajax_ (authenticated) vs wp_ajax_nopriv_ (unauthenticated):
  separate registrations required; nopriv handler does not fire for
  logged-in users via the nopriv hook and vice versa. EchoGraph Cog3
  classification matches.
- Nonces: check_ajax_referer/wp_verify_nonce are NOT authentication or
  authorization ("Never rely on nonces for access control; use
  current_user_can()"). EchoGraph G2 correctly ignores nonce alone.

## PHPStan / Psalm / parsers
- PHPStan: analyse --error-format=json (minified JSON, redirect to file),
  --level, -c config, --no-progress all confirmed.
  cog4_gates/engines/phpstan_runner.py invocation — CORRECT.
- Psalm 7: --taint-analysis --output-format=json|sarif, --no-progress,
  --config confirmed; json includes taint_trace. cog4 psalm_runner —
  CORRECT; major-version-7 pin enforced.
- nikic/php-parser 5.x: ParserFactory::createForNewestSupportedVersion()
  (create() removed in 5.0), ErrorHandler\\Collecting for partial AST.
  cog3_graph/php_bridge/parse_plugin.php uses createForNewestSupportedVersion
  + Collecting — CORRECT. Pins: bridge ~5.3.0, php-engine ^5.0,
  php_worker_runner _PARSER_VERSION=5.3.0 (must equal php-engine manifest).
- tree-sitter-php fallback records parser/grammar versions
  (tree_sitter_fallback.py) — no CLI flag assumptions found to contradict.

## Remaining caveat
Context7 DuckDB ASOF SQL syntax snippet was thin (relational 'asof' join
type confirmed instead). If EchoGraph adopts SQL ASOF JOIN later,
re-verify inequality direction semantics against /websites/duckdb FROM/JOIN docs.
