# wp-audit-utility

WordPress plugin security auditing utility built for bounty triage:
entry-point mapping, guard-dominance analysis, typed taint tracking, and
sink rules, orchestrated at corpus scale.

The design goal is precision at the privilege boundary. A finding is
entry privilege + dominating guards + sink + typed taint. Admin-guarded
sinks are suppressed and counted, shop-manager sinks are INFO, and
`is_admin()`, `is_user_logged_in()`, and a bare nonce are never treated
as authorization.

## Architecture

```
manifest / zip / directory
        |
        v
Tier 1  Go orchestrator (orchestrator/)
        pre-filter: entry-point surface tokens, install band, metadata
        worker pool: persistent PHP engine subprocesses, timeout + restart
        output: findings.ndjson, findings.sarif, summary.json
        |
        v
Tier 2  PHP AST engine (php-engine/, nikic/php-parser)
        EntryPointIndexer  hooks, ajax, admin_post, REST, shortcodes, blocks,
                           admin pages, loader-pattern registration
        SymbolIndex        functions, methods, closures, callback resolution
        GuardAnalyzer      capability/nonce dominance, early-exit, traps
        TaintTracker       inter-procedural typed taint, HTML context
        RuleEngine         BAC, CSRF, SQLi, XSS, upload, file, POI, SSRF, LFI
        Analyzer           stored-value index, dedupe, ranking, metadata
```

## Install

Requirements: PHP 8.3+, Composer, Go 1.22+.

```bash
make install   # composer install in php-engine/
make build     # bin/orchestrator
make test      # PHPUnit fixture suite
```

## Analyze one plugin

```bash
php php-engine/bin/analyze.php --plugin-dir=/path/to/plugin --slug=my-plugin
php php-engine/bin/analyze.php --plugin-dir=/path/to/plugin --include-oos
make analyze-example
```

Output is JSON: `plugin` metadata, `stats` (files, entry points,
unresolved callbacks, parse errors, suppressed out-of-scope count), and
`findings` sorted by CVSS score then privilege.

## Analyze a corpus

Manifest is JSONL, one plugin per line:

```json
{"slug":"example-plugin","version":"1.2.3","active_installs":20000,"zip_path":"/path/to/example-plugin.zip"}
{"slug":"another-plugin","version":"4.5.6","active_installs":100000,"dir":"/path/to/another-plugin"}
```

```bash
./bin/orchestrator \
  -manifest plugins.jsonl \
  -workers 8 \
  -engine php-engine/bin/analyze.php \
  -min-installs 1000 -max-installs 500000 \
  -out findings.ndjson -sarif findings.sarif -summary summary.json
```

Single plugin through the orchestrator:

```bash
./bin/orchestrator -input /path/to/plugin.zip -engine php-engine/bin/analyze.php
```

Findings are ranked by CVSS score, then active installs, then
confidence: expected dollars per human hour, not raw count.

## Finding schema

```json
{
  "plugin_slug": "example-plugin",
  "plugin_version": "1.2.3",
  "active_installs": 20000,
  "id": "…",
  "category": "Broken Access Control",
  "title": "Critical option update via update_option('default_role')",
  "severity": "critical",
  "bounty_tier": "critical",
  "privilege": "unauth",
  "privilege_rank": 0,
  "cvss_score": 9.8,
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "confidence": 0.95,
  "entry": {"kind": "rest", "hook": "example/v1/settings", "file": "…", "line": 12},
  "sink": {"name": "update_option", "file": "…", "line": 34},
  "guard_analysis": {
    "caps_dominating": [],
    "nonce_dominating": false,
    "traps": ["is_admin_only"],
    "missing": ["capability:manage_options", "nonce"]
  },
  "call_graph": [{"file": "…", "line": 12, "function": "rest:example/v1/settings"}],
  "code_slice": "…entry, call sites, and sink with line markers…",
  "evidence": {"taint_sources": ["$request->get_param(role)"], "required_capability": "manage_options"},
  "routing": {"wordfence": "likely", "patchstack": "likely", "note": "…"}
}
```

## Guard semantics

- `admin_init`, `wp_ajax_*`, and `admin_post_*` are Subscriber+ reachable.
  `is_admin()` checks the URL path, not the user, and is recorded as a
  trap in `guard_analysis.traps`.
- A nonce is CSRF protection, not authorization. Nonce-only handlers
  still produce BAC findings, with `nonce_dominating: true` as evidence.
- `check_ajax_referer()` / `check_admin_referer()` die on failure, so a
  bare call dominates everything after it. `check_ajax_referer($a, false)`
  does not. A bare `wp_verify_nonce(...);` whose return value is discarded
  protects nothing.
- Early-exit guards dominate: `if (!current_user_can(...) || !wp_verify_nonce(...)) exit;`
  makes both facts hold after the `if`. `if (!(A && B)) exit;` guarantees
  neither, and is treated that way.
- A guard after the sink does not dominate the sink.
- REST `permission_callback` bodies are scanned for capability and
  meta-cap checks. Missing or `__return_true` is unauth. `__return_false`
  is admin-level and suppressed.
- Capability present + nonce missing on a state-changing sink is CSRF,
  reported once with the victim capability, never as both BAC and CSRF.
- Meta caps (`edit_post`, `edit_user`, `delete_post`) suppress the
  matching object-level sink.

## Taint semantics

Taint is typed by sink context: `sql`, `html`, `attr`, `url`, `path`,
`file`, `object`, `option`, `user`, `ssrf`, `authz`. Sanitizers clear
only the contexts they neutralize:

- `esc_html` clears `html`, not `attr` or `url`. Echoing it in `href`
  still fires.
- `sanitize_text_field` clears `html`, not `attr`, `url`, or `sql`.
- `esc_attr` clears `html` and `attr`. `esc_url` clears `url`, `attr`,
  `html`, `ssrf`.
- `intval` / `absint` / casts leave only `authz`: safe in SQL, still
  meaningful as an object ID for BAC.
- `esc_sql` only suppresses SQLi when the value lands inside quotes.
  `ORDER BY` / `GROUP BY` / `LIMIT` contexts still fire.
- `$wpdb->prepare` with placeholders clears `sql` for values. A tainted
  format string stays dangerous.
- `sanitize_file_name` clears `path`, not `file`: the extension survives.
- Unknown functions pass taint through. `wp_unslash`, `base64_decode`,
  `json_decode`, and `sprintf` behave correctly by default.

Sources: `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`,
tainted `$_SERVER` keys, `php://input`, `$request->get_param()` and
friends, shortcode/block attributes at contributor floor, and stored
values.

Second-order: meta/option keys written by a low-privilege entry point
are indexed with the writer's privilege. Loading those keys elsewhere
produces stored taint at writer privilege, which is what makes stored
XSS and stored POI report the attacker, not the viewer. Admin-only
writes are excluded.

Inter-procedural: local functions, `$this->methods`, static calls,
unique-name methods, closures, `array_map` callbacks, and
`call_user_func` with literal callbacks are analyzed inline with
argument taint and inherited guards. Depth cap 3, visited-set on
symbol + taint signature + guard signature + entry.

## Rules

| Category | Fires when |
|---|---|
| Broken Access Control | Option/meta/user/post/role write without dominating capability or meta cap |
| Auth Bypass | `wp_set_auth_cookie` / `wp_set_current_user` reachable low-priv |
| CSRF | Capability dominates, nonce does not, state-changing sink |
| SQL Injection | `sql` taint reaches `$wpdb` query methods or tainted table name |
| Stored / Reflected XSS | `html` taint echoed, or `attr`/`url` taint in attribute/href/script context |
| Arbitrary File Upload | `move_uploaded_file` without extension allowlist + filetype/MIME check, or upload helpers with checks disabled |
| Arbitrary File Write / Deletion | Tainted path or content reaches write/delete sinks |
| Path Traversal | Tainted path reaches file read sinks |
| Local File Inclusion | Tainted path reaches `include` / `require` |
| PHP Object Injection | `object` taint reaches `unserialize` without `allowed_classes => false` |
| SSRF | Tainted URL reaches `wp_remote_*` or curl; `wp_safe_remote_*` is INFO only |
| Remote Code Execution | Tainted input reaches exec/eval/assert or tainted callback |
| Open Redirect | Tainted location reaches `wp_redirect` / `header(Location:)` |

Privilege ladder: unauth, subscriber, contributor, author, editor,
shop_manager (INFO), admin (suppressed, counted in
`stats.suppressed_out_of_scope`). Routing hints mark Wordfence vs
Patchstack likelihood; verify scope and install band before spending a
pending-report slot.

## Tests

Seventeen fixtures under `php-engine/tests/fixtures/` cover the traps that
matter: is_admin-only, REST `__return_true`, nopriv upload, esc_sql
ORDER BY, second-order stored XSS, CSRF vs BAC, guard-after-sink,
nonce-alone, shortcode attribute context XSS, loader-pattern
registration, low-capability admin page, shop-manager INFO, and
patched AJAX / REST meta-cap / prepared-query / upload handlers that
must produce zero findings.

```bash
make test
```

## Known limitations

- Dynamic hook names, dynamic callbacks, and variable functions are
  recorded as unresolved (`stats.unresolved`) rather than guessed.
- `$obj->method()` resolves only when the method name is unique in the
  plugin. `$this->method()` and static calls resolve exactly.
- Guard facts from helper predicates (`if (!$this->can_edit()) exit;`)
  are not yet inlined; the helper body is analyzed as a callee, but its
  return value does not contribute guard facts at the call site.
- Upload validation is function-scoped signal detection, not a proof
  that the validated extension is the one used in the destination path.
- Stored-value indexing is key-literal based. Dynamic meta/option keys
  break the chain in both directions.
- HTML context is tracked from inline HTML. Context built entirely in
  string concatenation defaults to body context.
- No dynamic confirmation yet. Findings are static candidates ranked for
  human verification, not confirmed vulnerabilities.

## Next steps

1. Guard-predicate inlining: treat local helper returns as guard facts.
2. Dynamic confirmation harness: install plugin, seed users per role,
   replay entry points, confirm state change / output.
3. Corpus fetcher: wordpress.org SVN/API intake with slug/version/SHA-256
   state, install-band filtering, and incremental re-scan on update.
4. Labeled feedback loop: submission outcomes back into confidence and
   routing, optimized for dollars per human hour and per pending slot.
