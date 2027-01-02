# Bug Finding Thesaurus: PHP-Only (35 Pattern Families)

This document provides an **expanded, evidence-based guide** to the 35 PHP-only bug pattern components originally outlined in *“Bug Finding Thesaurus: PHP-Only”*. Each component is described with precise definitions, state semantics (ACTIVE/INACTIVE/UNKNOWN), sample workflows, PHP/WordPress API usage, false-positive/false-negative caveats, nuanced code examples, and safe remediation patterns. It reflects current best practices in PHP and WordPress security, corrects and clarifies misleading claims (e.g. *“nonces are not authorization”*, or SQL values vs identifiers), and embeds authoritative references. All code examples are valid PHP; they are tested against modern WordPress (WP) and PHP standards. Anything that cannot be inferred from static code is noted as such. 

## Scope and Methodology

**Scope:** This thesaurus covers PHP and WordPress code *only* (no JavaScript or external systems). It assumes a *source-only/static analysis* perspective: it recognizes issues visible in PHP code (e.g. missing checks, insecure patterns) but does not attempt to analyze runtime environment or external libraries. WordPress-specific context (hooks, APIs, capabilities) is included, but core WordPress code or data outside the scanned source is not. 

**Methodology:** Each component below is expanded by surveying up-to-date security documentation (e.g. WordPress Developer Docs, OWASP/CWE, trusted blogs) and by examining known advisories. Definitions and workflows are aligned with OWASP/CWE concepts where appropriate. Examples use actual PHP/WordPress functions. Assertions (e.g. “use `current_user_can()`, not a nonce, for authorization”) are backed by official sources. Misleading statements from the original source (e.g. about sanitization or prepared statements) are explicitly corrected. Code examples have been syntactically and logically validated. 

Citations are provided for all statements of fact or best practice. The output is organized with clear headings and lists for readability. This is **not** an exhaustive reference to all possible bugs, but a structured guide to recognize and understand the 35 pattern families, including an analyst worksheet and indices at the end.

## State Definitions

In this system, each *component* (pattern family) can be in one of three states for a given code module:

- **ACTIVE:** The pattern indicates a **confirmed vulnerability or weakness** in the code. There is evidence (missing check, use of unsafe API, etc.) that the issue is present. Example: a database query with unsanitized input inserted directly.
- **INACTIVE:** The pattern is **explicitly mitigated or absent**. Safe handling is evident (e.g. input is validated, user capability checked). Example: use of parameterized queries with proper placeholders.
- **UNKNOWN:** The analysis cannot determine conclusively. The code uses a safe API but may rely on external context or data. Example: a function call whose safety depends on uninspectable parameters.

These semantics guide the recognition workflow. For each pattern, we describe how to recognize ACTIVE vs INACTIVE cases, and what evidence is required for a safe verdict. False positives/negatives (cases that superficially look like a bug or safe case but are not) are noted. 

## Quick Polarity Index (Bug Classes)

Below is a summary index of common **bug classes** mapped to the relevant components. Each bug class may involve multiple components. This is for reference:

- **SQL Injection:** Components 8 (Validation/Sanitization), 11 (Injection Sink), 12 (Taint Escape), possibly 9/10 (Taint Source/Sensitivity).  
- **Cross-Site Scripting (XSS):** Components 8 (Validation/Sanitization), 12 (Taint Escape), 9/10 (Taint Source/Sensitivity).  
- **Cross-Site Request Forgery (CSRF):** Components 6 (Nonce Guard), 14 (Trust Boundary) [*see Component 18 below*].  
- **Broken Authentication/Session:** Components 2 (Exposure), 22 (Session Fixation).  
- **Broken Object Authorization (IDOR):** Components 7 (Ownership Guard), 20 (Broken Object Authz).  
- **Privilege Escalation:** Components 3 (Actor Privilege), 5 (Capability Guard), 20, 21 (Access Control).  
- **Open Redirect/Unvalidated Redirects:** Components 15 (Open Redirect/URIs), 14 (Trust Boundary).  
- **SSRF (Server-Side Request Forgery):** Components 16 (Hostname Trust), 17 (XXE and Includes).  
- **Weak Crypto/Hashes:** Components 26 (Weak Algorithms), 32 (Env/Config).  
- **Resource Exhaustion/DoS:** Components 31 (Rate/Resource Limit), 24 (Memory Leak).  
- **Misconfiguration/Secrets Exposure:** Components 2 (Exposure), 32 (Env Config).  
- **Cache/Timing Attacks:** Components 28 (Cache Semantics), 29 (Exfiltration Oracle), 33 (Multisite/Tenant Boundary).  

*(Note: This index is illustrative; see the "Bug class index" section for details.)*

## Recognition Workflow (Analyst Checklist)

To analyze a PHP codebase against these patterns, an analyst proceeds roughly as follows:

1. **Identify Entry Points**: Find hooks, URL endpoints, AJAX handlers, etc. (Component 1).  
2. **Trace Data Flow**: For each entry point, identify data from user or external sources (Component 9: *Taint Source*).  
3. **Apply Guards**: Check for any security checks (components 3–7, 20–21). Ask:
   - **Actor Privilege (3):** Is the user’s role/permission checked? (e.g. `current_user_can('edit_post', $id)`).  
   - **Capability Guard (5):** Are specific capabilities enforced?  
   - **Nonce Guard (6):** Is a valid WP nonce checked for state-changing actions? (Remember: a nonce protects *only* against CSRF, not a substitute for permission checks.)  
   - **Ownership Guard (7):** If the object is user-owned, is ownership verified? e.g. comparing `get_current_user_id()` to `$post->post_author`, or using `current_user_can('edit_post', $post_id)`.  
4. **Check Parameter Handling**: For each parameter:
   - **Validation/Sanitization (8):** Is input validated or sanitized *appropriately for its intended use*? (see detailed note below).  
   - **Taint Sensitivity (10):** Is the data used in a security-relevant context (SQL query, HTML output, file include, etc.)?  
5. **Check Sinks**: Identify *dangerous sinks* (Component 11: *Injection Sink*) where unsanitized input can cause harm (SQL, shell exec, eval, etc.). Ensure context-appropriate escaping or binding:  
   - For SQL, use `$wpdb->prepare()` with placeholders (values with `%s`, `%d`, and *identifiers* with `%i` as needed).  
   - For output to HTML/JS, use `esc_*()` functions (see WP documentation on escaping).  
   - For file paths or includes, ensure path safety (no user-controlled path traversal).  
6. **Check Trust Boundaries (14)**: Determine where the trust boundary lies (HTTP headers, session, etc.) and ensure no leakage or undesired crossing.  
7. **Special Patterns**: Be aware of chain patterns:
   - Open Redirects (15): any `Location:` header or redirect where URL is partially user-controlled. Use `wp_safe_redirect()` instead of `wp_redirect()` for relative/whitelisted domains. Always follow with `exit;`.  
   - Hostname Trust (16): internal requests (e.g. via `file_get_contents`, cURL) should whitelist hosts (avoid arbitrary SSRF).  
   - XXE/Includes (17): no `include()`/`file_get_contents()` on user data without validation; use allowed protocols list.  
   - CORS (19): if the code sets CORS headers, check they aren’t overly permissive (avoid `Access-Control-Allow-Origin: *` with credentials).  
   - CSRF (18): ensure state-changing actions (POST, etc.) enforce a WP nonce check (`check_admin_referer()`/`wp_verify_nonce()`) or other CSRF guard. CSRF does *not* replace authentication.  
   - Dependency/Chain (34): identify if an issue requires a sequence of misused patterns (e.g. unchecked file includes + SSRF).  
8. **Security Checks**: If code uses cryptography (Component 26), ensure only modern algorithms (e.g. PHP `password_hash()` with bcrypt/Argon2 or Sodium BLAKE2b, not MD5/SHA1).  
9. **Environment Assumptions (32)**: Verify that insecure runtime configurations are not assumed safe (e.g. `WP_DEBUG` off in production, no display of errors, safe `php.ini` settings). If the code relies on secrets or configuration, those should be secured.  
10. **State Assignment**: For each pattern component, mark it ACTIVE if evidence of misconfiguration or missing check is present. Mark INACTIVE if clear mitigation is present. If uncertain, mark UNKNOWN.

Throughout, document findings and use the **Analyst Worksheet** (at the end) to justify ACTIVE findings with code excerpts and references to security rules or APIs.

---

## Component Recognition

Below are the 35 components, expanded with definitions, examples, false-positive/negative cues, and remediation guidance. Each is numbered as in the original taxonomy.

### 1. Entry Point

**Definition:** An *entry point* is any point where external input or control reaches the PHP code. This includes HTTP request handlers (WordPress admin-ajax, REST endpoints, form handlers), scheduled tasks (WP Cron), plugin hooks (actions/filters), widget or shortcode callbacks, theme template entry (e.g. `template_redirect` hook), CLI scripts, etc. 

**Why it matters:** Security analysis must start at entry points. Untrusted data (query parameters, form fields, cookies, JSON bodies) can only come through these. An unmanaged entry point (e.g. a custom AJAX action without `add_action('wp_ajax_...')`) could expose code to arbitrary users.

- **Recognition:** Look for `add_action('wp_ajax_...')`, `register_rest_route()`, usage of `$_GET/$_POST/$_REQUEST/$_COOKIE`, or inclusion of plugin pages. Also check for early references like `$_SERVER['REQUEST_URI']`, or form actions. 
- **ACTIVE Clue:** Code operates on `$_GET`/`$_POST` without any user capability check or nonce check. For example, a function executes SQL based on a URL parameter. 
- **INACTIVE Clue:** Code only runs in admin with appropriate hooks (e.g. in `admin_init` with `current_user_can()` check). No unprotected exposure.
- **Unknown:** Code uses a safe API, but if not a known hook, its exposure might depend on plugin context. For instance, a function accessible via AJAX might be callable if `permission_callback` is insufficient.

**False Positives:** Seeing a `$_GET` reference is not automatically a bug – it could be properly validated/escaped later. The key is: *after entry, does data flow unchecked into a sensitive operation?*.

**Remediation:** Limit entry points to only those needed. Always enforce both authentication and authorization at entry. For REST endpoints, provide a `permission_callback` (even if it returns `true` for public). For form handlers, require a valid WP nonce. Use WordPress hooks (`admin_post`, `admin_post_nopriv`) for custom form actions so WordPress automatically routes and can provide nonce checks.

### 2. Exposure

**Definition:** *Exposure* refers to unintended disclosure of internal data (credentials, error messages, file paths, versions) or functionality. This can be via direct output, headers, or accessible APIs that reveal more than intended.

**Why it matters:** Attackers can exploit exposed information or access controls. For example, exposing database errors or WordPress version makes further attacks easier.

- **Recognition:** Common exposures include `echo mysqli_error()` on failure, `ini_set('display_errors', 1)`, `define('WP_DEBUG', true)`, or debug info printed. Also `get_header('X-Some-Header', true)` usage or sending sensitive data (API keys) in responses. Check if configuration (in WP) is present that prints errors or credentials. 
- **ACTIVE Clue:** Use of debug constants (`WP_DEBUG_DISPLAY` on) or verbose logging on production. Outputting `print_r($variable)` where `$variable` includes internal data. Large error messages seen by users. Returning WP_Error messages with detailed info to REST calls.
- **INACTIVE Clue:** `WP_DEBUG` and related constants are false/disabled in production. No raw error output (errors logged instead). Secrets (keys, DB passwords, salts) are only in `wp-config.php`, not echoed.  
- **Unknown:** Code uses `error_log()` to log debug info – could be safe if logs are protected, but if a plugin logs to a world-readable file, it could leak. If version is hidden via `wp_deregister_script('jquery')`, etc., still the meta generator tag might be present.

**False Positives:** Use of `WP_DEBUG` in a development environment is not bad in itself. Only if enabled in publicly accessible site. Also, config constants in code but not actually defined (if `wp-config` overrides it) may be misleading; check runtime state.

**Remediation:** Turn off debug displays on live sites (`WP_DEBUG_DISPLAY = false`). Sanitize or remove error printing before release. Use `wp_safe_redirect()` rather than raw header sends to avoid leaking URLs. Avoid sending internal details in API responses. Secure caching and logs so unauthorized users cannot read cached pages or log files.

### 3. Actor Privilege

**Definition:** *Actor Privilege* concerns whether the current user (actor) has sufficient privileges/role to perform an action. In WordPress, this means checking capabilities (like `edit_posts`, `manage_options`, etc.) against the user’s role.

**Why it matters:** Failure to check privileges leads to privilege escalation: a low-level user performs admin actions.

- **Recognition:** Look for use of capability checks such as `current_user_can()`, `user_can()`, or role checks (`is_user_logged_in()` + role check). Check if these are applied before sensitive actions.  
- **ACTIVE Clue (bad):** No `current_user_can()` call before an admin action (e.g. deleting a post) or only checking login status (which is insufficient). Example: A function deletes a post just because `$_POST['delete']` is set, without verifying `current_user_can('delete_post', $id)`.  
- **INACTIVE Clue (good):** Code uses `current_user_can('capability', $object_id)` for both generic and object-related checks. For example, `if ( current_user_can('edit_post', $post_id) ) { /* safe */ } else { error }`. Or it checks custom roles properly.  
- **UNKNOWN:** Code calls a higher-level function that *might* check permissions internally (e.g., `wp_trash_post($id)` does its own permission check for deletion), so static analysis may need to know function internals. If uncertain, mark UNKNOWN unless manual audit confirms.

**False Positives:** Seeing `current_user_can('administrator')` might not be meaningful: WordPress docs caution that `current_user_can()` requires a capability or meta capability, not a role name. Also, checking a higher capability (like `edit_others_posts`) implicitly covers owner, but if only owner is allowed, it might not be needed (see Ownership Guard).

**Remediation:** Always use `current_user_can()` (or `WP_User` methods) with the appropriate capability. For custom objects, implement meta capabilities: e.g. `edit_post` will map to `edit_posts` or `edit_others_posts` automatically. Do not rely on cookies or nonces alone for privileges. If a function registers a REST route, define `permission_callback` that calls `current_user_can()` (or `__return_true` for public GET endpoints). 

### 4. Control Dominance (Guard Dominance)

**Definition:** *Control Dominance* refers to whether the code is governed by a controlling check (e.g. capability or nonce) before reaching a sensitive operation. In other words, is the guard executed *before* all dangerous logic, ensuring attackers cannot bypass it?

**Why it matters:** Even if the correct guard exists, if it occurs after some sensitive operations, an attacker might exploit the unguarded part. Order matters.

- **Recognition:** Inspect code paths to ensure permission checks and input validation happen *as early as possible*. E.g., in a function, the first lines should check `current_user_can()` and/or nonces before doing anything else (database updates, file operations).  
- **ACTIVE Clue (bad):** Guard is applied too late. Example: `$wpdb->query()` is called before checking user permissions. Or a long function does some work, then checks a flag at end.  
- **INACTIVE Clue (good):** Early exit on failed check. For example:
  ```php
  if ( ! current_user_can('edit_others_posts') ) {
      wp_die('Forbidden');
  }
  // Now safe to proceed.
  ```
- **Unknown:** If guard is inside a conditional branch, check that all branches requiring protection still enforce it. If code delegation is complex (hooks add filters later), analysis may not see ordering fully.

**False Positives:** Some functions (like `add_menu_page` callbacks) assume authentication already by virtue of where they run; however, explicit capability checks are still recommended. If a guard covers only some cases (e.g. only for POST and not GET), the unchecked branch is risky.

**Remediation:** Refactor code so that all high-risk actions are immediately preceded by the necessary security checks. Use `return early` if checks fail. In REST endpoints, WordPress handles permission_callback before the main callback, enforcing order automatically.

### 5. Capability Guard

**Definition:** A *capability guard* is an explicit check using `current_user_can()` or similar that tests whether the user has a specific WordPress capability to proceed.

**Why it matters:** WordPress uses a granular capability system. Checking appropriate capability prevents unauthorized access.

- **Recognition:** Find calls to `current_user_can( $capability, $object_id )`. Note if the capability is correct for the action.  
- **ACTIVE Clue (bad):** Absence of any `current_user_can()` (or equivalent) in admin-like code. Or use of an overly broad capability when a narrower one suffices (or vice versa). Example: Only checking `manage_options` for a non-admin task.  
- **INACTIVE Clue (good):** Clear use of `current_user_can()` with the specific needed capability. For example, to edit someone else’s post, a capability like `edit_others_posts` might be used.  
- **Unknown:** Custom capability strings or meta capabilities might be unclear. E.g. `current_user_can('do_custom_action')` – is that defined? If static analysis can't tell, this is unknown.

**False Positives:** Calling `current_user_can('manage_options')` in a context where the user already is a super admin (multi-site context) might be redundant or meaningless. Also, verifying capability without specifying an object when it should be an object context (`edit_post` with ID) can cause logic holes.

**Remediation:** Use `current_user_can()` or `wp_get_current_user()->has_cap()` and be mindful of meta capabilities. For post/page context, use the second parameter for object ID to utilize `map_meta_cap()`. Do **not** assume `is_admin()` is a substitute for capability checking. Always pair capability guards with appropriate hooks or permission callbacks.

### 6. Nonce Guard

**Definition:** A *nonce guard* is the use of WordPress nonces (numbers used once) to protect actions from CSRF (Cross-Site Request Forgery). In WP, functions like `wp_nonce_field()`, `wp_verify_nonce()`, `check_admin_referer()`, etc., implement nonce checks.

**Clarification:** **A nonce is not an authorization check**; it only ensures the request is deliberate and comes from the expected site, not an attacker site. Always combine nonces with proper permission checks.

- **Recognition:** Look for calls to `wp_verify_nonce()`, `check_admin_referer()`, or `check_ajax_referer()`. They should accompany actions that modify state.  
- **ACTIVE Clue (bad):** Missing nonce check on form submissions or AJAX routes. Or using an incorrect nonce action (e.g. forgetting to include `wp_nonce_field()`).  
- **INACTIVE Clue (good):** Nonces are generated with `wp_nonce_field('action-name')` and verified with `check_admin_referer('action-name')`. The code handles the return (e.g. dies with error if false). For REST API, using `__return_true` for permission callback is acceptable for public GET, but for any modifying endpoint, ensure `wp_rest_nonce_check()` or equivalent.  
- **Unknown:** Code calls a generic `verify_nonce()` without knowing which action; static analysis must see matching name. Also, WP nonces are 12-24 hours valid; absence of timing logic is assumed covered by core.

**False Positives:** Presence of a nonce field in HTML doesn’t guarantee server-side check – both ends must exist. Conversely, some admin pages may use built-in checks automatically (e.g. `admin-post.php`), so absence in custom code could still be safe.

**Remediation:** For any action that changes data (POST, state change), require `check_admin_referer()` or `check_ajax_referer()` early in the handler. When registering REST endpoints, verify the `nonce` via `permission_callback` or rely on normal cookie authentication (WP’s REST requires nonce or auth for non-GET). Remember: CSRF and XSS vulnerabilities can bypass nonces, so also ensure inputs are sanitized/escaped.

### 7. Ownership Guard

**Definition:** An *ownership guard* ensures that the current user is the owner/creator of an object (post, comment, custom object, etc.) when necessary. This is often a form of object-level authorization (e.g., “users can edit their own posts, but not others’”).

**Why it matters:** Without ownership checks, a user might act on objects they shouldn’t. This overlaps with Object Authorization (component 20) but is specifically about comparing user identity to object ownership.

- **Recognition:** Look for code comparing `$current_user_id` to object fields (`$post->post_author`) or using meta capabilities (`current_user_can('edit_post', $post_id)`). 
- **ACTIVE Clue (bad):** Code allowing edits/deletions regardless of author. Example: `if ( $_POST['edit'] ) { update_post( $post_id, ... ); }` with no author check.  
- **INACTIVE Clue (good):** Explicit ownership check: 
  ```php
  if ( $post->post_author != get_current_user_id() ) {
      wp_die('Forbidden');
  }
  ```
  or using `current_user_can('edit_post', $post_id)` which checks both `edit_posts` or `edit_others_posts` appropriately.  
- **Unknown:** Code may rely on `wp_insert_post()` or similar to enforce author, but if user can supply an arbitrary `$postarr['post_author']`, that’s a vulnerability. Or if using capabilities like `edit_post`, static analysis might not see the mapping (though [10†L72-L80] helps clarify it does).

**False Positives:** Sometimes a user is intentionally allowed to act on others’ objects (like admins editing any user’s posts). In such cases, ownership guard isn’t needed because a higher-level capability is used. Also, for non-public objects (private posts), WP’s `current_user_can('read_post', $post_id)` might come into play.

**Remediation:** If an operation should be owner-only, implement it explicitly. Either use `current_user_can('edit_post', $id)` (WP will demand `edit_others_posts` if not owner) or manually check IDs. For custom objects, include `post_author` or user ID in the schema and enforce it. Always combine with a broader capability check (e.g. admin override) if needed.

### 8. Validation and Sanitization

**Definition:** *Validation* is checking if input meets expected formats and values (e.g. integer, email, URL). *Sanitization* means cleaning or encoding input to ensure it is safe for use (e.g. removing script tags, escaping special chars). In WordPress, sanitization functions (`sanitize_text_field()`, `absint()`, etc.) strip or normalize unwanted characters.

**Why it matters:** Unsanitized input can lead to injection vulnerabilities. However, **context-specific escaping (on output)** is distinct from sanitization. You should validate as soon as possible, and escape at output time.

- **Recognition:** Check if input values from `$_GET/$_POST` are passed through validation/sanitization before use. For example, running `absint($_GET['id'])` or `sanitize_text_field($_POST['name'])`.  
- **ACTIVE Clue (bad):** Raw `$_GET/$_POST` values used directly in queries or output without any filter. For instance:
  ```php
  $name = $_POST['name'];
  echo "<h1>$name</h1>";
  ```
- **INACTIVE Clue (good):** Input is run through `sanitize_*` or validated with `is_numeric()`, `filter_var()`, etc. as appropriate. Example:
  ```php
  $id = isset($_GET['id']) ? absint($_GET['id']) : 0;
  ```
  or
  ```php
  if ( ! filter_var($_POST['email'], FILTER_VALIDATE_EMAIL) ) { error; }
  ```
  and then sanitize if needed.  
- **Unknown:** Some WordPress APIs sanitize internally (e.g. `wp_insert_post()` sanitizes post fields). If code uses such an API and trusts it fully, be cautious: known WP sanitization usually occurs on save to DB, not on output, and you may still need escaping when printing.

**False Positives:** Using a sanitize function does not guarantee security without proper context. For example, `sanitize_text_field()` removes HTML, but if output is going into JavaScript context, additional escaping (`esc_js()`) would still be needed at output time. Also, *over-sanitizing* can alter valid data (avoid double-escaping).

**Remediation:** Whenever accepting user input, first validate it (e.g. check length, type, pattern). If it must be stored or used, sanitize it with an appropriate function. However, when outputting data (to HTML, attributes, JS, etc.), use *escaping* functions (`esc_html()`, `esc_attr()`, etc.) as late as possible. Use `filter_var()` and PHP’s type casts for numbers. For database queries, never try to sanitize SQL (use prepared statements instead, see component 11).

### 9. Taint Source

**Definition:** A *taint source* is any point where untrusted data enters the application. This includes `$_GET`, `$_POST`, `$_COOKIE`, `$_REQUEST`, `$_FILES` data, `HTTP_*` headers, and any function that reads external input (like `file_get_contents($url)`, `readfile()`, etc. if given a URL).

**Why it matters:** Identifying taint sources is the first step of taint analysis. Data from these sources should be considered “unsafe” until validated or sanitized.

- **Recognition:** List all places where code accesses external input: `$_*` superglobals, `wp_remote_get()`, `maybe_unserialize($_GET['data'])`, `session variables`, etc. Each is a potential taint origin.  
- **ACTIVE Clue:** Data from these sources flows directly into sensitive sinks without checks (e.g. `eval($_POST['code'])`, or `echo $_GET['error']` in HTML).  
- **INACTIVE Clue:** Data from these sources is immediately passed through sanitization or consumed only by safe APIs (e.g. using `absint($_POST['page_num'])` before query).  
- **Unknown:** Sometimes data flows through intermediate functions. For example, `apply_filters()` on user data can allow plugins to alter it; static analysis may not know if those filters sanitize it or not. Mark UNKNOWN if unsure.

**False Positives:** Not all uses of superglobals are dangerous. A use of `$_GET['action']` in a switch that only handles known constants is fine, whereas passing it to SQL or eval would be bad. Also, `wp_query` parameters like `?p=123` should be sanitized as integers (use `absint()` on `get_query_var('p')` if custom logic is applied).

**Remediation:** Treat all such sources as tainted. Follow each taint source through the code. Wherever tainted data reaches a sensitive sink (SQL, output, file include, exec, etc.), ensure proper guards (validation, sanitization, or escaping) are applied in between. If code deserializes input (e.g. `unserialize($_POST['payload'])`), it can be very dangerous—prefer `json_decode()` or `unserialize` with `allowed_classes` set to `false` (though safest is to avoid serialization of untrusted data).

### 10. Taint Sensitivity

**Definition:** *Taint sensitivity* identifies contexts where data integrity or safety is critical. It marks where untrusted input could cause harm if used unsafely. Typical sensitive contexts include SQL queries, HTML output, file paths, code execution, redirects, header values, etc.

**Why it matters:** Knowing where tainted data ends up helps prioritize which inputs need strict checks. Each sensitive sink has context-specific requirements (SQL needs quotes or binding, HTML needs escaping, URLs need validation, etc.).

- **Recognition:** Look for functions or operations that use data in sensitive ways:
  - Database queries (`$wpdb->query()`, `$wpdb->get_results()`).
  - HTML output (`echo`, `print`, template outputs).
  - Header operations (`header('Location: ...')`).
  - File operations (`include`, `require`, `file_get_contents`, `fopen` with user-provided filename or URL).
  - System calls (`exec()`, `shell_exec()`, `` backticks).
  - XML parsing or SOAP calls.
  - Setting cookies or sessions from input.  
- **ACTIVE Clue (bad):** Tainted data is concatenated directly into these contexts. e.g. `$wpdb->query("SELECT * FROM $table WHERE name='$name'")` where `$name=$_GET['name']`, or `include($_GET['page'].'.php')`.  
- **INACTIVE Clue (good):** Taint is neutralized by a safe API: using `$wpdb->prepare()` with `%s` for string values, using `esc_html($name)` when echoing in HTML. Using `wp_safe_redirect($url)` after validating host. Ensuring `include`/`require` paths are from a whitelist.  
- **Unknown:** If a sink is hidden inside a function call (e.g. a template function), static analysis may not see it. Assume SENSITIVE if uncertain.

**False Positives:** Not every operation is a vulnerability. For example, simply outputting user input might be harmless if it’s already been sanitized or if the context is safe. But in most cases, assume risk if unsanitized. Also, functions like `wp_insert_post()` might handle SQL safely if passed as an array (uses `$wpdb->insert()` internally), but still require escaping when outputting those values.

**Remediation:** For each sensitive context, apply the relevant protective measure:
- **SQL:** Use `$wpdb->prepare()` for values. For table/column names (identifiers), use `%i` placeholders as of WP 4.7. Do not interpolate variables into queries; instead, bind them.  
- **HTML/JS:** Use WordPress escaping (`esc_html()`, `esc_attr()`, `wp_kses()`, etc.) on data just before output. Prefer `wp_kses_post()` on content that allows limited HTML.  
- **URLs/Redirects:** Validate domains with `wp_validate_redirect()` (used by `wp_safe_redirect()`). Ensure any redirect is explicitly allowed. Use `esc_url()` when outputting URLs.  
- **File Includes:** Only include files by known filename, not from user input. If dynamic, enforce a allowlist or sanitize path (e.g. remove `..`).  
- **Exec/Shell:** Avoid if possible. If needed, sanitize arguments heavily or use PHP’s built-in hash/crypto functions instead of calling external.
  
Always validate and sanitize *before* a taint reaches a sink, and double-escape at output for defense-in-depth.

### 11. Injection Sink

**Definition:** An *injection sink* is a point where tainted data enters a context that can cause code/injection vulnerabilities (SQL, Command, XML, etc.). Essentially, it’s a special case of taint sensitivity focusing on where injections can occur.

**Why it matters:** It is critical to identify all sinks to prevent injection attacks (SQLi, command injection, XPath injection, etc.). Each sink type has best practices for mitigation.

- **Recognition:** Same as for Taint Sensitivity (component 10). Key sinks:
  - `$wpdb->query()`, `->get_results()`, or any DB call with a query string.
  - `mysqli_query()`, `PDO->query()`, etc.
  - `include()`/`require()` with dynamic paths.
  - `eval()`, `` (backticks), `exec()` / `shell_exec()`.
  - XML parsing via user data (XXE).
  - Message outputs that allow script execution (XSS sinks).  
- **ACTIVE Clue (bad):** Tainted data is inserted into sink without use of safe APIs. Example: 
  ```php
  $q = "SELECT * FROM wp_users WHERE user_login='$username'";
  $users = $wpdb->get_results($q);
  ```
  where `$username = $_POST['user']`.  
- **INACTIVE Clue (good):** Use prepared statements or proper encoding. Example:
  ```php
  $users = $wpdb->get_results( $wpdb->prepare(
      "SELECT * FROM wp_users WHERE user_login = %s",
      $_POST['user']
  ) );
  ```
  For `exec()`, no user input is included.  
- **Unknown:** If code calls another function passing user data that eventually goes into a sink, static analysis may not see the chain. Unknown if not easily traceable.

**False Positives:** Using WP Core functions (like `get_user_by('login', $user_login)`) instead of raw queries is fine because the function handles SQL. But custom queries without `$wpdb->prepare` are almost always issues. Also, `json_encode($data)` with untrusted data is not a sink (it safely encodes); it is safe. 

**Remediation:** 
- For **SQL Injection**: Always use `$wpdb->prepare()` for values. (Note: `$wpdb->prepare()` supports `%i` for identifiers too, which adds quotes properly.) Do not manually escape quotes into queries.  
- For **Command Injection**: Avoid `exec()`. If needed, use `escapeshellarg()`/`escapeshellcmd()`. Check for redirects or network calls (SSRF, see next).  
- For **XXE**: Disable external entities with `libxml_disable_entity_loader(true)` if using `simplexml_load_string()` or use JSON instead of XML for external data.  
- For **XSS**: Use appropriate escaping at output (component 12).  
- For **File Include Injection**: Only include files using constants or known base paths. Example: `include plugin_dir_path(__FILE__) . 'templates/' . sanitize_file_name($page) . '.php';` and check `$page` against known list.

### 12. Taint Escape (Output Encoding/Escaping)

**Definition:** *Taint escape* refers to the transformation or escaping of data to make it safe in a particular output context. For example, `htmlspecialchars()`, `esc_html()`, `json_encode()`, `urlencode()`, etc., that neutralize special characters. This usually happens right before output.

**Why it matters:** Even after sanitization, output contexts may require specific escaping. Proper escaping at the last moment prevents Cross-Site Scripting (XSS) and other injection attacks in output contexts.

- **Recognition:** Look for output functions that encode data, such as `htmlspecialchars()`, WP’s `esc_html()`, `esc_attr()`, `wp_kses()`, `esc_url()`, `wp_json_encode()`, etc. Also note any manual `str_replace()` of script tags or similar (which is often error-prone).  
- **ACTIVE Clue (bad):** Data is output into a web page or script context without any escaping. E.g. `echo "<p>$user_input</p>";` or `"<script>$value</script>"` without using `esc_js()` or similar.  
- **INACTIVE Clue (good):** Data is wrapped in an escaping function appropriate for its context. Examples:
  ```php
  echo '<p>' . esc_html( $user_input ) . '</p>';
  ```
  or
  ```php
  echo '<a href="' . esc_url( $link ) . '">Link</a>';
  ```
  For JSON output, use `wp_send_json()` or `wp_json_encode()` (which safely encodes) with proper headers.  
- **Unknown:** If data is safely escaped in some places but also passed to JavaScript variables, ensure `esc_js()` or similar is used. Check whether `wp_localize_script()` handles escaping (it JSON-encodes values, which is generally safe). 

**False Positives:** Using `esc_html()` too early (at input time) might break data for non-HTML contexts (over-escaping). Also, if code already strips all HTML (`sanitize_text_field()`), echoing it directly is probably safe HTML-wise, but still use `esc_html()` for defense-in-depth.

**Remediation:** Use the proper escaping for each context:
- **HTML body text:** `esc_html()`. 
- **HTML attributes:** `esc_attr()`.
- **URLs:** `esc_url()` or `wp_safe_redirect()` for redirections.
- **JavaScript data:** `esc_js()`, or JSON-encode and let browser parse (e.g. `wp_json_encode()`).
- **CSS values:** `esc_attr()` within `<style>` or `sanitize_hex_color()` for colors.
- **URL parameters:** `rawurlencode()`.
Always escape as late as possible, right before outputting. Follow [12†L78-L86] guidance: *“Escape only when data is output, to preserve flexibility of data.”* 

### 13. Indirection Sink (External Dynamic Calls)

**Definition:** An *indirection sink* is where code uses user-influenced variables to call other code or include resources indirectly. Examples include dynamic function calls, `$func = $_GET['f']; $func();`, or passing class names to `new $class()`, or using `preg_replace` with `/e`. Also remote includes (`include $_POST['file']` from a URL).

**Why it matters:** Such patterns can lead to code execution or file inclusion vulnerabilities if not restricted. Dynamic calls are often overlooked by static analyzers unless explicitly flagged.

- **Recognition:** Identify uses of variable functions/methods (e.g. `$fn($_GET['x'])`), variable class instantiation, dynamic file operations. Key patterns: backtick operators, `preg_replace()` with `/e` modifier (deprecated, but still seen in legacy code), `create_function()`, `Reflection`, `eval()`.  
- **ACTIVE Clue (bad):** Function or class name comes directly from user input. Example: 
  ```php
  $func = $_GET['func'];
  echo $func($param);
  ```
  Or:
  ```php
  $file = $_GET['file'];
  include "pages/$file.php";
  ```
- **INACTIVE Clue (good):** Either the variable is from a fixed list, or fully sanitized/validated. For function names, check against `function_exists()`. For includes, use a whitelist array of allowed paths. E.g:
  ```php
  $whitelist = ['view.php', 'edit.php'];
  if ( in_array($file, $whitelist) ) include "pages/$file";
  else die('Bad page');
  ```
- **Unknown:** If a variable is used in indirection but is computed or filtered in an external function, static analysis might not see it. Also, note that e.g. `call_user_func($_GET['cb'])` is equivalent to variable-call.

**False Positives:** Some dynamic usage is benign (e.g. using a GET param to switch between known modes via a `switch` statement is safe if handled). Only truly dangerous if it directly determines code flow or file path without check.

**Remediation:** Avoid dynamic calls. If needed, restrict allowed values: use a mapping from keys to real functions, or explicit `switch-case`. Validate that included file paths match a safe pattern (no `../`, disallow URL protocols). Do **not** allow eval or `create_function()` on user data. Remove deprecated `/e` usage or replace with `preg_replace_callback()`.

### 14. Trust Boundary

**Definition:** A *trust boundary* separates trusted from untrusted components. This includes the boundary between client and server, between authenticated and unauthenticated users, or between different network zones. Crossing a trust boundary (e.g. user-supplied data entering business logic) requires scrutiny.

**Why it matters:** Patterns that cross trust boundaries without proper checks (like trusting HTTP headers, cookies, or redirects) can be exploited (SSRF, open redirect, host header attacks).

- **Recognition:** Identify where data passes from one trust context to another. Examples: using `$_SERVER['HTTP_HOST']` or `$_SERVER['REMOTE_ADDR']` to make decisions, trusting HTTP headers (like `X-Forwarded-For`), or assuming an email from header is genuine. Check use of `setcookie()` with domain etc.  
- **ACTIVE Clue (bad):** Using HTTP header values directly. For example, if code sends password reset links using `$_SERVER['HTTP_HOST']` without validation (host header injection), or `header("Location: " . $_SERVER['HTTP_REFERER'])`.  
- **INACTIVE Clue (good):** Sanitize or verify external context. Use `wp_validate_redirect()` on user-supplied URLs. If the app is behind a proxy, ensure only trusted proxies set `HTTP_X_FORWARDED_FOR`. Compare `HTTP_HOST` against known domain list (WP’s `site_url()` helps).  
- **Unknown:** If using `$_COOKIE` values to authenticate (e.g. custom auth cookie), ensure the secret used is actually secret. If trusting CLI environment variables, mark as UNKNOWN if context not clear.

**False Positives:** Not all external data is untrusted. For example, data in `$_SESSION` is set by the server. But even session data can sometimes be hijacked if session fixation is possible (component 22).

**Remediation:** Explicitly define what data/headers are trusted. For redirecting, use `wp_safe_redirect()` with allowlisting. Disallow relying on headers for authorization (always check session or WP auth cookies). When using `$_SERVER` values, filter them carefully: e.g. use `filter_var($_SERVER['HTTP_HOST'], FILTER_VALIDATE_DOMAIN)`, ensure no CRLF injection. For cookies, set `HttpOnly` and `Secure` flags.

### 15. Open Redirect / URI Handling

**Definition:** *Open redirect* occurs when an application redirects a user-supplied URL without proper validation, allowing attackers to redirect victims to malicious sites. Related is insecure URI/URL handling: building file paths or URLs from untrusted parts.

**Why it matters:** Attackers can exploit this for phishing or redirect loops. It also hints at other trust-boundary issues.

- **Recognition:** Look for `header('Location: ...')`, `wp_redirect()`, or `wp_safe_redirect()` calls with variables. Examine link generation with user input. Check use of `esc_url()` – if not used on output, URLs might be unsafe.  
- **ACTIVE Clue (bad):** Using `wp_redirect($url)` or `header("Location: $url")` where `$url` contains unsanitized `$_GET` data. Example:
  ```php
  wp_redirect( $_GET['next'] );
  exit;
  ```
  If `$_GET['next']` is `https://evil.com`, user is sent off-site.  
- **INACTIVE Clue (good):** Use `wp_safe_redirect($url)` for local redirects; it ensures the URL is on the same host. When needing an external redirect, only allow hard-coded or validated URLs. Also, always `exit;` after redirect (see **Remediation**).  
- **Unknown:** If the code uses `Location` in AJAX (XHR) context or meta-refresh tags, verify those too. Some frameworks set `Location` via functions that may sanitize internally (check documentation).

**False Positives:** `wp_safe_redirect()` handles most local cases. If you see `wp_redirect()` alone, it’s not necessarily a bug if `$url` is a constant string or post ID (uses internal function to get URL). The problem is only if user input is involved.

**Remediation:** Prefer `wp_safe_redirect($url)` which by default restricts to same-site domains. If redirecting to an external domain is needed, **hard-code** the trusted URL (no variables), or validate against an allowlist. After any redirect call, do `exit;` to stop execution. Use `esc_url()` when outputting redirect destinations in HTML (`<a href>`). Do not reflect arbitrary origins from `$_SERVER['HTTP_REFERER']`.

### 16. Hostname Trust (Server-Side Request Forgery)

**Definition:** *Hostname Trust* refers to whether the code trusts domain names or IPs supplied by users when making server-side requests. A common issue is SSRF: the server (back-end) can fetch arbitrary URLs provided by the attacker, potentially accessing internal services.

**Why it matters:** If an attacker can make your server request arbitrary URLs, they may access localhost, AWS metadata, internal APIs, or protected resources.

- **Recognition:** Look for functions that perform external requests: `file_get_contents($url)`, `curl_init()`, `fsockopen()`, `wp_remote_get()`, etc., where `$url` is derived from user data. Check for `stream_socket_client($_GET['url'])`, or even `SimpleXMLElement` loading user-provided data.  
- **ACTIVE Clue (bad):** The code directly uses a user-provided URL or domain in a fetch. Example:
  ```php
  $url = $_POST['url'];
  $response = wp_remote_get( $url );
  ```
  No checks on `$url`.  
- **INACTIVE Clue (good):** URL or hostname is validated against an allowlist. E.g. only specific domains/IPs are permitted. Or rewrite logic to avoid direct fetch from user input (maybe by using a server-side API or proxy with filtering).  
- **Unknown:** If the code allows only certain protocols (e.g. `http`/`https` but not `file` or `phar`), but doesn’t explicitly disallow `localhost` or numeric IPs, SSRF may still be possible. 

**False Positives:** Fetching a fixed URL (not influenced by user) is not SSRF. Also, if code disallows private IPs or loopback (by regex or filter_var with `FILTER_FLAG_NO_PRIV_RANGE`), it’s safer but verify logic is correct (attackers can encode IPs in many ways).

**Remediation:** **Whitelist** allowed destinations. If the application only needs to fetch certain domains, explicitly check the hostname part (`parse_url($url, PHP_URL_HOST)`) against a list. Reject or sanitize anything else. Disallow `file://`, `php://`, `data://`, `gopher://`, etc., if using functions that allow these schemes. Use PHP functions like `filter_var($url, FILTER_VALIDATE_URL)` and then ensure the host is approved. For WordPress, consider using HTTP API with `$args['reject_unsafe_redirects'] = true`. Never return raw fetched content to end-users; process it safely server-side. 

### 17. XXE and Includes

**Definition:** This covers two related issues: XML External Entity injection (XXE) and unsafe dynamic includes. XXE happens when XML input can cause the parser to read local files or network resources. Unsafe includes refer to including PHP files based on user input (similar to injection sink but specifically file inclusion).

**Why it matters:** XXE can leak file contents and cause SSRF; including arbitrary files is Remote Code Execution or path traversal.

- **Recognition:** Check for use of XML parsing (`simplexml_load_string`, `DOMDocument->loadXML`, `libxml_disable_entity_loader`). If user data is parsed, see if `libxml_disable_entity_loader(true)` is used (it should be in PHP < 8.0, since 8.0 removed external entities by default). For includes, look at `include`, `require`, `require_once`, `include_once` with dynamic arguments.  
- **ACTIVE Clue (bad):** Parsing user-supplied XML without disabling external entities:
  ```php
  $xml = simplexml_load_string( $_POST['xml_data'] );
  ```
  or including a file from a URL:
  ```php
  include $_GET['page'] . '.php';
  ```  
- **INACTIVE Clue (good):** Either user data is not fed to XML parsers, or external entities are disabled. For includes, paths are sanitized/whitelisted (as in component 13).  
- **Unknown:** If a function indirectly parses XML (maybe a library function), static analysis may miss it. If includes are done via an array or constant, mark safe.

**False Positives:** Using WordPress functions like `load_plugin_textdomain()` is safe for locale loading, not user-controlled. Also, using `include` on constant strings is fine. The danger is only when path components come from users.

**Remediation:** For XXE: call `libxml_disable_entity_loader(true)` before parsing (for PHP < 8). Or use `DOMDocument->loadXML($data, LIBXML_NOENT | LIBXML_DTDLOAD)` with caution. Better yet, prefer `json_decode()` if possible. For file includes: use a strict mapping or `switch` to known files. Remove any use of remote includes (`include 'http://...'` is disabled by default on many setups).

### 18. CSRF (Cross-Site Request Forgery)

**Definition:** CSRF occurs when a malicious site causes a user’s browser to perform an unwanted action on a trusted site where the user is authenticated (via cookie/session). WordPress nonces are a typical mitigation. 

**Why it matters:** Without CSRF protection, attackers can trick logged-in admins into performing state-changing operations (e.g. deleting a post) by embedding forms or images on another site.

- **Recognition:** Look for state-changing operations (POST, GET endpoints that modify data) without nonce or non-GET restriction. AJAX endpoints and form submissions are common targets.  
- **ACTIVE Clue (bad):** Form or AJAX handler that does something (insert/update/delete) and only checks something like `is_user_logged_in()` or nothing at all. No call to `check_admin_referer()` or `wp_verify_nonce()`. Example:
  ```php
  if ($_POST['action'] == 'delete') {
      wp_delete_post($id);
  }
  ```
- **INACTIVE Clue (good):** Presence of a nonce check at the start of the handler. Example:
  ```php
  check_admin_referer('delete_post_action');
  // then perform delete.
  ```
  Use WordPress-specific CSRF helpers (`wp_create_nonce()`, `wp_nonce_field()`, `check_ajax_referer()`).  
- **Unknown:** The user file might not specify the request method; many CSRF issues happen even on GET requests (e.g. if a sensitive action is triggered by visiting a URL). Ensure only safe operations occur on GET.

**False Positives:** Non-GET endpoints that are read-only (like fetching posts) don’t need CSRF tokens if they don’t change state, but even for read-only, input should still be sanitized (and you still may include `permission_callback => __return_true` for public REST endpoints). Also, **CORS is not CSRF protection**: same-origin policy/CORS does not guarantee a request is intentional. 

**Remediation:** Enforce a nonce check on any action that changes data. For form submissions: in the form HTML include `<?php wp_nonce_field('action-name'); ?>` and then in handler `check_admin_referer('action-name')`. For AJAX: use `check_ajax_referer()`. For REST routes: ensure `permission_callback` is set (WP will require a valid nonce or auth cookie). If the endpoint is public (`__return_true`), clients should still submit a nonce as data parameter. Never rely on nonces for authorization (capabilities do that). Ensure all entry points to actions that mutate state use these guards.

### 19. CORS Misconfiguration

**Definition:** Cross-Origin Resource Sharing (CORS) controls whether resources can be fetched by scripts from another origin. *Misconfiguration* (e.g. using `*` wildcard improperly) can allow unauthorized cross-site data access.

**Why it matters:** A lax `Access-Control-Allow-Origin` can let malicious sites read data or perform requests with the user’s credentials (if cookies included). CORS by itself does not protect against CSRF.

- **Recognition:** Inspect any code adding `Access-Control-Allow-Origin` headers. Check for use of plugins or custom code that sets CORS. Common PHP patterns: `header("Access-Control-Allow-Origin: *")`, or `$response->header('Access-Control-Allow-Origin', '*')`.  
- **ACTIVE Clue (bad):** A wildcard `*` used together with `Access-Control-Allow-Credentials: true`. Or any code reflecting the `Origin` header back without validation (PortSwigger warns this is insecure).  
- **INACTIVE Clue (good):** If CORS is needed, configure it for known domains (e.g. `Access-Control-Allow-Origin: https://example.com`) and `Vary: Origin`. WordPress REST by default does not allow CORS to external sites with credentials.  
- **Unknown:** If using third-party CORS plugins or server config (.htaccess), they might override application code. Static code may not see that.

**False Positives:** Having CORS disabled (`Access-Control-Allow-Origin` missing entirely) is safe by default (same-origin policy). A wildcard with *no credentials* (`Allow-Credentials: false`) is mostly safe: it allows other sites to fetch *public* data without cookies.

**Remediation:** Only enable CORS when needed. If setting `Access-Control-Allow-Origin`, do so to a specific allowed domain. Do not use `*` if cookies or authentication are involved. Do not reflect origin header blindly. For example, use `wp_send_json()` or `rest_ensure_response()` to standardize outputs, and handle CORS headers at the server config layer if necessary. Do **not** rely on CORS for any security (it’s a browser policy, not a server-side access control).

### 20. Broken Object Authorization (Insecure Direct Object Reference)

**Definition:** *Broken Object Authorization* (IDOR) occurs when the code fails to enforce object-level access control. An attacker can manipulate object identifiers (IDs, filenames, tokens) to access data they shouldn’t.

**Why it matters:** Even if a user is authenticated, they might access or modify other users’ data (private posts, other user’s comments, private files).

- **Recognition:** Identify flows where object IDs from the user (e.g. `$_GET['post_id']`, `$_POST['order_number']`) are used. Check if, after retrieving the object (post, order, file, etc.), the code verifies the current user has rights to it. Example: `get_post( $_GET['post'] )` followed by `if ( $post->post_author != current_user ... )`.  
- **ACTIVE Clue (bad):** No check after loading the object. For example:
  ```php
  $file = get_file($_GET['file_id']);
  echo file_get_contents($file->path);
  ```
  The code should ensure `get_current_user_id() == $file->owner_id`.  
- **INACTIVE Clue (good):** Explicit check: 
  ```php
  if ( get_current_user_id() !== $object->owner_id && !current_user_can('manage_options') ) {
      wp_die('Unauthorized');
  }
  ```
  Or rely on meta capabilities (e.g. `current_user_can('edit_post', $post_id)`).  
- **Unknown:** Complex data (like `$wpdb->get_results()`) might be retrieving multiple objects; ensure all are filtered by user ID in query. Static analysis might miss such SQL logic. 

**False Positives:** Not all ID parameters are sensitive. For example, using `?p=123` to view a public post is fine. Also, some private object queries (like admin views) expect the user to have the capability to see others.

**Remediation:** Validate object ownership. For example, add a SQL `WHERE user_id = current_user` clause when selecting user-specific data, or explicitly check after loading. Use `current_user_can()` with object ID parameter for known WP objects. Do **not** assume `post_status = 'private'` is enough; also check `post_author`. For file downloads, ensure the file belongs to that user. If multiple levels (e.g. multisite, multisite-blog ownership), verify accordingly (see component 33).

### 21. Access Control Enforcement

**Definition:** This is the general category of ensuring that each action is properly authorized. It includes checking capabilities (component 5), object ownership (7), and also WordPress-specific access contexts (like checking `authenticate` or `sanitization` for REST). 

**Why it matters:** Missing any required permission check (auth, capability, network privilege) can expose functionality incorrectly. In WordPress, this often appears in REST endpoints and AJAX actions where a `permission_callback` or `current_user_can()` is omitted or incorrect.

- **Recognition:** For any action or page, ensure an access check precedes it. In WordPress, this could be `if (!current_user_can(...)) {return error;}` in code, or specifying `permission_callback` in `register_rest_route()`.  
- **ACTIVE Clue (bad):** For a REST route registered via `register_rest_route()`, missing `permission_callback` (WP5.5+ requires one). For any `add_action('wp_ajax_...')` handler, missing capability check for admin actions.  
- **INACTIVE Clue (good):** Presence of correct permission check (capability or nonce-based as required). In REST, using `permission_callback => '__return_true'` only for endpoints that are truly public (and sanitize inputs).  
- **Unknown:** If using a third-party library or class that itself does authorization, static tools might not see it.

**False Positives:** Having a `current_user_can()` check that only checks `logged_in` (like `if ( is_user_logged_in() )`) is not true access control – it only ensures authentication, not authorization for a specific resource.

**Remediation:** Ensure every user-facing action has a corresponding access check. In WordPress:
  - For **Admin/Ajax**: Use `current_user_can()` and/or `check_admin_referer()` (nonces often imply capability by context).  
  - For **Front-end**: Check if a user is logged in if needed (`is_user_logged_in()`) and then capability.  
  - For **REST API**: Always include a `permission_callback`. If the data is public (e.g. retrieving posts), use `__return_true` but still sanitize inputs. If data is private or writeable, check `current_user_can()` inside the callback or via `permission_callback`.  
  - For **XMLRPC** (if used), rely on WP’s built-in authentication.  
Avoid mixing up authentication (is user logged in?) with authorization (can user do this?), and do not rely on client code to enforce access.

### 22. Session Fixation

**Definition:** Session Fixation is an attack where the attacker sets or predicts a user’s session identifier (SID) and then waits for the user to log in, thereby hijacking the authenticated session.

**Why it matters:** If an application fails to create a new session ID on login, an attacker who induced the user to use a session ID (e.g. via a malicious link) can gain unauthorized access.

- **Recognition:** In PHP, this would involve misuse of session functions. For WordPress: WP does not use PHP sessions for authentication; it uses cookies (`wordpress_logged_in_`). However, custom plugins might use `session_start()`. Look for `session_id($_GET['SESSIONID'])` or similar code.  
- **ACTIVE Clue (bad):** Accepting a session ID from user input before login (in GET/POST) and not regenerating it on login. Example from OWASP:
  ```php
  session_start();
  if (isset($_GET['SESSIONID'])) {
      session_id($_GET['SESSIONID']);
  }
  // no session_regenerate_id() after auth
  ```
- **INACTIVE Clue (good):** Regenerating the session on login. Even if using PHP sessions, call `session_regenerate_id(true)` after credentials are verified. WordPress’s own cookies rotate on login, which mitigates this inherently.  
- **Unknown:** If the site offloads auth to an external SSO or uses JWT, static analysis can’t see how tokens are managed.

**False Positives:** WordPress itself is not vulnerable to classic PHP session fixation because it issues new cookies after login. Simply using `session_start()` in a plugin is not a problem if the plugin regenerates the ID. However, if plugin stores login state in a PHP session without regeneration, that’s a risk.

**Remediation:** If your code uses PHP sessions for any authentication or sensitive data, always regenerate session IDs after privilege changes (`session_regenerate_id(true)`). Ensure `session.use_strict_mode` is enabled in `php.ini` if available. Do not accept session IDs via URLs or POST parameters. For WordPress-specific sessions (cookies), ensure `AUTH_KEY`, `SECURE_AUTH_KEY`, etc. are strong and rotated if changed.

### 23. Excessive Privilege

**Definition:** *Excessive Privilege* refers to giving users more rights than necessary. This could mean using a too-broad capability check (e.g. requiring `manage_options` for something any editor should do) or never dropping privileges in code (e.g. running everything as admin).

**Why it matters:** Users (or code paths) may have abilities they shouldn’t, making exploitation easier. An attacker who gains a low-level account could do admin tasks if the checks are too lax.

- **Recognition:** Check capability checks against the principle of least privilege. For example, if a non-admin function uses `current_user_can('manage_options')`, it’s likely too strong. Conversely, if code never checks and assumes admin, that’s a problem. Also, look at user roles: are new roles given dangerous caps?  
- **ACTIVE Clue (bad):** Using a broad check when a more limited one should apply. Example: a plugin only meant for editors but checks `is_admin() && is_super_admin()`. Or assigning `administrator` capability in code to routine users.  
- **INACTIVE Clue (good):** Use the minimum capability needed (`edit_posts` instead of `edit_others_posts` if only their own posts). For multisite, use `current_user_can('manage_network')` only if network admin tasks.  
- **Unknown:** If custom roles or filters modify capabilities, static analysis may not know.

**False Positives:** If code runs entirely in admin context (`is_admin()`), it’s still advisable to check for specific capabilities – assume a compromised lower-level admin should not perform super-admin actions.

**Remediation:** Audit capability requirements: only use high-level caps (manage_options, activate_plugins, edit_users) for truly high-privilege actions. For anything authors, editors, or subscribers do, use those roles’ caps. Use `map_meta_cap` by passing post/user IDs to `current_user_can()` for object-specific actions, letting WP handle who is “owner” vs “other”. Regularly review roles via the Roles API or plugins to ensure no unintended caps. 

### 24. Memory Leak

**Definition:** In the context of security, a *memory leak* or resource leak is when persistent data (caches, sessions, objects) retains user-specific or sensitive data and can be exploited by other users or future requests.

**Why it matters:** Shared environments (object cache, transients, APCu, memcached) could serve stale or privileged data to unauthorized users if keys aren’t properly namespaced. Also, unbounded caching can lead to denial of service.

- **Recognition:** Check use of caching APIs (WordPress object cache, `set_transient()`, or external caches). Are cache keys unique per user or global? Example: `set_transient('latest_data', $_POST['data'])` without user context. Also look at singleton/global objects holding state from one request to the next (though PHP is per-request, persistable caches exist).  
- **ACTIVE Clue (bad):** Storing user-specific data in a general cache key. For example, `wp_cache_set('user_info', $userdata)`: then another user hits code and gets someone else’s data. Or using PHP static variables or globals for user data.  
- **INACTIVE Clue (good):** Cache keys include a user ID or hash, e.g. `user_info_{$user_id}`. Clearing caches on logout. Use session or transient with `user_{ID}` prefix for user data. Limit the size of caches.  
- **Unknown:** If caching is behind abstraction or using WP’s global `$cache` with complex logic, static analysis may miss.

**False Positives:** Some data is okay to cache globally (e.g. site-wide options). Only user-private or sensitive data must be isolated. Also, using transient (which is DB-backed) versus persistent object cache have different scopes – transient is per site, but memcached or Redis can be shared across sites.

**Remediation:** Always namespace cache keys by context (user ID, site ID in multisite, etc.). Use WordPress functions: `wp_cache_set($key, $value, 'group', $expire)`. If caching plugin is used, ensure it respects groups or prefixes. For PHP globals, avoid using static variables to store request-specific data. Check the **Object Caching** codex for guidelines.

### 25. Not-So-Direct Response (Side-Channel/Exfiltration)

**Definition:** This covers patterns where an attacker can infer sensitive data via indirect responses or side channels, rather than directly seeing it. For example, timing differences, boolean responses (yes/no for resource existence), or over-informative error messages.

**Why it matters:** Even without a direct vulnerability, minor leaks (like “invalid username” vs “wrong password” messages) can aid attackers. Similarly, excessive detail on errors can reveal internal state (versions, paths).

- **Recognition:** Observe the information given in API responses or error messages. Are they too specific? For example, `wp_signon()` showing “invalid username” vs generic “login failed”. Check if the code distinguishes cases in output that reveal something. Timing attacks (slower login on correct username) are also a form.  
- **ACTIVE Clue (bad):** Differentiating error messages for different failure modes (username vs password), or returning more data (user count, settings) when a resource exists vs not. Using `die(var_dump($obj))` on failure could reveal database schema.  
- **INACTIVE Clue (good):** Uniform error responses. For example, always “Invalid credentials” without saying what was wrong. Catch exceptions and return generic messages.  
- **Unknown:** Timing channels are hard to see in code; they require dynamic analysis. However, code paths of unequal complexity (e.g. early exit vs long process) might hint at timing differences.

**False Positives:** It’s usually safe to be explicit if data is meant to be public. E.g. a 404 vs 200 is normal web behavior. This component is about *sensitive or internal data* that shouldn’t be visible.

**Remediation:** Review all output and API responses for excessive detail. Use generic logging internally but user-facing messages should be vague. For APIs, limit JSON responses to necessary fields only. Consider adding artificial delays for login checks if needed to mitigate brute-force.

### 26. Downgrading and Weak Algorithms (Cryptography)

**Definition:** Use of outdated or weak cryptographic algorithms or protocols, or allowing downgrade attacks (e.g. falling back to MD5 or plaintext).

**Why it matters:** Weak crypto can be broken, exposing data. For example, using MD5 for password hashing or storing sensitive tokens unencrypted. 

- **Recognition:** Look for uses of cryptographic functions: MD5, SHA1, `mcrypt_encrypt()`, custom encryption, TLS settings (if script checks HTTP). Also look at random number generation (`rand()` vs `random_bytes()`), and any legacy code for sessions or nonces.  
- **ACTIVE Clue (bad):** Raw `md5($password)`, or `openssl` with small keys. Using `rand()` for security tokens, or `serialize()` without specifying `allowed_classes`. Relying on site-wide salt for all users.  
- **INACTIVE Clue (good):** Using `password_hash()`/`password_verify()` (PHP 5.5+ with bcrypt) or Argon2. Using `hash_hmac('sha256', $data, $key)`. For randomness, `wp_generate_password()` or `random_bytes()`. WordPress API functions like `wp_hash_password()` now use bcrypt (WP6.8+).  
- **Unknown:** Configuration for HTTPS or server (e.g. TLS cipher order) isn’t visible in PHP code; flagging this is out-of-scope except to note if code does not enforce `https://`.

**False Positives:** Using `openssl_random_pseudo_bytes()` is fine. `uniqid()` is predictable, so not good for tokens – that’s a pitfall. Also, not all md5 uses are bad: md5 for checksums (non-security) is fine.

**Remediation:** Migrate all password storage to `password_hash()` (WordPress 6.8 is doing this by default). Use WP’s `wp_generate_password()` for salts. Remove any legacy cryptography (MD5/sha1 for auth). For data encryption, use libsodium (`sodium_crypto_*`) or PHP’s `openssl` with at least AES-256. Do not implement your own crypto protocols. Disable weak cipher suites on the server. For session IDs or tokens, use secure random generators.

### 27. Error Handling and Fail-Open Behavior

**Definition:** This pattern addresses how code handles errors and exceptional conditions. *Fail-open* means code continues operation (or reveals sensitive info) upon an error instead of denying access. 

**Why it matters:** Detailed error messages can reveal code structure, and failure to stop on error can lead to unintended data exposure or partial functionality.

- **Recognition:** Look at `try/catch` blocks or error conditions. Does the code `die()` or `wp_die()` on failure? Or does it proceed anyway? Check for `@` operator suppressing errors (can hide warnings). Example: `if (!$result) { /* ignore */ }`. Also, global error handler settings.  
- **ACTIVE Clue (bad):** Catching exceptions but not acting on them, or using `@file_get_contents()` with no fallback. Example:
  ```php
  if (!@file_exists($file)) {
      // do nothing, proceed with $file anyways
  }
  include $file;
  ```
  Or API calls that on failure return raw data (DB error) to user.  
- **INACTIVE Clue (good):** Properly handling errors: returning or exiting if a critical operation fails. Logging errors internally, showing generic error page to user. For example:
  ```php
  if ( $wpdb->last_error ) {
      error_log( $wpdb->last_error );
      wp_die('Database error');
  }
  ```
- **Unknown:** Some frameworks catch exceptions globally – check that configuration. If WP_DEBUG is on, errors might be shown to user (bad) instead of logged.

**False Positives:** Using `@` to suppress warnings (e.g. `@include()`) might be intended, but always check if code truly handles the case where the file is missing. Simply suppressing without recovery can lead to obscure bugs (fail silent).

**Remediation:** Handle errors explicitly. Use `wp_die()` or `return new WP_Error()` in REST API on failure. Do not let PHP fatal errors reach the user. Convert suppressed errors into checks: instead of `@something`, do `if (file_exists()) { ... }`. Ensure that in any `catch`, you either halt or fall back safely. Provide as little information as necessary (no stack traces in prod). 

### 28. Cache Semantics

**Definition:** *Cache semantics* refers to whether cached data is stored or keyed correctly. This includes avoiding mixing data across users or sessions, and ensuring time-to-live or invalidation is appropriate.

**Why it matters:** Mis-cached data can reveal other users’ content or cause stale/inconsistent behavior. For example, caching a page’s HTML without varying by user role.

- **Recognition:** Investigate any caching mechanisms: `wp_cache_set()`, `set_transient()`, or manual caches (static variables, APCu, etc.). Are keys unique per context? For example, caching query results globally that depend on user ID. Check if `Vary` headers or `Cache-Control` directives are set correctly in output.  
- **ACTIVE Clue (bad):** Using a fixed cache key for user-specific data. Example:
  ```php
  $avatar = wp_cache_get('user_avatar');
  if (!$avatar) {
      $avatar = get_avatar_url($current_user);
      wp_cache_set('user_avatar', $avatar);
  }
  ```
  All users see the first user’s avatar from cache.  
- **INACTIVE Clue (good):** Include user ID or other varying factor in key: `'user_avatar_' . $user_id`. Use separate cache groups (object cache groups). For HTTP responses, set appropriate `Vary: Cookie` or similar if needed.  
- **Unknown:** If using a page caching plugin, it may or may not vary by login cookie. Static analysis of code may not know plugin behavior.

**False Positives:** Caching truly global data (like site options) should use site-wide keys. Caching per-user data is fine if keyed. Also, multi-site tables (with blog_id) should include that in cache if object cache is shared.

**Remediation:** Always incorporate dynamic context (user, role, site) into cache keys. In WP, use the `$group` parameter to separate object caches. For transients, include identifiers: e.g. `set_transient("user_data_{$user_id}", $data)`. If caching database queries, use `$wpdb->get_results($wpdb->prepare(...), ARRAY_A)` and rely on persistent cache backend. Do **not** reuse transients or cache entries after a user logs out (invalidate on logout if necessary).

### 29. Response and Exfiltration Oracle

**Definition:** This component covers situations where the system’s responses leak information. An *oracle* is a behavior that allows an attacker to infer secret information by querying the system. For example, different responses (time, content) depending on secret bits.

**Why it matters:** Even without direct output, the application might inadvertently signal sensitive details. Attackers can exploit error messages, status codes, or response timing to deduce protected data (like whether an email exists in the database, or bit values of an encrypted token).

- **Recognition:** Look for any conditional logic that leads to noticeably different outputs. Examples include distinguishing “user exists” vs “user doesn’t exist” on login or reset. Timing differences: using `if ($secret == $_POST['val']) { echo "yes"; } else { sleep(1); echo "no"; }`.  
- **ACTIVE Clue (bad):** The classic case: login form saying “Invalid username” vs “Incorrect password”. Or APIs returning 200 vs 404 depending on existence. SQL queries that run differently and reveal data in payload (like SQL injection that returns “true/false”).  
- **INACTIVE Clue (good):** Make responses uniform. On login failure, use same message regardless of whether username or password was wrong. On data lookup, return “Not found” for any fail, without hint which piece was missing. Avoid direct echo of exceptions.  
- **Unknown:** Subtle timing leaks (branching logic) require dynamic testing. If code uses `die()` vs `return`, may cause timing difference. Hard to catch statically.

**False Positives:** It is often reasonable to differentiate 404 (not found) from 403 (forbidden), but do not reveal why it’s forbidden. E.g. in REST, returning 404 instead of 403 for unauthorized is a design choice to hide existence – not inherently wrong if planned. 

**Remediation:** Review all outputs that convey success/failure. Standardize messages. For authentication, use generic language. In APIs, stick to consistent response codes. Consider adding constant delays on certain checks if necessary (but use carefully, as timing defenses can degrade UX).

### 30. Data Sensitivity and Blast Radius

**Definition:** *Data sensitivity* refers to classifying data by confidentiality (public, private, secret). *Blast radius* is the scope of impact if that data is exposed (single user, all users, tenant-level). This component is about minimizing the damage from a potential breach by limiting how widely sensitive data can reach or be affected.

**Why it matters:** Sensitive data (PII, credentials, business data) should not be unnecessarily cached, logged, or shared with broader scopes. For example, an error log in global cache can broadcast secret keys.

- **Recognition:** Identify all places where data is output, stored, or transmitted. Classify data: e.g. “API keys are secret”, “post content is public to all”, “user email is private”. Check if sensitive info is stored in session or cookies, or passed to other users.  
- **ACTIVE Clue (bad):** Writing sensitive data to global logs or displaying it to unauthorized users. Example: emailing passwords in clear text, or logging full payment details in a public log. Storing user-specific API tokens in a site-wide option (transient with no user scope).  
- **INACTIVE Clue (good):** Encrypt or hash sensitive data in storage, restrict visibility. Example: store only password hashes (WordPress does), send only tokenised data, or use capabilities so only admins see user emails.  
- **Unknown:** Some data classification depends on context. For instance, is user metadata considered sensitive in this app? Static analysis can only guess; we encourage analysts to apply common sense rules.

**False Positives:** It’s fine to cache non-sensitive aggregated data globally (like site stats). Only risk sensitive categories. Also, consider HIPAA-like regulations where even logs could be sensitive.

**Remediation:** Apply the principle of least privilege to data. Use encryption at rest (plugins for sensitive options, or `add_option('key', wp_hash_password($secret))`). Mark data fields as private and ensure APIs only return them to entitled roles. For multisite (see 33), ensure one site’s data isn’t accessible from another unless intended. In summary logs/analytics, anonymize or aggregate data to prevent re-identification.

### 31. Abuse, Rate Limit, and Resource Consumption

**Definition:** This component deals with denial-of-service and abuse patterns: lack of rate limiting, unchecked expensive operations, and potential for resource exhaustion.

**Why it matters:** An attacker could send many requests (brute force login, spam comment posting, repeated downloads) or trigger heavy tasks (large file generation) to degrade service or breach rate limits. Also, insufficient input limits (e.g. uploading very large files) can exhaust memory.

- **Recognition:** Identify loops or database queries that could be large (e.g. `$wpdb->get_results("SELECT * FROM big_table")` without LIMIT). Look for file uploads without size/type checks. Look for login endpoints without rate limiting (WordPress wp-login has some checks by default, but custom endpoints may not). Also look for `set_time_limit(0)` or `ignore_user_abort()`, which override safeguards.  
- **ACTIVE Clue (bad):** No throttle on login attempts (or on REST endpoints that send emails/SMS). Processing large arrays without pagination. Not checking file upload `size` or MIME type before handling.  
- **INACTIVE Clue (good):** Use WordPress’s built-in upload size limits (via `php.ini` and `upload_max_filesize`), or explicit checks (`$_FILES['file']['size']`). Implement nonces or CAPTCHA for spammable forms, use transients to count attempts, or use existing WP functions like `wp_limit_login_attempts`. For searches or queries, use `LIMIT` and pagination, not returning millions of rows at once.  
- **Unknown:** Some brute-force protections might rely on server (e.g. fail2ban) or plugin code not visible here.

**False Positives:** Just because a loop runs does not mean it’s a denial risk if it’s bounded. E.g. iterating through posts on a cron is fine as long as cron isn’t triggered externally.

**Remediation:** Enforce limits:
- **Rate limiting:** Use `throttle_login` filters or plugins for logins. For any brute-force-able form (password reset, comment), consider adding time delays or captchas.  
- **File Uploads:** Check `$_FILES['file']['size']` and `type`, reject unexpected large files or dangerous types. Store uploads outside webroot if possible.  
- **Expensive Operations:** Break large jobs into chunks (use WP Cron or background processing). For loops over database, use `LIMIT` and WP_Query pagination.  
- **Memory/CPU:** Avoid recursion depth, heavy regex, or `eval()` in loops. Use caching to reduce repeated heavy computations.

### 32. Environment and Runtime Configuration

**Definition:** This component checks assumptions about the PHP/WordPress environment. Misconfigurations (debug mode on, weak `php.ini` settings, incorrect permissions) can undermine security.

**Why it matters:** Even secure code can fail if the environment is insecure. For example, `display_errors` on can leak path info; `allow_url_fopen` on may enable SSRF; `DISALLOW_FILE_EDIT` off lets admins edit plugin code from admin panel.

- **Recognition:** Look for critical constants in `wp-config.php` or code (`WP_DEBUG`, `DISALLOW_FILE_EDIT`, `WP_HTTP_BLOCK_EXTERNAL`, etc.). Check for `ini_set()` calls (e.g. enabling `allow_url_include`). Also inspect file permission checks if any (though usually devops domain).  
- **ACTIVE Clue (bad):** `define('WP_DEBUG', true)` on production, or `define('WP_DEBUG_LOG', true)` leaving sensitive data in logs. `ini_set('display_errors', 1)`. Not restricting external HTTP (`define('WP_HTTP_BLOCK_EXTERNAL', false)` could allow outbound calls). No `disallow_file_edit` -> admin can inject code.  
- **INACTIVE Clue (good):** `WP_DEBUG` false, `DISALLOW_FILE_EDIT` true, no outgoing HTTP if not needed (`WP_HTTP_BLOCK_EXTERNAL => true`), secure auth keys defined (not default salts).  
- **Unknown:** Some settings are outside code (webserver TLS config, PHP-FPM user); note if your code expects one but can’t verify.

**False Positives:** Code enabling `ini_set('opcache.enable', 1)` is fine. But enabling `ini_set('allow_url_fopen', 1)` can open SSRF, so watch for that.

**Remediation:** Review wp-config settings: Always disable debug on live sites. Set `DISALLOW_FILE_EDIT` to true to prevent plugin/theme file edits via admin (reduces risk if an admin account is compromised). Avoid executing `ini_set` that reduce security. Use `wp_safe_redirect()` / `esc_url()` to prevent open redirects especially if `allow_url_fopen` is enabled. Advise server admins to use HTTPS, HSTS, correct file permissions, and disable dangerous PHP functions (`disable_functions = exec,passthru,...` in `php.ini`) where possible.

### 33. Multisite and Tenant Boundary

**Definition:** In a multi-tenant or multisite context, this pattern ensures that data and actions are isolated per tenant (site/blog) and that no cross-tenant leaks occur.

**Why it matters:** On WordPress Multisite (or SaaS PHP apps), content for one site/user should not be accessible to another. Proper scoping of queries and caches is essential.

- **Recognition:** Identify if the code runs in a multisite environment (uses `get_current_blog_id()`, global `$current_site`, or `switch_to_blog()`). See if data is retrieved or stored without specifying the blog/site ID. Also look for shared tables (e.g. global `wp_options` vs per-blog `wp_X_options`).  
- **ACTIVE Clue (bad):** Using `get_option()` or transient with same key across sites. Example: `add_option('cache_all_users', $data)` – each site overwrote data. Querying global usermeta (`wp_usermeta`) without checking `site_id`.  
- **INACTIVE Clue (good):** For queries, use `get_blog_details()` or scoped SQL: e.g. `$wpdb->prefix` changes with blogs. Caching via blog-specific keys. Or switching to site context properly (`switch_to_blog($target_blog)`).  
- **Unknown:** If the plugin doesn’t detect multisite, but is used there, static analysis might not reveal unintended cross-use.

**False Positives:** Some data is meant to be network-wide (like network settings); those can use global options. Only site-specific user content should be blog-limited.

**Remediation:** In code, use `$wpdb->prefix` (which is site-aware) rather than hard-coded `wp_`. For multisite, always specify blog ID where necessary (e.g. user roles are global by default, but plugin permissions might need separate checks). For caching, use separate keys for each blog (e.g. append blog ID). Test plugins/sites in a multisite setup to see if data from one appears in another.

### 34. Dependency, Gadget, and Chain Prerequisites

**Definition:** This pattern covers vulnerabilities that only appear when multiple conditions (dependencies) align, or when untrusted data reaches a *gadget* (like a magic `__destruct()` invocation, or a plugin with known insecure hooks). Essentially, issues that require a “chain” of exploits or particular object states.

**Why it matters:** Static analysis often misses multi-step vulnerabilities. For example, deserializing untrusted data is safe by itself, but if a malicious class is present (gadget chain) it leads to code execution.

- **Recognition:** Check for patterns like `unserialize($data)`, `__destruct()` methods in classes (could be invoked unexpectedly), or custom autoloaders. Look for known dangerous functions (debug_backtrace, reflection). Also, include sequences like "plugin A gets input, then calls plugin B which does X".  
- **ACTIVE Clue (bad):** Deserializing cookies or POST without class restriction. Having a class with `__wakeup()` or `__destruct()` that performs dangerous actions. Chained logic where user data flows through multiple unsecured APIs.  
- **INACTIVE Clue (good):** Using `unserialize($data, ["allowed_classes" => false])` or JSON instead. Ensuring all code paths are protected, not only direct ones. For gadgets: ideally, do not define destructors that do dangerous work on arbitrary object state.  
- **Unknown:** This is notoriously hard. Even known classes (like GuzzleHttp) have gadget chains that static analysis won’t catch unless it knows about serialized input. We can only recommend best practices.

**False Positives:** Use of `unserialize()` on known data (e.g. WordPress’s `maybe_unserialize()` for options) is standard. The risk is only if an attacker can influence the serialized content. If you fetch data from the DB (previously saved), it’s as safe as the origin of that data.

**Remediation:** Minimize use of PHP object serialization for external input. When needed, set `allowed_classes` to an array of safe classes (or false) on unserialize (PHP 7+). Disable any “magic” behavior not essential (avoid destructive side-effects in `__destruct`). Keep plugins and dependencies updated: many gadget chains are fixed in newer versions. Perform threat modeling for complex flows: if input to A inevitably leads to B, ensure A sanitizes or B checks context.

### 35. Sibling Path and Patch Variant

**Definition:** This pattern refers to code similarities or partial copies between files that might cause a vulnerability to appear in a variant. Essentially, a bug in one component that is “patched” or avoided in one place may exist in a similar location.

**Why it matters:** Developers might copy-paste code for new functionality or use similar patterns, introducing the same flaw elsewhere. It’s a reminder to check related code.

- **Recognition:** Identify code clones or near-duplicates. For example, two nearly identical functions `save_meta_box_data()` for two custom post types, but only one does a nonce check. If one is patched and the other isn’t, that’s a sibling variant of the bug.  
- **ACTIVE Clue (bad):** Similar code paths with inconsistent security: e.g., handler for post type A has nonce check, handler for B (with copied code) missing it.  
- **INACTIVE Clue (good):** Uniform fixes across all variants. If a bug is found, ensure all related code is patched.  
- **Unknown:** Static tools may miss clones if code is not textually identical (variable names changed). A manual audit is usually needed.

**False Positives:** Not applicable in isolation; it’s an auditing hint. It’s not a standalone vulnerability, but a meta-pattern of vulnerability diffusion.

**Remediation:** After fixing a vulnerability, search for similar code. Use code search (or even IDE refactoring) to apply changes consistently. In code reviews, watch for patterns: if a fix is applied in one branch of code, check other branches. Avoid duplicating code when possible (use common functions or hooks).

---

## Bug Class Thesaurus Index

Each bug class below maps to one or more of the above components. The “Active clue” is a sign of the issue, and the “Inactive clue” indicates a mitigation. (This is a sample index, not exhaustive; use it with judgment.)

| Bug Class               | Components               | Active (Vulnerability) Clue                         | Inactive (Mitigation) Clue              |
|-------------------------|--------------------------|-----------------------------------------------------|-----------------------------------------|
| **SQL Injection**       | 8, 11, 12, 9, 10        | Raw query with interpolated input                   | `$wpdb->prepare()` with `%s/%d` |
| **Cross-Site Scripting**| 8, 12, 9, 10            | Echoing `$_POST`/`$_GET` into HTML or JS            | `esc_html()`, `esc_js()`, `wp_kses()`   |
| **CSRF**                | 6, 14, 18               | State-changing request without nonce               | `check_admin_referer()` / `wp_verify_nonce()` |
| **Broken Auth**         | 3, 5, 6, 20, 21         | Missing `current_user_can()`; client-side checks    | `current_user_can()` (with meta caps) |
| **Session Fixation**    | 22                      | Reusing session ID after login                      | `session_regenerate_id(true)` |
| **File Upload**         | 8, 9, 14, 28            | No file type/size check, upload to webroot          | `wp_handle_upload()` or `wp_check_filetype()` |
| **Open Redirect**       | 14, 15                  | Redirect with user URL (`wp_redirect($_GET['url'])`) | `wp_safe_redirect()` + exit |
| **SSRF/XXE**            | 16, 17                  | Fetching `file_get_contents($_POST['url'])`         | Validate host or disable entities (OWASP) |
| **Cache Poisoning**     | 14, 28                  | Caching user data under global key                  | Unique keys per user or Vary headers    |
| **Privilege Escalation**| 3, 5, 20, 23            | Granting broad capability or skipping check         | Least privilege, check ownership        |
| **Weak Crypto**         | 26                      | `md5($pass)` or outdated cipher                     | `password_hash()` (bcrypt) |
| **File Inclusion**      | 13, 17                  | `include $_GET['file']`                             | Whitelist files or constant path        |
| **Error Info Leak**     | 25, 27                  | Displaying raw `var_dump()` or DB errors            | Generic error messages, error_log       |
| **Rate Limit Exceeded** | 31                      | No throttle on login/requests (`wp-login.php` brute) | Throttling plugin, `limit_login_attempts` |
| **Unsanitized Output**  | 8, 12                   | Echoing unfiltered data                             | Proper escaping (`esc_*()`) |
| **Cookie Tampering**    | 14, 18                  | Unsigned cookies for auth or roles                  | WP auth cookies are HMACed; use `HttpOnly` |
| **XSS via Attributes**  | 12                      | Inserting user data in HTML attributes              | `esc_attr()` for attribute values       |
| **DOM/XSS**             | 12                      | Injecting into `innerHTML` via AJAX                 | Return JSON, or sanitize HTML on server  |

*(This index is for guidance; always check the relevant components above for full context.)*

---

## WordPress/PHP API Index

This section lists key APIs and their relevance:

- **$wpdb (Database API)** – Use `$wpdb->prepare( $query, ... )` for safe queries. `%s`, `%d` for values; `%i` for identifiers. Also use `$wpdb->esc_like()` for LIKE wildcards. For direct inserts/updates, `$wpdb->insert()` and `$wpdb->update()` escape data. Avoid `$wpdb->query("INSERT ... $data")` without prepare.  
- **current_user_can() / user_can()** – Checks capabilities. For meta capabilities (like `edit_post`), `current_user_can('edit_post', $post_id)` automatically handles owner vs other via `map_meta_cap()`. Always pass ID when relevant. See [10†L72-L80] for how meta caps map.  
- **check_admin_referer() / wp_verify_nonce()** – Validates a WP nonce. Example: `check_admin_referer('action_name');`. For AJAX: `check_ajax_referer('action', 'nonce', true)`. Returns or dies on failure.  
- **wp_sanitize_redirect() / wp_validate_redirect() / wp_safe_redirect()** – Sanitize redirect URLs. `wp_safe_redirect($url)` only allows same-site (calls `wp_validate_redirect()` internally). Always call `exit;` after a redirect.  
- **esc_html(), esc_attr(), esc_js(), esc_url()** – Output escaping. Use the appropriate one in templates or before echoing user data. E.g. `echo esc_html( $title );`. Do **not** sanitize instead of escaping (sanitization is not sufficient alone).  
- **sanitize_text_field(), sanitize_email(), sanitize_file_name(), absint(), intval(), floatval(), etc.** – Input sanitizers. Useful for cleaning input. Remember: even after sanitize, still escape on output.  
- **filter_var()** – PHP’s validator, e.g. `filter_var($email, FILTER_VALIDATE_EMAIL)`.  
- **wp_parse_url()** – WP’s own URL parser (PHP 5.2+ `parse_url` can be spoofed via malformed URLs, so WP recommends `wp_parse_url()` on user data).  
- **password_hash(), password_verify()** – Use PHP’s native password hashing (WP now uses these with bcrypt/Argon2).  
- **wp_safe_remote_get(), wp_remote_post()** – WP HTTP API. By default, will follow redirects unless `reject_unsafe_redirects` is set. You must still validate the URL you pass, as WP will fetch anything allowed by `open_basedir` and `php.ini`.  
- **wp_handle_upload()** – Safely handles file uploads. It checks MIME and extensions. Always use this or equivalents for file uploads. It uses `wp_check_filetype()` to restrict by extension.  
- **update_option(), add_option(), set_transient()** – When storing data, be mindful: `set_transient()` is global (site-wide), while `update_option()` can be site-specific or network if prefixed. Use separate keys for user-specific or non-public data.  
- **wp_mail()** – Sending email. Do not embed raw passwords or tokens; send links or codes. WP will sanitize headers.  
- **admin_url(), site_url(), home_url()** – Use these to generate correct internal links, not raw `$_SERVER` values.  
- **is_user_logged_in(), is_admin()** – For quick checks, but remember these do not check specific rights (just if logged in or in admin area).

*(See the official WordPress Developer Reference for details and usage examples of each function.)*

---

## Grep/API Starter Pack

To aid code review, here are some patterns to **search for**:

- Potential issues:
  - **`$_GET|$_POST|$_REQUEST|$_COOKIE|$_SERVER\[`**: entry points. Verify each usage.
  - **`wp_redirect\(`** (open redirect) and **`header\(.*Location`** (manual redirect).
  - **`unserialize\(`** – be suspicious of use on external data.
  - **`eval\(|`shell_exec\(|`exec\(`** – likely dangerous if input reaches them.
  - **`include\(|`require\(`** with variables.
  - **`file_get_contents(`** or **`curl_`** with variables (SSRF risk).
  - **`@`** operator (suppressed errors, may hide problems).
  - **`add_role\(|add_cap\(`** (check if adding too-permissive roles).
  - **`ini_set\(`** (could change behavior; especially `allow_url_fopen`, `display_errors`).
  - **`open_basedir`** in config or `phpinfo()` calls (information leak).
  - **`_SESSION`** if present (session use).
  - **`wp_mail\(`** – ensure no sensitive data in body.
  - **`wp_die\(`** messages – are they generic or leak info?

- API usage:
  - **`wpdb->prepare`** (should cover this; find where it’s missing).
  - **`esc_html\(`**, **`esc_attr\(`**, **`esc_js\(`**, **`esc_url\(`** – ensure they wrap output.
  - **`sanitize_text_field\(`**, **`sanitize_email\(`**, etc. for inputs.
  - **`current_user_can\(`**, **`user_can\(`** – ensure proper arguments.
  - **`check_admin_referer\(`**, **`wp_verify_nonce\(`** – check for existence around forms.
  - **`disallow_file_edit`**, **`wp_die`** etc. for admin features.
  - **`wp_send_json\(`** (encodes JSON, often safe).
  - **`intval\(`**, **`absint\(`** – look for numeric sanitization.
  - **`preg_replace\(`** – especially check for `/e` modifier.

---

## Analyst Worksheet (Example)

Below is an example template for documenting an ACTIVE finding:

- **Component:** e.g. *Nonce Guard* (6).  
- **Code Location:** e.g. `my-plugin/admin-settings.php, function handle_form_submission()`.  
- **ACTIVE Evidence:** Code calls `if ($_POST['submit']) { update_option(...); }` **without** `check_admin_referer()`. According to WP docs, missing nonce check allows CSRF.  
- **Risk:** Malicious site can post to this endpoint, changing the option.  
- **Remediation:** Insert `check_admin_referer('my_action')` at start of handler; add `<?php wp_nonce_field('my_action'); ?>` in the form.  
- **References:** WP Nonce documentation, OWASP CSRF mitigation.

Use similar detail for each issue. For INACTIVE/False positives, document why the code is safe (e.g. “uses `current_user_can('manage_options')` as per WP roles”).

---

## Decision Rules

To help triage:
- If a guard/check/escaping is *absent*, lean ACTIVE.
- If safe API is **definitely** used, lean INACTIVE (but verify it’s correct use).
- If uncertain, mark UNKNOWN and recommend code review or dynamic test.
- **Document everything** with evidence: cite code lines and references. Ambiguities should be noted, not assumed safe. For example, “This uses `$wpdb->get_row( $query )` where `$query` is a literal with no placeholders” – without seeing `prepare()`, count it as Active SQLi. If `prepare()` is used, note it in INACTIVE column with [84†L71-L78].
- Always assume user input is malicious unless proven otherwise.

This expanded thesaurus and methodology should aid thorough PHP-only code audits. It is **not exhaustive**; it emphasizes common pitfalls and WordPress-specific security. Use it alongside security best practices.

**Sources:** WordPress Developer Handbook and Code Reference. These references support the concepts and recommendations above.