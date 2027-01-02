# Patchstack & Wordfence — Scope Rules Reference

Compiled: 31 December 2026, from the programs' official pages (see Sources).
This is a working reference, not legal text. Both programs reserve the right to
change their rules without notice and make the final eligibility call during
triage. Always re-check the official pages before submitting.

> Seasonal note (Wordfence): during the holiday slow-down (team offline
> ~20 Dec – 4 Jan; narrowed focus stated until 15 Jan) Wordfence accepts only
> High Threat vulnerabilities in software with 1,000+ active installs,
> exploitable unauthenticated or by low-level authenticated users. All other
> reports are automatically rejected in this window, and the
> "Vulnerabilities Considered In-Scope" list (§2c) is explicitly marked
> "not applicable from December 15th–January 15th."

---

# Part 1 — Patchstack

Official source: https://patchstack.com/articles/bug-bounty-guidelines-rules/
(2026 edition; JavaScript/npm scope added 1 Dec 2026)

## 1.1 What is in scope (Patchstack §3.1–3.9, WordPress)

- 3.1 WordPress ecosystem only: WP core, plugins (free/premium), themes (free/premium). Rules 3.1–3.9 apply to WordPress only; JS/npm has its own scope (§3.10–3.15).
- 3.2 Must strictly fall in scope with a clear, measurable, realistic security impact. Theoretical/speculative/unsupported claims are not enough. Triage makes the final call.
- 3.3 Free and premium components eligible. For premium: attach the original, unmodified archive (plus any plugins a theme requires to function).
- 3.4 Only CVSS v3.1 base metrics are used for scoring.
- 3.5 At least 100 active installs at submission. 100–999 installs: only if CVSS base ≥ 8.5. ≥1,000 installs: no minimum CVSS. mVDP software: no install minimum. Outside mVDP, accepted reports for <1,000 installs earn no XP.
- 3.6 Only the latest publicly released stable version. Component must have been updated within the last 3 years and be publicly available (WordPress.org, vendor site, GitHub, CodeCanyon, ThemeForest…). Custom/modified/private builds are out. Must reproduce on the latest stable WP core — older-core-only bugs are out.
- 3.7 Exploitable only by unauthenticated users or default Subscriber / Customer roles.
- 3.8 Custom roles accepted only if capabilities are equivalent to Subscriber/Customer. Roles an admin must explicitly grant are out of scope.
- 3.9 Only the listed vulnerability types (§1.2), subject to their conditions. mVDP exception: unlisted types, Contributor-level bugs, and any install count are accepted for mVDP-listed software if impact is clear/measurable (see §1.2).

## 1.2 Eligible vulnerability types — Patchstack (with conditions)

- SQL injection
- Cross-Site Scripting (XSS) — stored (one affected page is enough) or reflected. The script must run as soon as the victim opens the page — no click, hover, or key press.
- Arbitrary file upload / deletion / download — must provide full control over path and extension.
- Remote / arbitrary code execution
- Shortcode execution — must be exploitable by unauthenticated / Subscriber / Customer.
- PHP Object Injection
- Arbitrary settings change — must involve WP options/settings with significant site impact.
- Privilege escalation — must lead to Contributor access or higher.
- Local / remote file inclusion — must provide full control over path and extension.
- Broken access control — must reach significant/sensitive objects, e.g. API keys/secrets (with demonstrated impact), password hashes, backup/SQL files.
- IDOR — must lead to significant security impact. Not accepted: PII leakage alone without broader impact; interactions with attachments, tickets, events, orders, appointments.
- CSRF — must result in one of the accepted write-related actions above.
- Denial of Service — must crash/deface the entire site, work in any environment, and not depend on large input volumes or expected functionality.

mVDP additions: types not listed above, Contributor-required bugs, and any install count are accepted for mVDP-covered software with clear/measurable impact. AC:H is accepted when the conditions depended on are reasonably realistic. Still required even for mVDP: shortcode execution only from unauth/Subscriber/Customer, and XSS must run when the page opens.

## 1.3 Out of scope — Patchstack (rejection reasons)

§4.1 Configuration and expected functionality
- Bugs that exist only because a high-privilege user explicitly configured it that way.
- Bugs where the plugin's own Permissions UI lets an admin grant a capability to a lower role (Author/Editor/Contributor/Subscriber), exposing the issue to that role.
- Expected functionality is not a vulnerability (e.g. a contact form allowing uploads is not DoS because large quantities of entries can be submitted).
- Outside mVDP: bugs that don't work on a near-default setup (default settings, used as built). Rejected examples: a template written to print a request parameter; an option off by default and not part of ordinary use; a particular combination of settings/add-ons/plugins/themes.
- Shortcode execution needing Contributor or higher — including for mVDP.

§4.2 Scoring and identifiers
- Any report with Attack Complexity: High (AC:H). (mVDP: accepted if conditions are reasonably realistic.)
- Subscriber+ bugs resulting only in minor/insignificant data leakage, modification, or availability impact.
- Unauthenticated bugs with exactly one of C/I/A = Low and the other two = None.
- Bugs needing a non-guessable/unrealistic identifier to impact (e.g. cancelling a subscription requiring a long random hash).
- Reordering data, clearing cache, manually triggering cron/scheduled tasks.

§4.3 Submission requirements
- Multiple findings of the same type must be consolidated into one report.
- Vendor/developer self-submissions: accepted for disclosure, not for bounty.
- Incomplete, inaccurate, or unverifiable reports / invalid claims.
- Unrealistic prerequisites or exploitation scenarios.
- Closed, inaccessible, non-publicly-distributed components; non-standard user roles.
- CSV injection (depends on external actions outside WordPress).
- CAPTCHA bypass and IP spoofing, unless these are the plugin's main function.

§4.4 Information disclosure
- Full path disclosure.
- Disclosure of private/draft/restricted posts, pages, attachments, uploaded files, product content (any sensitivity). mVDP exception: content reasonably expected to stay confidential + meaningful confidentiality impact demonstrated.
- Enumeration that exposes nothing significant (Confidentiality Low only).
- API key leakage without significant security impact.

§4.5 XSS / HTML / CSS injection
- Contributor-level (or higher) stored XSS.
- XSS that runs only after click/hover/key press — on every path, including mVDP.
- HTML-only injection without JavaScript execution.
- CSS injection.

§4.6 Authentication and access control
- 2FA bypass requiring prior knowledge of the victim's valid login credentials.
- Lack of brute-force protection / rate limiting (e.g. login). Exceptions: login TOTP feature, sequential filenames.
- Account creation/registration with a role below Contributor.
- Arbitrary user registration unless it leads to a Contributor-or-higher account.

§4.7 CSRF
- Multi-step CSRF (admin action then a second admin action to trigger impact).
- CSRF must lead to: arbitrary file upload/deletion, privilege escalation (e.g. options change), RCE with working PoC, or a settings change leading to wider compromise.
- CSRF/access-control issues affecting only admin-notice dismissal, or IP bypass for non-critical actions.

§4.8 File operations
- LFI without full attacker control of both path and extension.
- Constrained-path LFI without a demonstrated working directory-traversal exploit.
- Windows-specific bypass techniques.
- Non-arbitrary file upload relying on legacy extensions (e.g. .phtml).

§4.9 Open redirect is inherently out of scope.

§4.10 DoS, race conditions and SSRF
- Most race conditions (below CVSS 7.1).
- DoS unless high availability impact and demonstrable in any environment.
- Blind SSRF — must demonstrate concrete impact.
- AI feature token exhaustion.

General consequences: out-of-scope/incomplete submissions can earn a temporary ban; repeated violations → permanent ban (§6.4–6.7). ≥50% rejection rate after ≥10 decided reports = 1-month cooldown (duplicates/pending excluded). Untested/AI-hallucinated reports = 1-week cooldown.

## 1.4 JavaScript / npm scope — Patchstack (§3.10–3.15, added 1 Dec 2026)

Listed packages only (no weekly-download minimum for package reports). Families:
TanStack Start (@tanstack/react-start, @tanstack/react-router, start-server/client-core, router-core, seroval, seroval-plugins, cookie-es, srvx, ufo); Next.js/React (next, next-intl, react, react-dom, react-server-dom-webpack/-turbopack/-parcel); Express (express, router, body-parser, raw-body, qs, cookie, path-to-regexp, send, serve-static, proxy-addr, ipaddr.js, cookie-signature, content-type, type-is, content-disposition); Hono (hono, @hono/node-server); WebSockets (ws, socket.io, socket.io-parser, engine.io); Sessions (express-session, connect-pg-simple, memorystore); Login (passport, passport-local, openid-client, oauth4webapi); Auth.js (next-auth, @auth/core); Clerk (@clerk/backend, @clerk/nextjs); DIY auth (jsonwebtoken, jws, jwa, bcryptjs, bcrypt, jose); standardwebhooks; Supabase runtime packages (@supabase/auth-js, functions-js, gotrue-js, middleware, node-fetch, pg, pg-parser, pg-protocol, phoenix, postgres-meta, postgrest-js, realtime-js, sentry-js-integration, server, sql-to-rest, ssr, storage-js, stripe-sync-engine, supabase-js; CLI/MCP/dev tools excluded); Database (drizzle-orm, @neondatabase/serverless, pg, postgres, mysql2, sql-escaper, mongoose, @prisma/client, better-sqlite3); Validation/IDs (zod, nanoid, uuid); CORS/cookies (cors, cookie-parser); Uploads/parsing (multer, sharp, mammoth, jszip, adm-zip, @xmldom/xmldom, fast-xml-parser, csv-parse); HTTP/email (axios, follow-redirects, nodemailer); MCP (@modelcontextprotocol/sdk, /server, /core); Rendering/routing (react-markdown, remark-gfm, mdast-util-to-hast, dompurify, sanitize-html, mermaid, katex, pdfjs-dist, react-router, react-router-dom, @react-router/node, @react-router/express); Editors (quill, react-quill-new, @tiptap/core, @tiptap/extension-link, prosemirror-view); jspdf; vite.

Conditions (§3.11–3.15):
- 3.11 Vulnerable code must be in the listed package itself — not in a dependency or in app code.
- 3.12 Only stable, supported/actively maintained versions. No unsupported, pre-release, or unreleased.
- 3.13 Package must be used as documented, with default or documented-safe settings. Incorrect usage / unsafe config / ignored documented security requirements = ineligible. Failure to provide an explicitly documented security guarantee may be eligible.
- 3.14 The package alone must cause the impact — no chain needing a second undemonstrated bug.
- 3.15 Supply-chain reports: any npm package with ≥100,000 weekly downloads (evidence required). Accepted: (a) malicious code in a live version; (b) a weakness letting an outsider publish the package (leaked token, exploitable release workflow); (c) registrable dependency confusion (a dependency or name in its docs that anyone can register). Proof must stop before harm: no account takeover, publishing/changing packages, pushing to others' repos, or using leaked credentials.
- §3.2/§3.4 also apply; Patchstack calculates CVSS.

JS/npm out of scope (§4.11–4.16):
- 4.11 Untrusted input into documentation-marked unsafe/raw APIs (Prisma $queryRawUnsafe, Drizzle sql.raw(), postgres sql.unsafe(), string-concatenated SQL, jspdf addJS(), dangerouslySetInnerHTML, rehype-raw); bugs existing only because dev enabled an insecure option / disabled a secure one (mermaid securityLevel:'loose', katex trust:true, sanitize-html allowVulnerableTags, mammoth external file access); missing authorization in the application's own routes/handlers/server functions/socket events/MCP tools/webhooks; weak secrets or app-chosen DB rules (e.g. Supabase RLS); expected functionality (an HTTP client fetching the given URL is not SSRF).
- 4.12 Any report whose final Patchstack-calculated CVSS has AC:H.
- 4.13 Information disclosure with no security impact (version numbers, stack traces, internal paths).
- 4.14 Missing headers/rate limits/cookie flags left to the app; CSRF protection the package never claimed; open redirect unless it leads to greater impact; clickjacking/tabnabbing.
- 4.15 DoS of any kind (incl. ReDoS, memory exhaustion, crashes); prototype pollution without a working end-to-end exploit; timing side channels / weak randomness without practical exploit.
- 4.16 Attacks on localhost-only dev servers; hosted services or testing apps/infrastructure you don't own; proof involving account takeover, publishing, pushing to others' repos, leaked credentials.

## 1.5 Patchstack reporting and uniqueness essentials

- Submit only via https://patchstack.com/database/report — email/other channels are not accepted. One account per researcher; joint submissions not supported (§2.4–2.5).
- Report must include text PoC from install to exploitation, raw HTTP requests (or triggering code for JS/npm), exact payloads, affected version; video appreciated (§6.3). For premium software, attach the original unmodified archive (§3.3).
- Bugs must be new and unique (§5.1). Prior report to the vendor is acceptable only if the vendor confirms to Patchstack (triage@patchstack.com) and is willing to patch; Automattic bugs go via Automattic's HackerOne first. WordPress core is assessed by mVDP-equivalent criteria.
- First valid reporter gets attribution/XP/reward; duplicates judged by root cause/security boundary/remediation, not by endpoint/payload changes (§5.3). Incomplete patches or new ways to exploit an existing bug are not new vulnerabilities (§5.4).
- AI tools may be used for research/report writing; the researcher is responsible for accuracy (§6.8).
- No public disclosure before Patchstack publishes it (§15.3).

---

# Part 2 — Wordfence

Official sources: https://www.wordfence.com/bug-bounty-program-terms/ and https://www.wordfence.com/threat-intel/bug-bounty-program/

## 2.1 Assets in scope — by vulnerability class and install count

Only software that can be run locally, free or premium, and not on the out-of-scope asset list (§2.2). Attacker must be unauthenticated or low-level authenticated (Subscriber/Customer) for the predefined classes.

High Threat Vulnerabilities — ≥25 active installs (all researchers). Exclusively:
- Arbitrary PHP File Upload
- Arbitrary PHP File Read
- Arbitrary PHP File Deletion
- Arbitrary Options Update
- Remote Code Execution
- Authentication Bypass to Admin
- Privilege Escalation to Admin

25–999 installs: must be listed in the WordPress.org Plugin Repository to be in scope.

Common and Dangerous Vulnerabilities — ≥500 active installs (all researchers). Exclusively:
- Stored Cross-Site Scripting
- SQL Injection

500–999 installs: must be listed on WordPress.org. Premium plugins/themes are excluded below 1,000 installs for this class.

All other vulnerabilities — threshold depends on researcher tier:
- Standard researcher (default): 50,000 active installs
- Resourceful Researcher: 10,000 active installs
- 1337 Researcher: 500 active installs

(These tiers also cap pending reports: Standard ≤10, Resourceful ≤25, 1337 ≤50.)

## 2.2 Assets out of scope — Wordfence (§2b)

- WordPress core (Wordfence may still assign a CVE; no bounty).
- Any software/service/developer with its own public bug bounty or responsible-disclosure program — whether or not it appears on the list. Named list:
  - WordPress Core — HackerOne hackerone.com/wordpress
  - All Automattic products — hackerone.com/automattic
  - All Facebook products — facebook.com/whitehat
  - All Google products — bughunters.google.com
  - All SiteGround products — us.siteground.com/viewtos/responsible_disclosure_policy
  - All Yoast products — yoast.com/security-program
  - If unsure, email wfi-support@wordfence.com before submitting. (Software listed in a competing VDP/database is not out of scope merely for that, provided you report directly to Wordfence.)
- Plugins/themes closed to downloads or sales at submission — unless closure was caused by the vulnerability you found and responsibly disclosed, with adequate proof you found/reported it.
- Any web service/app/endpoint associated with a plugin/theme that is not run locally (e.g. a vendor's own API) — including bugs exploitable via the plugin but patchable on an external server.
- Plugins/themes not downloadable from WordPress.org with <1,000 estimated installs/sales.
- Developers may not report vulnerabilities in their own software.

## 2.3 Vulnerabilities considered in-scope — Wordfence (§2c)

Not applicable 15 Dec – 15 Jan (see seasonal note at the top).
All issues with considerable impact to confidentiality, integrity, or availability, provided they don't require high privilege (CVSS PR:H). Commonly accepted examples:
- Stored Cross-Site Scripting
- Arbitrary Content Deletion
- SQL Injection
- Arbitrary File Upload
- Arbitrary File Download/Read
- Arbitrary File Deletion
- Local File Inclusion / Remote File Inclusion
- Directory Traversal
- Privilege Escalation to Admin
- Privilege Escalation to Non-Admin
- Authentication Bypass to Admin
- Authentication Bypass to Non-Admin
- Remote Code Execution / Code Injection
- Sensitive Information Disclosure
- PHP Object Injection with a usable gadget in the software (or required pieces of software)
- Intentional Backdoors Added by Developers that are Accessible by Threat Actors

Critical/high severity in Wordfence's eyes is not CVSS alone — it's CVSS + mass-exploitation threat factor, requires ≥50,000 installs, and assumes no prerequisites (settings/user interaction). Critical examples: unauthenticated arbitrary file deletion/read/upload-to-RCE, RCE, privilege escalation, SQLi, stored XSS, missing authorization to critical data alteration/read, auth bypass to admin. High examples: the same as Subscriber/Customer-authenticated.

## 2.4 Vulnerabilities out of scope — Wordfence (§2d)

Minimal-impact or unlikely-to-be-exploited issues are rejected (no CVE, no bounty). Explicitly out:
- Anything on the 'Common False Positive Reports' list (§2.5).
- Business-logic flaws whose impact is primarily business-related: payment bypass, pricing manipulation, discount/coupon abuse, order-workflow abuse, other revenue/transaction logic flaws without direct security impact.
- Bugs depending on an external service/provider/payload, or demonstrable only with a mock harness — e.g. XSS relying on an external feed (RSS/reviews), or requiring a third-party account.
- Temp/one-time scripts not part of the normal installed codebase (migration, backup, install, restore routines expected to be deleted after use — e.g. Duplicator's installer.php).
- All DoS vulnerabilities.
- Limited File Uploads.
- Reflected Cross-Site Scripting.
- Arbitrary Shortcode Execution.
- Cross-Site Request Forgery.
- Missing Authorization.
- Insecure Direct Object Reference.
- Basic Information Exposure.
- PHP Object Injection without a gadget.
- Software containing vulnerable packages/dependencies not verifiably exploitable in that plugin/theme.
- Anything requiring PR:H — Administrator, Editor, Shop Manager, or any role with unfiltered_html.
- Anything requiring mid-level authentication — Contributor, Author, or any role an admin must grant (not a common default registration role).
- Open Redirect.
- Server-Side Request Forgery.
- Race-condition-dependent bugs not easily replicable in a common configuration.
- Cache Poisoning without considerable, demonstrable security impact.
- SSRF via DNS Rebinding where wp_safe_remote_* / wp_http_validate_url() is in use.
- API Key Updates / Overwrites / Reads.
- Bugs requiring an admin to grant a lower-priv user access they don't have by default (capability, role, or enabling a setting) — however limited the grant, and even if the bug then exceeds the granted access.
- Bugs requiring excessive brute force (case-by-case only if likelihood of success is relatively high).
- Private / Hidden / Draft / Pending / Password-Protected Post Access.

## 2.5 Wordfence 'Common False Positive Reports' (automatically out of scope)

Non-exhaustive; routinely rejected:
- Low-impact/theoretical: theoretical vulnerabilities; username enumeration; missing HTTP security headers; clickjacking; full path disclosure; coupon code exposure; wishlist updates; Google Maps API key access; endpoints without brute-force/rate-limit protection (rate limiting is a server-side control); any vulnerability with CVSS 3.1 < 4.0 that can't be leveraged to higher impact.
- Injection/client-side (non-exploitable/low impact): CSV injection; CSS injection; HTML injection; self-XSS (payload not stored, rendered only on the initial action); reflected XSS via headers; XSS via SVG uploads; file uploads containing embedded client-side scripts/macros (XSS in PDFs); malicious content in safe file types (PHP in a .jpg); double-extension uploads (.php.png); safe-filetype uploads where upload is intentional.
- Auth/access control (expected/intentional behaviour): IP spoofing; CAPTCHA bypasses; CORS issues; tabnabbing; TOCTOU; dismissing notices via CSRF/missing authorization; CSRF on unauthenticated forms with no sensitive actions or on read-only actions; missing authorization where a valid nonce protects the action and isn't exposed to lower-priv users; adequately secure access keys/tokens; arbitrary shortcode execution by Contributor+; high-level (Admin/Editor/Shop Manager) XSS requiring unfiltered_html; intentional admin-only functionality (PHP snippet plugins, tracking/script insertion); intentional functionality with appropriately limited scope (e.g. featured image on a post the plugin deliberately enables); user-registration bypass where registration is intentionally enabled or leads to no privilege escalation; unlimited voting/liking/counting; 2FA bypasses; missing authorization without consequential C/I/A impact.
- Environment/configuration: bugs only exploitable on EOL software (PHP/MySQL/Apache/Nginx/OpenSSL…); SQLi requiring wp_magic_quotes disabled; bugs requiring local server access or unsafe PHP config (e.g. allow_url_fopen); plaintext secrets not exploitable via another bug; uploaded files in publicly accessible directories where exposure doesn't compromise the site; vulnerable dependencies not verifiably exploitable in the plugin/theme; info exposed under WP_DEBUG; bugs dependent on admin misconfiguration/insecure settings or environment.
- Browser requirements: bugs affecting only outdated browsers (two stable versions behind latest).

## 2.6 Wordfence researcher conduct / submission consequences

- Reports missing complete validation details may be rejected/returned.
- After the first 5 false-positive reports: >5 false-positive/low-quality (e.g. raw scanner output) or out-of-scope reports in 7 days → submission restricted 14 days. After the first 10: >10 in 14 days → restricted 30 days (discretionary).
- Out-of-scope submissions are no longer accepted for CVE assignment.
- Exploitability by unauthenticated/low-level (Subscriber/Customer) attackers is the core gate; submitting many high-privilege-only bugs may get you banned/blocked.

---

# Part 3 — Head-to-head quick comparison

- WP core in scope? Patchstack: Yes (assessed like mVDP; coordinate, Automattic bugs via HackerOne). Wordfence: No (CVE only, no bounty).
- Min installs (general): Patchstack: 100 (100–999 needs CVSS ≥8.5; <1,000 earns no XP outside mVDP). Wordfence: by class/tier — High Threat ≥25, Common & Dangerous (Stored XSS, SQLi) ≥500, everything else ≥50,000 Standard / ≥10,000 Resourceful / ≥500 1337.
- Premium/non-WordPress.org: Patchstack OK if publicly distributed somewhere recognised; attach original archive. Wordfence OK if locally runnable; <1,000 installs must be on WordPress.org; 25–999 High Threat must be on WordPress.org.
- Attacker level: Patchstack unauthenticated, Subscriber, Customer only (custom roles only if ≤Subscriber-equivalent). Wordfence unauthenticated or low-level (Subscriber/Customer); PR:H and Contributor/Author explicitly out.
- Reflected XSS: Patchstack in scope (must run on page open, no interaction). Wordfence out of scope.
- CSRF: Patchstack in scope only if it lands a listed write action (file up/down, priv-esc, RCE, significant settings change). Wordfence out of scope.
- IDOR / broken access control: Patchstack in scope only with significant impact (not PII-only). Wordfence out of scope as named classes.
- SSRF: Patchstack blind SSRF in scope only with concrete demonstrated impact. Wordfence out of scope.
- DoS: Patchstack only if it crashes/defaces the whole site, any environment, no volume dependence. Wordfence: all DoS out.
- Shortcode execution: Patchstack in scope if unauth/Subscriber/Customer. Wordfence out.
- Race conditions: Patchstack most out (< CVSS 7.1). Wordfence out unless easily replicable in common config.
- Open redirect: both out.
- JS/npm: Patchstack yes — listed packages + supply-chain ≥100k weekly downloads (§3.10–3.15). Wordfence no (WordPress plugins/themes only).
- mVDP / tier relaxations: Patchstack mVDP: any installs, Contributor bugs, unlisted types, realistic AC:H. Wordfence researcher tiers lower thresholds (1337: ≥500).
- Own-program vendors: Patchstack check mVDP/VDP enrolment. Wordfence out: WordPress, Automattic, Facebook, Google, SiteGround, Yoast + any vendor with its own program.
- Stale software: Patchstack must be updated within 3 years; latest stable version + latest WP core. Wordfence EOL-software-only and admin-misconfig-dependent bugs out.

# Sources (official pages, accessed 31 Dec 2026)

- Patchstack Bug Bounty Guidelines and Rules (2026 edition): https://patchstack.com/articles/bug-bounty-guidelines-rules/
- Patchstack Bug Bounty program page: https://patchstack.com/bug-bounty/
- Wordfence Bug Bounty Program — Terms and Conditions: https://www.wordfence.com/bug-bounty-program-terms/
- Wordfence Bug Bounty Program page: https://www.wordfence.com/threat-intel/bug-bounty-program/
- Wordfence submission form (seasonal slow-down notice): https://www.wordfence.com/threat-intel/vulnerabilities/submit/