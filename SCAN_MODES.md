# Customizable Scan Modes

The `wp-audit-harness` now supports **customizable scan modes** — presets that
override engine selection, eligible vulnerability classes, Cog 3 hook types,
token budget, and context lines for different audit use cases.

> **Source of truth:** The mode table is generated from code by
> `scripts/generate_docs.py` into `docs/generated/scan_modes.md`.
> Run `python scripts/generate_docs.py` after changing `wp_audit_harness/scan_modes.py`,
> and `tests/test_docs_drift.py` will fail on drift.

## Available Scan Modes

| Mode | Stops After | Engines | Best For |
|------|-------------|---------|----------|
| `full` | cog6 | builtin + CPG + PHP worker + EchoGraph + Psalm + Opengrep + PHPStan | Thorough audits, all classes |
| `quick` | cog4 | builtin only | Rapid screening of high-impact classes |
| `decjan` | cog6 | builtin + CPG + PHP worker + Opengrep | Wordfence Dec 15–Jan 15 high-threat window |
| `rest-api` | cog5 | builtin + CPG + PHP worker + Opengrep | REST API endpoints (`register_rest_route`) |
| `ajax` | cog5 | builtin + CPG + PHP worker + Opengrep | AJAX handlers (`wp_ajax_*`, `admin_post_*`) |
| `shortcode` | cog5 | builtin + CPG + PHP worker + Opengrep | Shortcode handlers (`add_shortcode`) |
| `file-ops` | cog5 | builtin + CPG + PHP worker + Psalm + Opengrep | File upload/read/delete, LFI, path traversal |
| `database` | cog5 | builtin + CPG + PHP worker + Psalm + PHPStan + Opengrep | `$wpdb` queries, SQL injection |
| `auth` | cog5 | builtin + CPG + PHP worker + Opengrep | Auth bypass, privilege escalation |
| `xss` | cog5 | builtin + CPG + PHP worker + Psalm + Opengrep | Cross-site scripting |
| `deserialization` | cog5 | builtin + CPG + PHP worker + Psalm + PHPStan + Opengrep | `unserialize`, object injection, RCE |

## CLI Usage

### List all modes with descriptions

```powershell
python -m wp_audit_harness --list-scan-modes
```

### Full scan (default)

```powershell
python -m wp_audit_harness --plugin-dir "C:\path\to\plugin" --out-dir ".\out" --offline --scan-mode full
```

### Quick scan (cogs 1-4 only, high-impact classes)

```powershell
python -m wp_audit_harness --plugin-dir "C:\path\to\plugin" --out-dir ".\out" --offline --scan-mode quick
```

### Dec-Jan Wordfence high-threat window scope

```powershell
python -m wp_audit_harness --plugin-dir "C:\path\to\plugin" --out-dir ".\out" --offline --scan-mode decjan
```

### Component-targeted scans

```powershell
# REST API only
python -m wp_audit_harness --plugin-dir "C:\path\to\plugin" --out-dir ".\out" --offline --scan-mode rest-api

# AJAX handlers only
python -m wp_audit_harness --plugin-dir "C:\path\to\plugin" --out-dir ".\out" --offline --scan-mode ajax

# Shortcode handlers only
python -m wp_audit_harness --plugin-dir "C:\path\to\plugin" --out-dir ".\out" --offline --scan-mode shortcode

# File operations (upload/read/delete, LFI, traversal)
python -m wp_audit_harness --plugin-dir "C:\path\to\plugin" --out-dir ".\out" --offline --scan-mode file-ops

# Database layer ($wpdb, SQLi)
python -m wp_audit_harness --plugin-dir "C:\path\to\plugin" --out-dir ".\out" --offline --scan-mode database

# Auth (bypass, priv esc, missing auth)
python -m wp_audit_harness --plugin-dir "C:\path\to\plugin" --out-dir ".\out" --offline --scan-mode auth

# XSS (stored/reflected/dom)
python -m wp_audit_harness --plugin-dir "C:\path\to\plugin" --out-dir ".\out" --offline --scan-mode xss

# Deserialization (unserialize, object injection)
python -m wp_audit_harness --plugin-dir "C:\path\to\plugin" --out-dir ".\out" --offline --scan-mode deserialization
```

### Override stop stage independently

```powershell
python -m wp_audit_harness --plugin-dir "C:\path\to\plugin" --out-dir ".\out" --offline --scan-mode full --stop-after cog4
```

### From a ZIP archive

```powershell
python -m wp_audit_harness --plugin-zip "C:\path\to\plugin.zip" --out-dir ".\out" --offline --scan-mode quick
```

## MCP Server Usage

The `run_audit` MCP tool also accepts a `scan_mode` parameter:

```json
{
  "plugin_dir": "C:/path/to/plugin",
  "out_dir": "C:/path/to/out",
  "scan_mode": "file-ops",
  "triage_mode": "real"
}
```

## What Each Mode Changes

| Setting | full | quick | decjan | rest-api | ajax | shortcode | file-ops | database | auth | xss | deserialization |
|---------|------|-------|--------|----------|------|-----------|----------|----------|------|-----|-----------------|
| stop_after | cog6 | cog4 | cog6 | cog5 | cog5 | cog5 | cog5 | cog5 | cog5 | cog5 | cog5 |
| Psalm | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | ✅ | ❌ | ✅ | ✅ |
| Opengrep | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| PHPStan | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ | ❌ | ✅ |
| PHP worker | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Builtin | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| CPG | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| EchoGraph | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Dec-Jan mode | ❌ | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Max tokens | 100k | 5k | 50k | 30k | 30k | 20k | 40k | 40k | 30k | 30k | 50k |
| Context lines | 20 | 8 | 16 | 16 | 16 | 12 | 16 | 16 | 14 | 14 | 20 |

## Component Class Coverage

Each component scan targets specific vulnerability classes:

- **rest-api**: broken_access_control, auth_bypass, missing_auth, ssrf, sqli, xss, stored_xss, reflected_xss
- **ajax**: broken_access_control, auth_bypass, missing_auth, csrf, sqli, xss, stored_xss, file_upload, file_delete, arbitrary_options_update, priv_esc
- **shortcode**: xss, stored_xss, reflected_xss, dom_xss, broken_access_control, missing_auth
- **file-ops**: arbitrary_file_upload, arbitrary_file_read, arbitrary_file_deletion, lfi, path_traversal, rce, command_injection
- **database**: sqli, sql_injection, broken_access_control, auth_bypass
- **auth**: auth_bypass, priv_esc, privilege_escalation, missing_auth, broken_access_control, auth_session
- **xss**: xss, stored_xss, reflected_xss, dom_xss, broken_access_control, missing_auth
- **deserialization**: unserialize, object_injection, php_object_injection, rce, command_injection

## Notes

- **Dec-Jan mode** enables Cog 4 G0 scope gate (fail-closed): only the seven Wordfence Standard high-threat classes are accepted; all other classes are auto-killed.
- **Quick mode** stops at Cog 4 (kill gates) — no Cog 5 triage or Cog 6 packet export.
- **EchoGraph** runs by default in `full` mode and can be enabled in any mode with `--run-echograph`. Its candidates go through the same Cog 4 gates and are written to `cog4/echograph_candidates.jsonl` plus `cog4/echograph_summary.json`. Within EchoGraph, repeated entrypoints to one sink are collapsed; across engines, the same sink site is kept once as an `OPEN` primary with the other engines listed as `MERGED` corroboration (see `merged_duplicate_paths` / `merged_duplicates` in the Cog 4 stage summary).
- Individual flags (`--run-psalm`, `--run-opengrep`, `--run-phpstan`, `--run-php-worker`, `--run-echograph`) still override scan mode settings when provided explicitly.
- The PHP worker timeout is recorded as `completed_partial` with the raw `incomplete` status preserved in `coverage_details`; a hard worker failure remains incomplete.
- All modes respect `--offline` (default) — no live-site probing, no exploit generation, no auto-submission.
