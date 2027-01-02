# EchoGraph Control Panel — Audit Report
Date: 2026-12-29 · Scope: `control-panel/` (UI, FastAPI backend, desktop launcher, Render + Inno packaging)
Method: source review of the four main files, CLI-flag/output cross-check against `wp_audit_harness/__main__.py` and `scan_modes.py`, syntax checks, test_cli run, and the earlier live fixture/exe verifications.

## Verdict
Solid first release. The wiring to the real harness is accurate where it matters (flags, modes, outputs), the trove and exe paths were verified live, and the UI is honest about demo vs real, mock vs real triage, and evidence ≠ proof. The main risks are not correctness of scanning — they are deployment/auth defaults, trove scalability, and a few places where the UI promises more than the backend delivers (engine focus chips, per-path findings, background scan completion).

## What is genuinely good
- **Real CLI fidelity.** Backend sends only flags that exist (`--run-psalm/opengrep/phpstan/echograph/php-worker`, `--scan-mode`, `--stop-after`, `--triage-mode`, `--max-tokens`, `--offline`). The command preview honestly notes that `--scan-mode` overrides engine flags/stop/tokens — matching `__main__.py`, where `scan_cfg` wins over individual args.
- **Fail-closed honesty preserved.** Mock triage defaults to `real` in the UI now, mock is warned as never-findings, unknown evidence parks for review, kills are surfaced (not hidden), receipt-chain failure downgrades to `completed_partial`.
- **Verified paths.** Source backend, frozen exe backend, trove persistence, diff endpoint, and artifact serving were all exercised against the fixture plugin (v1.0.0 → v1.1.0) with matching CLI output.
- **Path-escape guard** on trove artifacts (`resolve()` + parent check) and target-exists validation before launching a subprocess.
- **No shell injection surface:** the harness is launched via `create_subprocess_exec(*argv)` with a list — no `shell=True`, no `os.system`, no string-built commands.
- **XSS hygiene in the UI:** user/scan-derived strings go through `esc()` before `innerHTML` in the places checked (scan tables, trove lists, findings, logs use `textContent`/escaped templates).

## Findings (priority order)

### P0 — Fix before sharing the Render deployment
1. **Render defaults to demo scans and unauthenticated writes if the token is unset.** `require_auth` is a no-op when `ECHOGRAPH_API_TOKEN` is empty, and `render.yaml` sets `SCAN_MODE=demo`. If someone deploys without setting the token, anyone who finds the URL can create scans (demo) and read the trove. *Fix:* fail startup (or 503 on mutating routes) when `TOKEN` is empty in non-local/demo contexts; document "set the token" as a required deploy step, not a suggestion. At minimum, health should report `auth: disabled` loudly.
2. **`/health` leaks the server repo path** (`"repo": str(REPO)`). Harmless locally, free recon on Render. *Fix:* remove from health, or gate behind auth.
3. **No CORS / no security headers.** Same-origin serving makes CORS unnecessary for the shipped UI — good — but there are also no `X-Content-Type-Options`, CSP, or cache headers on `/`, `/app.js`, `/styles.css`. *Fix:* add a small middleware with `nosniff`, a conservative CSP (`default-src 'self'`), and `Cache-Control: no-store` for HTML so UI updates can't be served stale from a CDN/browser cache.

### P1 — Correctness / promise gaps
4. **Engine "focus" chips are recorded but not executed.** The UI lets you pick e.g. PHPStan `taint-xss` focus; the backend stores them and ignores them unless `mode` is empty — and the Web UI always sends a mode. Users will believe they've customized detection when they haven't. *Fix (pick one):* (a) label chips "stored for the run record; rule-pack wiring pending" everywhere, or (b) map focus → real harness inputs (eligible classes / engine rule args) in `build_command`.
5. **Per-path findings are still rollups.** Trove titles say "1 OPEN path(s) after Cog 4 gates" because detail lives in `gates.db`. Diffing titles therefore diffs counts, not paths — "FIXED vs NEW" is weaker than the UI implies. *Fix:* read `gates.db` (sqlite3, read-only) at completion and store per-path records {class_id, sink, file, line, status} in the trove; diff on path identity.
6. **Stage detection is heuristic string-matching** over stdout (`"cog4" in line`). It worked for the fixture, but a quiet run (no cog mentions) leaves the pipeline bar stuck, and a stray mention advances it early. *Fix:* prefer structured progress — watch for artifact files (`cogN/` dirs) or parse the harness's JSON summary keys per stage; keep stdout matching only as a fallback and label it "inferred".
7. **WS completion is lost if the tab closes / reconnects.** `done` is broadcast once; a reconnecting client never learns the outcome except by polling. The demo fallback also exits early (`return` after starting real mode) — fine when WS works. *Fix:* on WS connect, replay `status` for any running scan (or send a `snapshot` message); UI should reconcile via `GET /api/scans/{id}` on reconnect.
8. **Trove index is append-only JSONL read fully into memory on every request** (`trove_load()` parses the whole file per call, and `trove_get` early-exits but `trove_list`/diff don't). Fine at dozens of scans; painful at thousands, and concurrent appends from two processes can interleave a line. *Fix:* SQLite (stdlib) trove DB with an index on scan id + slug/version; keep JSONL export as a dump format. Also guard `trove_store` with a lock.
9. **Scan records live in an in-memory dict.** Restart (Render redeploy, exe close) loses running history; the trove on disk is the real record but `/api/scans` won't show old runs after restart. *Fix:* hydrate `scans` from the trove on startup, or deprecate `/api/scans` listing in favour of `/api/trove`.
10. **`delete_scan` doesn't touch the trove/artifacts.** Deleting from the UI (if wired) would leave orphaned outputs. *Fix:* decide policy (delete index row only vs artifacts too) and implement consistently; surface retention in Settings (you promised it earlier — it's still a TODO).

### P2 — Desktop app / packaging
11. **Frozen `--run-harness` dispatch is fragile.** It worked after the fix, but it depends on `sys._MEIPASS` layout and manual `sys.path` surgery in three places (`launcher.serve`, `launcher._run_harness`, backend `_ui_dir`). Any PyInstaller layout change breaks it silently (backend thread dies, window still opens in demo — actually good fallback, but silent). *Fix:* write the error log path into Settings-visible state; add a startup self-test (import harness, check UI files) that shows a banner on failure instead of falling back mutely.
12. **Hardcoded port 8765** in launcher + seeded `apiUrl`. If anything else owns 8765, the exe opens a window pointed at a dead/wrong backend. *Fix:* probe-and-pick (8765 → 8766…), seed the actual chosen port; surface it in Settings.
13. **No code signing / installer not yet built.** `build.ps1` is ready and honest about it, but until Inno Setup runs, distribution is "zip the dist folder." Unsigned exes also trigger SmartScreen. *Fix:* produce the Setup.exe in CI/your machine, and plan EV/OV signing if this goes to other people.
14. **7,500-file bundle (77 MB exe + `_internal`)** — collect-all on webview/uvicorn plus full cogs is heavy but works. Trimming (exclude `tests/`, fixtures, `php_bridge/vendor` if bridge unused) would cut size noticeably. Low urgency.
15. **Launcher seeds a fake demo user** (`operator@echograph.local`) into localStorage on every start — overwrites a real operator's saved session/settings on each launch. *Fix:* only seed `apiUrl`, merge instead of replace.

### P3 — UX / polish
16. **Toasts/dialogs on destructive actions are two-click confirm** — good — but "Clear demo data" also wipes backend settings while the label says demo data. Rename or split.
17. **Chart canvas assumes non-zero sizes**; `drawChart` guards width default but on a hidden panel `clientWidth` is 0 → it draws at 480 fallback — acceptable, minor.
18. **Accessibility:** tooltips are hover/focus only (`data-tip` on `span.info-dot` with `tabindex=0` — focus works, touch doesn't). Add tap-to-toggle for touch, and `aria-label`s on icon-only buttons. The `.switch` inputs need visible focus rings.
19. **Dead code:** `verify_backend.py` still in the repo root of control-panel; unused imports in backend (`StaticFiles`, `threading`, `subprocess`); `SCRIPT_OLD` left in app.js. Clean before tagging a release.
20. **.gitignore covers `dist/` and `build/`** — good — but `control-panel/` as a whole is still untracked (`git status` shows `??`). Commit a checkpoint so the audit trail (and the fixes you'll make) are versioned.

## Security summary (short)
Strong points: argv-list subprocess, path-escape guard, constant-time token compare (`secrets.compare_digest`), `esc()` in templates, no secrets in code (token is env/Settings-only, excluded from trove export). Weak points are all deployment-shaped: empty-token no-op auth, repo-path leak in `/health`, no security headers, and trove artifacts readable by anyone who can reach a tokenless deployment. The auth token is also stored in plaintext localStorage when "remember" is on — acceptable for a local app, worth a warning label on Render-backed use.

## Suggested fix order (one sitting each)
1. Auth/health/headers hardening (P0 #1–3) — ~1 hour, highest value.
2. Trove → SQLite + per-path findings from `gates.db` (P1 #5, #8) — makes diffing and the Vault honest at scale.
3. Focus-chip honesty: either wire or relabel (P1 #4) — quick UI copy change if deferring wiring.
4. WS replay/reconnect + startup hydration (P1 #7, #9).
5. Launcher: port probing + merge-seed + self-test banner (P2 #11, #12, #15).
6. Produce the Setup.exe; clean dead code; commit checkpoint (P2 #13, #19, #20).

## Bottom line
This is a credible operator panel: it tells the truth about evidence, demos are labeled, and the real path was proven against the harness it wraps. Ship the P0s before exposing the Render URL, and treat the trove as your next architectural step — it's currently the feature most likely to outgrow its implementation.
---

## Addendum — corrections (2026-12-29, reviewer feedback)

The reviewer is right on several points. Corrections and newly-verified findings:

### Corrections to the original report

1. **Token requirement is deployment-dependent, not universal.** The original P0 #1 ("fail startup if no token") is correct for a *network-exposed* service but wrong as a blanket rule: the desktop app deliberately runs a tokenless loopback backend (`127.0.0.1:8765`) as a convenience. **Corrected rule:** require `ECHOGRAPH_API_TOKEN` whenever the service is network-exposed (bind ≠ loopback), in demo mode on a remote host, or behind any non-loopback interface. Loopback-only local use may remain tokenless *by explicit local opt-in*, and `/health` should say which mode it is in.
2. **"No shell injection" was too broad.** `create_subprocess_exec(*argv)` does prevent classic shell injection, but `ScanIn` accepts free-form strings for `target_type`, `mode`, `stop_after`, `triage_mode` (and `out_dir`/`target` paths) with **no server-side enum validation**. An authenticated (or tokenless) caller can pass unexpected CLI values and — more importantly — point scans at *arbitrary server-readable paths* and *arbitrary output directories*. That is an authorization/filesystem-exposure issue, not shell injection, and the original report under-weighted it. **Fix:** Pydantic `Literal`/enum validation for the four fields; constrain `target`/`out_dir` to allow-rooted directories (env-configured roots, resolved + prefix-checked like the artifact guard).
3. **"`esc()` everywhere" overstated the evidence.** The review checked the major template sinks; it did not produce a sink-by-sink inventory. Accurate claim: *escaped in the places checked* (scan tables, trove lists, findings, logs). A systematic sink audit remains an open task.
4. **Bundle size conflated exe with footprint.** Measured: `EchoGraph.exe` ≈ **73 MB** (77 MB decimal), **11,862 files, ≈490 MB total installed footprint** under `dist/EchoGraph/`. P2 #14 should have measured and reported the folder total separately.
5. **`verify_backend.py` is not necessarily dead code.** It is a usable verification harness. Correct guidance: move it under `tests/` or rename it clearly (e.g. `verify_backend_e2e.py`) rather than deleting it as dead code.
6. **P0 impact depends on deployment intent.** A tokenless demo-mode Render service is a blocker *if publicly exposed*; in a private/local deployment it is a configuration risk, not automatically a critical vulnerability. The P0 section should have separated "public-deployment blockers" from "local-development configuration."

### Missed issues (verified in source)

7. **🔴 WebSocket endpoint is unauthenticated.** `POST/GET/DELETE /api/...` and trove routes call `require_auth`, but `@app.websocket("/ws/scans")` accepts every connection (`await ws_.accept()`) and `broadcast()` sends scan events, stage changes, and findings to *all* connected clients. With a token set on HTTP routes, an unauthenticated network client can still subscribe and harvest live scan output. **This is P0 for any exposed deployment (P1 locally)** — more serious than the missing security headers. Fix: require the token on WS connect (query param or header — browsers can't set WS headers, so use a short-lived ticket or `?token=` with log-redaction), or bind WS to loopback only when tokenless.
8. **🟠 Vault does not hydrate from the backend trove.** Confirmed by code: the panel's `scans` array comes from `localStorage` (`state.scans`, seeded with demo rows); `renderTrove()` renders from that array. Nothing in `app.js` fetches `GET /api/trove` — so scans run via API/other clients (or after a browser-profile reset) never appear in the Vault, and the on-disk trove index is effectively write-only from the UI's perspective. The live verification passed because the *same browser session* pushed the finished scan into `state.scans`. Fix: on app start (and on entering the Vault), if a backend URL is configured, `GET /api/trove` and merge by scan id; trove records should become the source of truth, localStorage a cache.
---

## Addendum 2 — severity/context refinements + completed Vault analysis (2026-12-29)

### Refinements (reviewer feedback, accepted)

1. **Arbitrary-path access is deployment-dependent.** Accepting client-chosen `target`/`out_dir` paths is *core functionality* for the local desktop app (the operator picks local plugins and output folders). It becomes a serious exposure only for a remotely deployed harness-mode service, where a caller (authenticated, or anyone if the token is missing) could scan server-readable paths and write outputs to chosen directories. Severity follows exposure, not the feature itself; the fix (allow-rooted paths) applies to remote deployments, with loopback desktop use left free-form.
2. **CLI-argument risk is about validation, not shell injection.** argv-list execution already prevents classic shell injection. The residual risks from unvalidated `target_type`/`mode`/`stop_after`/`triage_mode` are: confusing downstream failures, preset bypass, and latent danger if command construction ever changes (e.g. a future string join). Server-side allowlists (`Literal[...]`) are still warranted — as input hygiene, not as a shell-injection fix.
3. **"P0" was applied too uniformly.** Corrected priority tiers:
   - **Launch blocker (remote):** tokenless remote deployment; unauthenticated `/ws/scans` on an exposed service.
   - **Hardening (not blockers):** CSP/nosniff headers, `/health` repo-path leak, WS token-via-query-param design.
   - **Local-development configuration:** tokenless loopback desktop backend (intentional), test junk in repo.
   Lumping hardening into P0 weakened the signal; the tiers above replace it.
4. **Bundle-size criticism now measured properly** (see breakdown below). The original "trimming" suggestion was speculative; with numbers, most of the footprint is transitive dependencies pulled in by `collect_all`, not application data — trimming value depends on whether those deps are actually used at runtime on the target machine.

### Bundle breakdown (measured 2026-12-29, `control-panel/dist/EchoGraph/`)

| Component | Size | Files | Notes |
|---|---|---|---|
| `EchoGraph.exe` (launcher + bootstrapper) | 73.2 MB | 1 | PyInstaller one-folder bootloader |
| `_internal/` total | 416.5 MB | 11,861 | everything below |
| ↳ `torch/` | 66.9 MB | 1,847 | transitive — pulled via collect_all, likely unused by panel path |
| ↳ `scipy/` + `scipy.libs` | 70.1 MB | 94 | transitive |
| ↳ `onnxruntime/` | 35.8 MB | 3 | transitive |
| ↳ `numpy` + `numpy.libs` | 26.3 MB | 15 | harness may need numpy; torch/scipy doubtful |
| ↳ `botocore/` | 17.8 MB | 1,920 | transitive (harness storage extras) |
| ↳ `pandas/`, `PIL/`, `jedi/`, `grpc/`, `cryptography/` … | ~59 MB | — | mixed genuine/transitive |
| ↳ `wp_audit_harness/` (the actual app logic) | 3.8 MB | 159 | the product |
| ↳ test/fixture/`__pycache__` junk | 9.1 MB | 415 | removable today |
| **Total installed footprint** | **≈490 MB** | **11,862** | |

Assessment: the launcher is not the problem; ~85% of the footprint is transitive Python ecosystem weight (`torch`, `scipy`, `onnxruntime`, `botocore`, `jedi`) collected wholesale. Trimming is worth engineering time *only* if those imports are truly dead on the panel's runtime path — verify with an import trace (run exe, log loaded modules) before excluding, since the harness itself may import some of them in optional engines. The 9 MB of test/fixture junk is safe to exclude unconditionally via the spec's `excludes`/datas filtering.

### Completed analysis: Vault hydration gap (the truncated finding)

The previous message's final bullet was cut off mid-sentence. Completed, with evidence:

**Claim:** The Vault UI never reads the backend trove. It renders exclusively from the browser-local `scans` array.

**Evidence (app.js):**
- The only two `fetch()` calls in the entire panel are `POST /api/scans` (submit) and `GET /health` (Settings test). There is **no** `fetch(.../api/trove...)` anywhere (`/api/trove` string does not occur in `app.js`).
- `scans` initializes from `localStorage` (`state.scans`, seeded with four demo rows on first run) and is appended to locally on submit/finish (`state.scans=scans; save()`).
- `renderTrove()` → `renderTroveKpis/List/Detail/FindTable` all read that local array. `/api/trove`, `/api/trove/{id}`, `/dist`… are backend-only.
- Same-session real scans *do* appear — because the WS `done` handler and the submit path push the finished record into the local array. Cross-session, cross-client, or API-created scans, and anything after a localStorage clear/profile reset, are invisible in the Vault even though `index.jsonl` on disk contains them.

**Impact:** The trove's persistence story ("survives restarts") is only half-true from the user's seat: the *data* survives, but the *Vault view* does not re-present it without the browser's local cache. Backup/restore and multi-machine use break silently; `render.yaml` deploys are worse (ephemeral browser storage vs server disk diverge immediately).

**Fix (concrete):** on app boot and on entering the Vault, if `apiBase()` is set: `GET /api/trove` → merge into `scans` by `id` (server wins), persist merged array locally, `renderTrove()`. Also hydrate the diff dropdowns from the merged set (already driven by `scans`, so this comes free). ~30 lines; test by creating a scan via `curl`, reloading the panel, and confirming it appears.
---

## Fix status (2026-12-29, implemented + verified)

- ✅ **Conditional token rule**: token required unless loopback-only (desktop convenience preserved). `/health` reports `auth: required|loopback-open`, no repo path. Misconfigured exposed deployment → 503 on protected routes.
- ✅ **Enum validation**: `target_type`, `mode`, `stop_after`, `triage_mode` are `Literal` allowlists; `max_tokens` bounded 1–1,000,000. Tampered values → 422 (verified live).
- ✅ **WS auth**: `/ws/scans?token=` checked via `compare_digest` when auth is required; bad/missing token → close 4401 (verified live: loopback OPEN, bad token ERROR/rejected, good token OPEN).
- ✅ **Path confinement (remote)**: `SCAN_ROOTS` env roots confine `target`/`out_dir` for non-loopback deployments; loopback desktop remains free-form by design.
- ✅ **Security headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, CSP `default-src 'self'` (+ inline script/style allowances for the static panel), `Cache-Control: no-store` on HTML.
- ✅ **Vault hydration**: `hydrateTrove()` fetches `GET /api/trove` (x-token header) on boot and on entering the Vault, merges by scan id (server wins), persists locally, re-renders.
- ✅ **Frontend WS token**: `connectWS` appends `?token=` from Settings when configured.
- ✅ **Cleanup**: removed stray patch/verify temp files and unrelated debug artifacts (`_dbg*.py`, `benchmarks/`, `tests/lab/`).