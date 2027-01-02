# S10 — Control-panel truthfulness

## Goal
The dashboard never overstates: degraded state carried through, demo and real scans separated in the trove (demo never seeded as history), the fake login removed or labelled a shell, engine focus chips mapped to real harness inputs or removed, and the trove indexed instead of full-parsed per request.

## Current state (verified; app.py 375 lines, app.js 703)
- Partially landed in tree (uncommitted +116-line app.py diff): ScanIn carries bridge flags + policy overrides (app.py:122-129) and build_command forwards them (:165-182) — matrix #3 closed for the dashboard. run_harness copies degraded (bool) into summary (:219) and receipt summary (:225-226). Still dropped: degraded_reasons (not in :219 tuple, not in :225 dict, not in trove allowlist :54). Per-path findings are rollups (':236 Per-path detail lives in gates.db').
- Demo = silent stand-in (matrix #9): SCAN_MODE defaults demo on Render (app.py:20; render.yaml). run_demo (:270-277) completes with run_receipt_summary={demo: True} — good — but calls trove_store(scan) identically to real runs (:259 vs :277), and the trove record mode field is the scan mode (full/quick/...), not demo-vs-harness. Demo scans are indistinguishable history downstream.
- Fake login: index.html:14-27 authView — prefilled operator@echograph.local / demo-password, 'Use demo session' link, and an honest note (:27) that demo auth is localStorage while real auth is the backend bearer token (ECHOGRAPH_API_TOKEN, app.py:18,95-106 — real compare_digest check, loopback-open when unset+local). The form looks like credential auth; the note is small print.
- Focus chips are theatre: app.js:101-131 ENGINES define focus lists (phpstan taint-xss, echograph nopriv AJAX, ...); chips toggle in UI (:166-193), sent as EngineIn.focus (app.js:338), stored in backend (:111) — and ignored: build_command only maps engine on/off -> ENGINE_FLAGS (:159-161) when mode is empty, and the UI always sends a mode. AUDIT.md P1#4 already flagged this; nothing changed.
- Trove full-parse per request: trove_load() (:63-75) re-reads + JSON-parses the entire index.jsonl on every call; endpoints /api/trove, /{sid}, /{sid}/diff, /{sid}/artifacts (:335-383) each call it (diff/get do linear scans). O(n) parse per request, forever.
- AUDIT.md (in tree, updated) verdict concurs: 'Solid first release... risks are deployment/auth defaults, trove scalability, UI promises more than backend delivers.'

## Plan
1. Carry degraded fully (with S2 step 2): degraded_reasons + degraded_label into summary (:219), run_receipt_summary (:225), and trove allowlist (:54). UI: degraded banner on scan card when true.
2. Demo is not history: add source: demo|harness to scan + trove record; trove_store writes demo scans to index.demo.jsonl (or source column + default-filter). /api/trove defaults to harness-only; demo history behind ?source=demo. Never seed demo rows into the real index on a fresh deploy. Health endpoint reports SCAN_MODE loudly (already partly: :281) — keep repo path out (AUDIT P0#2).
3. Login honesty: replace the credential form with either (a) a real token prompt ('Paste ECHOGRAPH_API_TOKEN', stored in sessionStorage, sent as x-token — matching backend auth exactly), or (b) if demo-only deployments keep the shell, label it 'Demo shell — no authentication' in the card title, remove prefilled password, delete 'Remember this device' implication. Recommendation: (a) — backend auth is real; make the UI match it. Loopback-open state (auth_required False) shows 'local mode — no token needed' instead of a form.
4. Focus chips: map or remove. Mapping honestly: echograph focus -> eligible-class/preference inputs that exist (scan modes already encode ajax/rest-api/xss focus — app.py:117 mode enum); phpstan/psalm focus -> no CLI input exists. So: chips that map to a scan mode set the mode; engine-rule chips are removed. Engine toggles keep mapping to ENGINE_FLAGS (verify :41-44 table against __main__ flags incl. semgrep alias). Delete the fake per-engine result lines (app.js:240-246) or label them demo-only.
5. Trove index: replace per-request full parse with SQLite (var/echograph-trove/trove.db, table scans(id, source, stored_at, payload_json)) — trove_store dual-writes during migration, trove_load becomes indexed queries (list by stored_at desc + limit, get by id, diff by two ids). Keep JSONL as export/backup. Cache the latest-N in memory as a stopgap if SQLite is deferred — but do SQLite; it is ~80 lines.
6. Per-path findings (AUDIT P1#5, do opportunistically): at completion, read-only query gates.db for open paths {class_id, sink, file, line, status} into the trove record so diff compares paths, not counts. Needs cog4 db path from summary artifacts.

## Files
control-panel/backend/app.py, control-panel/{index.html,app.js,styles.css,AUDIT.md,render.yaml}.

## Tests
control-panel/verify_backend.py (fixture e2e) extended: degraded reasons survive trove round-trip; demo scan absent from default /api/trove; token prompt flow against auth_required backend; trove list/get/diff/artifact endpoints unchanged shapes on SQLite; focus chips either set mode or do not exist (UI grep).

## Acceptance
No demo row can enter real history; degraded reasons visible end-to-end; login matches backend auth or is labelled a shell; every visible control does something real; trove reads are indexed.
