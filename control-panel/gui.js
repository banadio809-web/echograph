(() => {
  'use strict';

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const byId = (id) => document.getElementById(id);
  const STORAGE_KEY = 'echograph.gui.v1';
  const DEFAULT_SETTINGS = {
    apiUrl: '',
    defaultOut: './wp_audit_out/gui-run',
    defaultMode: 'full',
    defaultTriage: 'real',
    includeDemo: false,
  };
  const COGS = [
    { id: 'cog1', name: 'Intake', description: 'Canonicalize source & provenance' },
    { id: 'cog2', name: 'Eligibility', description: 'Apply program & scope policy' },
    { id: 'cog3', name: 'Graph', description: 'Build PHP AST & call graph' },
    { id: 'cog4', name: 'Gates', description: 'Deterministic checks & receipts' },
    { id: 'cog5', name: 'Triage', description: 'Evidence-backed candidate review' },
    { id: 'cog6', name: 'Export', description: 'SARIF, JSONL & review packets' },
  ];
  const ENGINES = [
    { id: 'echograph', name: 'EchoGraph', flag: '--run-echograph', description: 'Options-update paths through WordPress hooks.' },
    { id: 'phpstan', name: 'PHPStan', flag: '--run-phpstan', description: 'Types, undefined calls & diagnostics.' },
    { id: 'psalm', name: 'Psalm', flag: '--run-psalm', description: 'Taint tracking from input to sinks.' },
    { id: 'opengrep', name: 'OpenGrep / Semgrep', flag: '--run-opengrep', description: 'Pattern rules through the OpenGrep bridge.' },
    { id: 'phpworker', name: 'PHP worker', flag: '--run-php-worker', description: 'AST slicing around interesting calls.' },
  ];
  const MODE_HELP = {
    '': 'Custom mode: only the engine flags selected below are added to the command.',
    full: 'Full audit: all six cogs, all engines, and the full export packet.',
    quick: 'Quick screen: builtin gates only, stopping after Cog 4.',
    decjan: 'Wordfence Dec–Jan high-threat scope window.',
    'rest-api': 'Focus on REST routes, permission callbacks, SSRF, SQLi, and XSS.',
    ajax: 'Focus on AJAX/admin-post handlers, nonces, capabilities, and option updates.',
    shortcode: 'Focus on shortcode output, escaping, and authorization.',
    'file-ops': 'Focus on upload, read, delete, traversal, and command sinks.',
    database: 'Focus on $wpdb queries and database-layer authorization.',
    auth: 'Focus on authentication, capability checks, and privilege boundaries.',
    xss: 'Focus on stored, reflected, and DOM cross-site scripting paths.',
    deserialization: 'Focus on unserialize and PHP object-injection paths.',
  };
  const MODE_STOPS = { full: 'cog6', quick: 'cog4', decjan: 'cog6', 'rest-api': 'cog5', ajax: 'cog5', shortcode: 'cog5', 'file-ops': 'cog5', database: 'cog5', auth: 'cog5', xss: 'cog5', deserialization: 'cog5' };
  const MODE_ENGINES = {
    full: ENGINES.map((engine) => engine.id),
    quick: [], decjan: ['opengrep', 'phpworker'],
    'rest-api': ['opengrep', 'phpworker'], ajax: ['opengrep', 'phpworker'], shortcode: ['opengrep', 'phpworker'],
    'file-ops': ['psalm', 'opengrep', 'phpworker'], database: ['psalm', 'phpstan', 'opengrep', 'phpworker'],
    auth: ['opengrep', 'phpworker'], xss: ['psalm', 'opengrep', 'phpworker'],
    deserialization: ['psalm', 'phpstan', 'opengrep', 'phpworker'],
  };
  const VIEW_META = {
    dashboard: ['Dashboard', 'Evidence-first source analysis, without the noise.'],
    'new-scan': ['New audit', 'Configure a real EchoGraph Cog 1–6 run.'],
    live: ['Live run', 'Stream pipeline stages, events, evidence, and receipts.'],
    history: ['History', 'Review persistent audit sessions and current runs.'],
    vault: ['Vault', 'Inspect stored evidence, artifacts, and version diffs.'],
    settings: ['Settings', 'Connect the interface to your EchoGraph backend.'],
  };

  function readSettings() {
    try {
      return { ...DEFAULT_SETTINGS, ...JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}') };
    } catch (_) {
      return { ...DEFAULT_SETTINGS };
    }
  }

  let settings = readSettings();
  let scans = [];
  let selectedId = null;
  let currentView = 'dashboard';
  let connection = { state: 'checking', message: 'Checking backend', mode: 'unknown' };
  let eventsByScan = new Map();
  let artifactsByScan = new Map();
  let socket = null;
  let socketUrl = '';
  let reconnectTimer = null;
  let refreshInFlight = false;
  let toastTimer = null;
  let formInitialized = false;
  const engineState = Object.fromEntries(ENGINES.map((engine) => [engine.id, true]));

  function persistSettings() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify({
        apiUrl: settings.apiUrl,
        defaultOut: settings.defaultOut,
        defaultMode: settings.defaultMode,
        defaultTriage: settings.defaultTriage,
        includeDemo: settings.includeDemo,
      }));
    } catch (_) { /* Storage is optional; the current session still works. */ }
  }

  function getToken() {
    return sessionStorage.getItem('eg_token') || '';
  }

  function setToken(value) {
    if (value) sessionStorage.setItem('eg_token', value);
    else sessionStorage.removeItem('eg_token');
  }

  function esc(value) {
    return String(value ?? '').replace(/[&<>"']/g, (character) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[character]));
  }

  function setText(id, value) {
    const element = byId(id);
    if (element) element.textContent = value == null ? '' : String(value);
  }

  function setHTML(id, value) {
    const element = byId(id);
    if (element) element.innerHTML = value;
  }

  function setHidden(id, hidden) {
    const element = byId(id);
    if (element) element.classList.toggle('hidden', Boolean(hidden));
  }

  function toast(message, isError = false) {
    const element = byId('toast');
    if (!element) return;
    element.textContent = message;
    element.classList.toggle('error', isError);
    element.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => element.classList.add('hidden'), 4200);
  }

  function statusClass(status) {
    if (status === 'completed') return 'success';
    if (status === 'running') return 'run';
    if (status === 'failed') return 'failed';
    if (status === 'completed_partial') return 'partial';
    return 'neutral';
  }

  function statusLabel(status) {
    return String(status || 'unknown').replaceAll('_', ' ').toUpperCase();
  }

  function statusBadge(status) {
    return `<span class="status-badge ${statusClass(status)}">${esc(statusLabel(status))}</span>`;
  }

  function timeValue(scan) {
    if (scan.stored_at) return Date.parse(scan.stored_at) || 0;
    if (scan.created) return Number(scan.created) * 1000 || 0;
    return 0;
  }

  function formatDate(value) {
    if (!value) return '—';
    const date = new Date(typeof value === 'number' ? value * 1000 : value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
  }

  function formatNumber(value) {
    if (value === null || value === undefined || value === '') return '—';
    const number = Number(value);
    return Number.isFinite(number) ? number.toLocaleString() : '—';
  }

  function scanSlug(scan) {
    if (scan?.summary?.plugin_slug) return scan.summary.plugin_slug;
    const target = String(scan?.target || 'unknown');
    return target.split(/[\\/]/).pop().replace(/\.zip$/i, '') || 'unknown';
  }

  function scanVersion(scan) {
    return scan?.summary?.plugin_version || '—';
  }

  function openPaths(scan) {
    const raw = scan?.summary?.counts?.open_paths_after_cog4;
    const count = Number(raw);
    if (raw !== null && raw !== undefined && raw !== '' && Number.isFinite(count) && count >= 0) return count;
    return Array.isArray(scan?.findings_paths) ? scan.findings_paths.length : 0;
  }

  function recordedFindings(scan) {
    if (Array.isArray(scan?.findings_list)) return scan.findings_list.length;
    if (Array.isArray(scan?.findings_paths)) return scan.findings_paths.length;
    const count = Number(scan?.findings);
    return Number.isFinite(count) ? count : 0;
  }

  function isDegraded(scan) {
    return Boolean(scan?.summary?.degraded || scan?.run_receipt_summary?.degraded);
  }

  function degradedDetails(scan) {
    const summary = scan?.summary || {};
    const receipt = scan?.run_receipt_summary || {};
    const reasons = summary.degraded_reasons || receipt.degraded_reasons || [];
    return {
      label: summary.degraded_label || receipt.degraded_label || '',
      reasons: Array.isArray(reasons) ? reasons : [reasons],
    };
  }

  function apiBase() {
    const configured = String(settings.apiUrl || '').trim().replace(/\/+$/, '');
    if (configured) return configured;
    return /^https?:$/.test(window.location.protocol) ? window.location.origin : '';
  }

  async function apiRequest(path, options = {}) {
    const base = apiBase();
    if (!base) throw new Error('No EchoGraph backend is configured.');
    const headers = { ...(options.headers || {}) };
    const token = getToken();
    if (token) headers['x-token'] = token;
    const init = { method: options.method || 'GET', headers };
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(options.body);
    }
    const response = await fetch(base + path, init);
    const raw = await response.text();
    let data = null;
    if (raw) {
      try { data = JSON.parse(raw); } catch (_) { data = raw; }
    }
    if (!response.ok) {
      const detail = data && typeof data === 'object' && data.detail ? data.detail : `HTTP ${response.status}`;
      const error = new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
      error.status = response.status;
      throw error;
    }
    return data;
  }

  function healthMessage(health) {
    const mode = String(health.mode || 'unknown').toUpperCase();
    const auth = health.auth === 'required' ? 'token required' : health.auth === 'loopback-open' ? 'Local mode' : 'backend online';
    return `${mode} · ${auth}`;
  }

  function renderConnection() {
    const pill = byId('connectionPill');
    if (pill) {
      pill.className = `connection-pill ${connection.state === 'online' ? 'online' : connection.state === 'error' ? 'error' : ''}`;
      const label = $('span', pill);
      if (label) label.textContent = connection.message;
    }
    const dot = byId('sidebarStatusDot');
    if (dot) dot.className = connection.state === 'online' ? 'online' : connection.state === 'error' ? 'error' : '';
    setText('sidebarConnection', connection.message);
    setText('settingsStatus', connection.message);
    setText('settingsConnectionBadge', connection.state === 'online' ? 'ONLINE' : connection.state === 'error' ? 'OFFLINE' : 'CHECKING');
    const badge = byId('settingsConnectionBadge');
    if (badge) badge.className = `status-badge ${connection.state === 'online' ? 'success' : connection.state === 'error' ? 'error' : 'neutral'}`;
  }

  function setConnection(state, message, mode) {
    connection = { state, message, mode: mode || connection.mode };
    renderConnection();
  }

  function upsertScan(record) {
    if (!record || !record.id) return;
    const index = scans.findIndex((scan) => scan.id === record.id);
    const merged = { ...((index >= 0 ? scans[index] : {})), ...record };
    if (index >= 0) scans[index] = merged;
    else scans.push(merged);
    scans.sort((a, b) => timeValue(b) - timeValue(a));
  }

  async function refresh(options = {}) {
    if (refreshInFlight) return false;
    if (!apiBase()) {
      setConnection('error', 'No backend configured');
      renderAll();
      return false;
    }
    refreshInFlight = true;
    try {
      const health = await apiRequest('/health');
      setConnection('online', healthMessage(health), health.mode);
      const requests = [apiRequest('/api/trove?source=harness'), apiRequest('/api/scans')];
      if (settings.includeDemo) requests.push(apiRequest('/api/trove?source=demo').catch(() => []));
      const [trove, active, demo = []] = await Promise.all(requests);
      const byId = new Map();
      for (const record of [...(demo || []), ...(trove || [])]) {
        if (record && record.id) byId.set(record.id, { ...record, source: record.source || 'harness' });
      }
      for (const record of active || []) {
        if (record && record.id) byId.set(record.id, { ...(byId.get(record.id) || {}), ...record, source: record.source || connection.mode || 'harness' });
      }
      scans = [...byId.values()].sort((a, b) => timeValue(b) - timeValue(a));
      if (!selectedId || !byId.has(selectedId)) selectedId = scans[0]?.id || null;
      renderAll();
      return true;
    } catch (error) {
      setConnection('error', error.message || 'Backend unavailable', connection.mode);
      if (!options.silent) renderAll();
      return false;
    } finally {
      refreshInFlight = false;
    }
  }

  function pipelineHTML(scan) {
    const status = scan?.status || 'idle';
    const stop = Math.max(0, COGS.findIndex((cog) => cog.id === (scan?.stop_after || 'cog6')));
    const stage = Number.isInteger(scan?.stage) ? scan.stage : 0;
    return `<div class="pipeline">${COGS.map((cog, index) => {
      let state = 'queued';
      let label = 'QUEUED';
      if (status === 'running') {
        if (index < stage) { state = 'done'; label = 'DONE'; }
        else if (index === stage) { state = 'active'; label = 'RUNNING'; }
      } else if (status === 'failed') {
        if (index < stage) { state = 'done'; label = 'DONE'; }
        else if (index === stage) { state = 'failed'; label = 'FAILED'; }
        else { state = 'skipped'; label = 'NOT RUN'; }
      } else if (status === 'completed' || status === 'completed_partial') {
        if (index <= stop) { state = 'done'; label = 'DONE'; }
        else { state = 'skipped'; label = 'SKIPPED'; }
      }
      return `<div class="pipeline-stage ${state}"><span class="stage-number">COG ${index + 1}</span><strong>${esc(cog.name)}</strong><small>${esc(cog.description)}</small><span class="stage-state">${label}</span></div>`;
    }).join('')}</div>`;
  }

  function findingsForScan(scan) {
    if (Array.isArray(scan?.findings_paths) && scan.findings_paths.length) {
      return scan.findings_paths.map((path) => ({
        severity: 'high',
        title: `OPEN PATH · ${path.class_id || 'candidate'}`,
        source: `${path.sink || 'sink'} · ${path.file || 'unknown file'}:${path.line || '?'}`,
        status: path.status || 'OPEN',
      }));
    }
    if (Array.isArray(scan?.findings_list)) return scan.findings_list;
    if (Array.isArray(scan?.findings) && scan.findings.length && typeof scan.findings[0] === 'object') return scan.findings;
    return [];
  }

  function findingsHTML(scan) {
    const findings = findingsForScan(scan);
    if (findings.length) {
      return `<div class="finding-list">${findings.map((finding) => `<div class="finding"><div class="finding-head"><strong>${esc(finding.title || finding.class_id || 'EchoGraph candidate')}</strong><span class="severity ${esc(finding.severity || 'info')}">${esc(String(finding.severity || 'info').toUpperCase())}</span></div><p>${esc(finding.source || finding.file || '')}</p></div>`).join('')}</div>`;
    }
    const open = openPaths(scan);
    if (open > 0) return `<p class="muted">${open} open path(s) are recorded in the Cog 4 summary. Per-path detail is unavailable for this record.</p>`;
    return '<p class="muted">No open paths or findings are recorded for this run.</p>';
  }

  function receiptHTML(scan) {
    const receipt = scan?.run_receipt_status || {};
    const summary = scan?.summary || {};
    const triage = summary.triage_mode || scan?.triage_mode || '—';
    const rows = [
      ['Receipt', receipt.status || (receipt.present ? 'present' : 'unknown')],
      ['Verified', receipt.verified === true ? 'yes' : 'no'],
      ['Triage', triage],
      ['Degraded', isDegraded(scan) ? 'yes' : 'no'],
    ];
    let html = `<div class="receipt-grid">${rows.map(([label, value]) => `<div class="receipt-item"><span>${esc(label)}</span><strong>${esc(value)}</strong></div>`).join('')}</div>`;
    if (receipt.reason) html += `<p class="help">${esc(receipt.reason)}</p>`;
    if (summary.mock_warning || triage === 'mock') html += '<div class="banner">MOCK TRIAGE — dry run only; never treat this output as confirmed findings.</div>';
    return html;
  }

  function artifactUrl(scan, name) {
    const encodedName = String(name).split('/').map(encodeURIComponent).join('/');
    return `${apiBase()}/api/trove/${encodeURIComponent(scan.id)}/artifacts/${encodedName}`;
  }

  function artifactHTML(scan) {
    const cached = artifactsByScan.get(scan.id);
    let content = '';
    if (cached === 'loading') content = '<p class="muted">Loading EchoGraph artifact index…</p>';
    else if (Array.isArray(cached) && cached.length) {
      content = `<div class="artifact-list">${cached.map((artifact) => `<a class="artifact-link" href="${esc(artifactUrl(scan, artifact.name))}" target="_blank" rel="noopener"><span>${esc(artifact.name)}</span><span>${formatNumber(artifact.size)} B</span></a>`).join('')}</div>`;
    } else content = '<p class="muted">No artifact index is available for this record.</p>';
    return `${content}<p class="output-path">Output: ${esc(scan.out_dir || '—')}</p>`;
  }

  function loadArtifacts(scan) {
    if (!scan || !scan.out_dir) return;
    if (artifactsByScan.has(scan.id)) return;
    if (!scan.status || scan.status === 'running') return;
    const canLoadArtifacts = ['completed', 'completed_partial'].includes(scan.status)
      || (scan.status === 'failed' && Boolean(scan.command));
    if (!canLoadArtifacts) {
      artifactsByScan.set(scan.id, []);
      return;
    }
    artifactsByScan.set(scan.id, 'loading');
    apiRequest(`/api/trove/${encodeURIComponent(scan.id)}/artifact-list`)
      .then((items) => artifactsByScan.set(scan.id, Array.isArray(items) ? items : []))
      .catch(() => artifactsByScan.set(scan.id, []))
      .finally(() => {
        if (selectedId === scan.id) {
          setHTML('liveArtifacts', artifactHTML(scan));
          if (currentView === 'vault') renderVaultDetail(scan);
        }
      });
  }

  function renderDashboard() {
    const total = scans.length;
    const completed = scans.filter((scan) => String(scan.status || '').startsWith('completed')).length;
    const open = scans.reduce((sum, scan) => sum + openPaths(scan), 0);
    const verified = scans.filter((scan) => scan.run_receipt_status?.verified === true).length;
    const cards = [
      ['Total audits', total, 'Persistent + active records', 'accent'],
      ['Completed', completed, 'Including partial completion', 'green'],
      ['Open paths', open, 'Cog 4 survivors needing review', 'red'],
      ['Verified receipts', verified, 'Stage-chain verification', 'amber'],
    ];
    setHTML('dashboardKpis', cards.map(([label, value, note, tone]) => `<div class="kpi ${tone}"><div class="kpi-label"><span>${esc(label)}</span><span>●</span></div><strong class="kpi-value">${formatNumber(value)}</strong><span class="kpi-note">${esc(note)}</span></div>`).join(''));
    const active = scans.find((scan) => scan.status === 'running') || scans.find((scan) => scan.id === selectedId) || null;
    setHTML('dashboardPipeline', pipelineHTML(active));
    setText('dashboardPipelineBadge', active ? statusLabel(active.status) : 'IDLE');
    const pipelineBadge = byId('dashboardPipelineBadge');
    if (pipelineBadge) pipelineBadge.className = `status-badge ${active ? statusClass(active.status) : 'neutral'}`;

    const latest = scans[0];
    setHTML('dashboardHealth', latest ? `<div class="data-list"><div class="data-row"><div class="data-row-main"><strong>Backend</strong><small>${esc(connection.message)}</small></div>${statusBadge(latest.status)}</div><div class="data-row"><div class="data-row-main"><strong>Latest run</strong><small>${esc(latest.id)} · ${esc(scanSlug(latest))} v${esc(scanVersion(latest))}</small></div><span class="data-row-meta">${esc(formatDate(latest.stored_at || latest.created))}</span></div><div class="data-row"><div class="data-row-main"><strong>Evidence state</strong><small>${isDegraded(latest) ? 'Degraded coverage — review reasons below' : 'No degraded label on latest run'}</small></div><span class="data-row-meta">${esc(latest.triage_mode || latest.summary?.triage_mode || '—')}</span></div></div>` : '<div class="empty-state small-empty">No audit records yet. Connect the backend and run your first EchoGraph audit.</div>');

    setHTML('dashboardRecent', scans.length ? `<div class="data-list">${scans.slice(0, 5).map((scan) => `<div class="data-row"><div class="data-row-main"><strong>${esc(scan.id)} · ${esc(scanSlug(scan))}</strong><small>${esc(scan.target)} · ${esc(scan.mode || 'custom')} · ${formatNumber(openPaths(scan))} open paths</small></div><div class="data-row-meta">${statusBadge(scan.status)}<button class="row-action" type="button" data-open-scan="${esc(scan.id)}">Open</button></div></div>`).join('')}</div>` : '<p class="muted">No audits yet. Your real EchoGraph runs will appear here.</p>');

    const coverage = latest ? `<div class="data-list"><div class="data-row"><div class="data-row-main"><strong>Pipeline coverage</strong><small>${esc(latest.stop_after || 'cog6')} stop boundary · ${esc(latest.target_type || 'plugin-dir')}</small></div><span class="data-row-meta">${isDegraded(latest) ? 'REVIEW' : 'RECORDED'}</span></div>${isDegraded(latest) ? `<div class="data-row"><div class="data-row-main"><strong>Degraded reasons</strong><small>${esc(degradedDetails(latest).reasons.join('; ') || degradedDetails(latest).label || 'See receipt')}</small></div><span class="status-badge warning">DEGRADED</span></div>` : ''}<div class="data-row"><div class="data-row-main"><strong>Review boundary</strong><small>Static evidence is not proof of exploitability. Unknowns remain unresolved.</small></div><span class="status-badge warning">HUMAN</span></div></div>` : '<p class="muted">Coverage information will be populated from the latest pipeline summary.</p>';
    setHTML('dashboardCoverage', coverage);
  }

  function renderHistory() {
    const query = String(byId('historySearch')?.value || '').toLowerCase();
    const filter = byId('historyFilter')?.value || '';
    const rows = scans.filter((scan) => {
      const matchesQuery = !query || `${scan.id} ${scan.target} ${scan.mode} ${scan.status} ${scanSlug(scan)}`.toLowerCase().includes(query);
      return matchesQuery && (!filter || scan.status === filter);
    });
    setHTML('historyTable', rows.length ? `<div class="table-wrap"><table><thead><tr><th>Audit</th><th>Target</th><th>Mode</th><th>Status</th><th>Open paths</th><th>Recorded</th><th></th></tr></thead><tbody>${rows.map((scan) => `<tr><td><strong>${esc(scan.id)}</strong></td><td>${esc(scan.target)}<br><span class="small">${esc(scanSlug(scan))} v${esc(scanVersion(scan))}</span></td><td>${esc(scan.mode || 'custom')}</td><td>${statusBadge(scan.status)}</td><td>${formatNumber(openPaths(scan))}</td><td>${esc(formatDate(scan.stored_at || scan.created))}</td><td><button class="row-action" type="button" data-open-scan="${esc(scan.id)}">Inspect</button></td></tr>`).join('')}</tbody></table></div>` : '<div class="empty-state small-empty">No audits match this view.</div>');
  }

  function renderVaultDetail(scan) {
    if (!scan) {
      setText('vaultDetailTitle', 'Select an audit');
      setHTML('vaultDetail', '<div class="empty-state small-empty">Choose a record to inspect its evidence and artifacts.</div>');
      return;
    }
    setText('vaultDetailTitle', `${scan.id} · ${scanSlug(scan)}`);
    const counts = scan.summary?.counts || {};
    setHTML('vaultDetail', `<div class="data-list"><div class="data-row"><div class="data-row-main"><strong>${esc(scan.target)}</strong><small>Version ${esc(scanVersion(scan))} · ${esc(scan.mode || 'custom')} · ${esc(scan.status || 'unknown')}</small></div>${statusBadge(scan.status)}</div><div class="data-row"><div class="data-row-main"><strong>Graph / paths</strong><small>${formatNumber(counts.graph_nodes)} nodes · ${formatNumber(counts.graph_edges)} edges · ${formatNumber(counts.graph_paths)} paths</small></div><span class="data-row-meta">${formatNumber(openPaths(scan))} open</span></div></div><div class="section-kicker" style="margin-top:17px">EVIDENCE</div>${findingsHTML(scan)}<div class="section-kicker" style="margin-top:17px">RECEIPT</div>${receiptHTML(scan)}<div class="section-kicker" style="margin-top:17px">ARTIFACTS</div><div id="vaultArtifacts">${artifactHTML(scan)}</div>`);
    loadArtifacts(scan);
  }

  function renderDiffOptions(rows) {
    const options = rows.map((scan) => `<option value="${esc(scan.id)}">${esc(scan.id)} — ${esc(scanSlug(scan))} v${esc(scanVersion(scan))}</option>`).join('');
    const a = byId('vaultDiffA');
    const b = byId('vaultDiffB');
    if (!a || !b) return;
    const previousA = a.value;
    const previousB = b.value;
    a.innerHTML = options || '<option value="">No records</option>';
    b.innerHTML = options || '<option value="">No records</option>';
    if (rows.some((scan) => scan.id === previousA)) a.value = previousA;
    if (rows.some((scan) => scan.id === previousB)) b.value = previousB;
    if (rows.length > 1) {
      if (!rows.some((scan) => scan.id === a.value)) a.value = rows[1].id;
      if (!rows.some((scan) => scan.id === b.value)) b.value = rows[0].id;
    }
  }

  function renderVault() {
    const showDemo = Boolean(byId('vaultShowDemo')?.checked);
    const query = String(byId('vaultSearch')?.value || '').toLowerCase();
    const rows = scans.filter((scan) => (showDemo || scan.source !== 'demo') && (!query || `${scan.id} ${scan.target} ${scanSlug(scan)} ${scan.status}`.toLowerCase().includes(query)));
    setText('vaultCount', rows.length);
    setHTML('vaultList', rows.length ? rows.map((scan) => `<button class="vault-item ${scan.id === selectedId ? 'active' : ''}" type="button" data-vault-id="${esc(scan.id)}"><strong>${esc(scan.id)} · ${esc(scanSlug(scan))}</strong><small>${esc(scan.target)} · v${esc(scanVersion(scan))}</small><span class="item-bottom"><span class="small">${esc(scan.mode || 'custom')} · ${formatNumber(openPaths(scan))} open</span>${statusBadge(scan.status)}</span></button>`).join('') : '<p class="muted">No vault records match. Real completed scans are stored here automatically.</p>');
    renderVaultDetail(scans.find((scan) => scan.id === selectedId) || null);
    renderDiffOptions(rows);
  }

  function renderLive() {
    const scan = scans.find((item) => item.id === selectedId) || null;
    setHidden('liveEmpty', Boolean(scan));
    setHidden('liveContent', !scan);
    setHidden('navLiveDot', !scans.some((item) => item.status === 'running'));
    if (!scan) {
      setText('liveTitle', 'No audit selected');
      setText('liveSubtitle', 'Start an audit or select one from History.');
      setText('liveStatus', 'IDLE');
      return;
    }
    setText('liveTitle', `${scanSlug(scan)} · v${scanVersion(scan)}`);
    setText('liveSubtitle', scan.target);
    setText('liveScanId', scan.id);
    setText('liveTarget', scan.target);
    setText('liveStatus', statusLabel(scan.status));
    const statusElement = byId('liveStatus');
    if (statusElement) statusElement.className = `status-badge ${statusClass(scan.status)}`;
    setHTML('livePipeline', pipelineHTML(scan));
    const stop = Math.max(0, COGS.findIndex((cog) => cog.id === (scan.stop_after || 'cog6')));
    const stage = Number.isInteger(scan.stage) ? scan.stage : 0;
    const percent = ['completed', 'completed_partial'].includes(scan.status) ? 100 : scan.status === 'failed' ? Math.round((stage / COGS.length) * 100) : Math.round(((stage + 0.5) / COGS.length) * 100);
    const progress = byId('liveProgress');
    if (progress) progress.style.width = `${Math.max(0, Math.min(100, percent))}%`;
    setText('liveProgressLabel', `${percent}% complete · ${scan.status === 'running' ? `Cog ${stage + 1}` : statusLabel(scan.status)}`);
    setText('liveStageLabel', `Stop after ${scan.stop_after || 'cog6'}`);
    const events = eventsByScan.get(scan.id) || [];
    setHTML('liveEvents', events.length ? events.map((event) => `<div class="event-line ${esc(event.level || 'info')}"><time>${esc(event.time || new Date().toLocaleTimeString())}</time><span>${esc(event.message || '')}</span></div>`).join('') : '<p class="muted">No live events buffered. Reconnect the stream or refresh the run.</p>');
    setHTML('liveFindings', findingsHTML(scan));
    setText('liveFindingCount', findingsForScan(scan).length || openPaths(scan));
    setHTML('liveReceipt', receiptHTML(scan));
    setHTML('liveArtifacts', artifactHTML(scan));
    const details = degradedDetails(scan);
    const banner = byId('degradedBanner');
    if (banner) {
      const show = isDegraded(scan);
      banner.classList.toggle('hidden', !show);
      banner.textContent = show ? `DEGRADED RUN${details.label ? ` — ${details.label}` : ''}${details.reasons.length ? ` — ${details.reasons.join('; ')}` : ''}` : '';
    }
    loadArtifacts(scan);
  }

  function renderAll() {
    renderConnection();
    renderDashboard();
    renderHistory();
    renderVault();
    renderLive();
  }

  function navigate(view, { updateHash = true } = {}) {
    if (!VIEW_META[view]) return;
    currentView = view;
    if (updateHash && window.location.hash !== `#${view}`) {
      window.history.replaceState(null, '', `#${view}`);
    }
    $$('.view').forEach((element) => element.classList.toggle('hidden', element.id !== `view-${view}`));
    $$('.nav-item').forEach((element) => element.classList.toggle('active', element.dataset.view === view));
    setText('pageTitle', VIEW_META[view][0]);
    setText('pageSubtitle', VIEW_META[view][1]);
    if (view === 'settings') initializeSettingsForm();
    renderAll();
    if (view === 'history' || view === 'vault') refresh({ silent: true });
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  async function openScan(id) {
    selectedId = id;
    navigate('live');
    if (scans.some((scan) => scan.id === id)) return;
    try {
      const record = await apiRequest(`/api/scans/${encodeURIComponent(id)}`);
      upsertScan(record);
      renderAll();
    } catch (_) {
      try {
        const record = await apiRequest(`/api/trove/${encodeURIComponent(id)}`);
        upsertScan(record);
        renderAll();
      } catch (error) {
        toast(error.message, true);
      }
    }
  }

  function renderEngines() {
    setHTML('guiEngines', ENGINES.map((engine) => `<label class="engine-option"><input type="checkbox" data-engine-toggle="${esc(engine.id)}" ${engineState[engine.id] ? 'checked' : ''}><span><strong>${esc(engine.name)}</strong><small>${esc(engine.description)}</small><code>${esc(engine.flag)}</code></span></label>`).join(''));
  }

  function selectedEngineIds() {
    return ENGINES.filter((engine) => engineState[engine.id]).map((engine) => engine.id);
  }

  function currentMode() {
    return byId('guiMode')?.value || '';
  }

  function currentStop() {
    return byId('guiStop')?.value || 'cog6';
  }

  function commandPreview() {
    const targetType = byId('guiTargetType')?.value || 'plugin-dir';
    const isBatch = targetType === 'zip-folder' || targetType === 'repo';
    const target = byId('guiTarget')?.value.trim() || '<target>';
    const output = byId('guiOut')?.value.trim() || '<out>';
    const mode = currentMode();
    const parts = isBatch
      ? [`Batch preview: run each immediate *.zip in "${target}" separately`, `python -m wp_audit_harness --plugin-zip "<plugin>.zip" --out-dir "${output}/<plugin>"`]
      : [`python -m wp_audit_harness --${targetType} "${target}" --out-dir "${output}"`];
    if (isBatch) parts.push(`# Batch limit: ${Number(byId('guiMaxPlugins')?.value || 50)} ZIP(s); each child uses the options below.`);
    if (mode) parts.push(`--scan-mode ${mode}`);
    else {
      const flags = [...new Set(ENGINES.filter((engine) => engineState[engine.id]).map((engine) => engine.flag))];
      parts.push(...flags);
    }
    if (byId('guiOffline')?.checked) parts.push('--offline');
    parts.push('--launcher dashboard', `--stop-after ${currentStop()}`, `--triage-mode ${byId('guiTriage')?.value || 'real'}`);
    const tokens = Number(byId('guiMaxTokens')?.value || 0);
    if (tokens) parts.push('--max-tokens', String(tokens));
    if (!byId('guiPreferPhpBridge')?.checked) parts.push('--no-php-bridge');
    if (byId('guiRequirePhpBridge')?.checked) parts.push('--require-php-bridge');
    if (!byId('guiAllowPythonFallback')?.checked) parts.push('--no-python-fallback');
    if (byId('guiAllowTreeSitterFallback')?.checked) parts.push('--allow-tree-sitter-fallback');
    if (byId('guiProgramPolicy')?.value.trim()) parts.push('--program-policy', byId('guiProgramPolicy').value.trim());
    if (byId('guiOwnBounty')?.checked) parts.push('--own-bounty');
    if (byId('guiMvdpIndex')?.value.trim()) parts.push('--mvdp-index', byId('guiMvdpIndex').value.trim());
    if (byId('guiAsOf')?.value) parts.push('--as-of', byId('guiAsOf').value);
    let preview = parts.join(' ');
    if (mode) preview += `\n# Note: --scan-mode ${mode} overrides engine selection, stop-after, and token budget in the CLI.`;
    return preview;
  }

  function updateFormHints() {
    const mode = currentMode();
    setText('guiModeHelp', MODE_HELP[mode] || MODE_HELP['']);
    setText('guiCommandPreview', commandPreview());
    const target = byId('guiTarget')?.value.trim();
    const targetType = byId('guiTargetType')?.value || 'plugin-dir';
    const targetLabel = targetType === 'plugin-zip' ? 'ZIP' : (targetType === 'zip-folder' || targetType === 'repo')
      ? `ZIP folder (batch, max ${Number(byId('guiMaxPlugins')?.value || 50)})` : 'Directory';
    setText('guiRunSummary', target ? `${targetLabel} · ${mode || 'custom'} · stop ${currentStop()} · ${byId('guiTriage')?.value || 'real'} triage${byId('guiTriage')?.value === 'mock' ? ' · DRY RUN' : ''}` : 'Configure a target to begin.');
  }

  function applyMode(mode, { updateStop = true } = {}) {
    if (MODE_ENGINES[mode]) {
      ENGINES.forEach((engine) => { engineState[engine.id] = MODE_ENGINES[mode].includes(engine.id); });
      renderEngines();
    }
    if (updateStop && MODE_STOPS[mode]) byId('guiStop').value = MODE_STOPS[mode];
    if (mode === 'quick') byId('guiMaxTokens').value = '5000';
    if (mode === 'full') byId('guiMaxTokens').value = '100000';
    updateFormHints();
  }

  function scanPayload() {
    const value = (id) => byId(id)?.value.trim() || '';
    const checked = (id) => Boolean(byId(id)?.checked);
    return {
      target: value('guiTarget'),
      target_type: value('guiTargetType') || 'plugin-dir',
      out_dir: value('guiOut'),
      max_plugins: Number(value('guiMaxPlugins')) || 50,
      mode: currentMode(),
      stop_after: currentStop(),
      engines: selectedEngineIds().map((id) => ({ id, on: true, focus: [] })),
      triage_mode: value('guiTriage') || 'real',
      offline: checked('guiOffline'),
      max_tokens: Number(value('guiMaxTokens')) || null,
      prefer_php_bridge: checked('guiPreferPhpBridge'),
      require_php_bridge: checked('guiRequirePhpBridge'),
      allow_python_fallback: checked('guiAllowPythonFallback'),
      allow_tree_sitter_fallback: checked('guiAllowTreeSitterFallback'),
      program_policy: value('guiProgramPolicy') || null,
      own_bounty: checked('guiOwnBounty'),
      mvdp_index: value('guiMvdpIndex') || null,
      as_of: value('guiAsOf') || null,
    };
  }

  function showScanError(message) {
    const element = byId('guiScanError');
    if (!element) return;
    element.textContent = message;
    element.classList.remove('hidden');
  }

  async function submitScan(event) {
    event.preventDefault();
    const errorElement = byId('guiScanError');
    if (errorElement) errorElement.classList.add('hidden');
    const payload = scanPayload();
    if (!payload.target || !payload.out_dir) {
      showScanError('Target and output directory are required.');
      return;
    }
    if (payload.require_php_bridge && !payload.prefer_php_bridge) {
      showScanError('Require PHP bridge cannot be combined with disabling the PHP bridge. Enable “Prefer PHP bridge” or turn off “Require PHP bridge”.');
      return;
    }
    const submit = byId('guiScanSubmit');
    if (submit) { submit.disabled = true; submit.textContent = 'Starting EchoGraph…'; }
    try {
      const created = await apiRequest('/api/scans', { method: 'POST', body: payload });
      upsertScan(created);
      selectedId = created.id;
      eventsByScan.set(created.id, []);
      artifactsByScan.delete(created.id);
      navigate('live');
      connectSocket();
      toast(`EchoGraph audit ${created.id} started.`);
      refresh({ silent: true });
    } catch (error) {
      showScanError(error.message || 'Unable to start the EchoGraph audit.');
      if (error.status === 401 || error.status === 503) setConnection('error', error.message, connection.mode);
    } finally {
      if (submit) { submit.disabled = false; submit.innerHTML = 'Run EchoGraph audit <span>→</span>'; }
    }
  }

  function resetScanForm() {
    const form = byId('guiScanForm');
    if (form) form.reset();
    byId('guiTarget').value = '';
    byId('guiOut').value = settings.defaultOut;
    byId('guiMode').value = settings.defaultMode;
    byId('guiTriage').value = settings.defaultTriage;
    byId('guiStop').value = MODE_STOPS[settings.defaultMode] || 'cog6';
    byId('guiMaxTokens').value = settings.defaultMode === 'quick' ? '5000' : '100000';
    byId('guiOffline').checked = true;
    byId('guiPreferPhpBridge').checked = true;
    byId('guiRequirePhpBridge').checked = false;
    byId('guiAllowPythonFallback').checked = true;
    byId('guiAllowTreeSitterFallback').checked = false;
    byId('guiOwnBounty').checked = false;
    ENGINES.forEach((engine) => { engineState[engine.id] = settings.defaultMode === 'full' || settings.defaultMode === '' ? true : MODE_ENGINES[settings.defaultMode]?.includes(engine.id) || false; });
    renderEngines();
    updateFormHints();
  }

  function initializeSettingsForm() {
    const apiInput = byId('settingsApiUrl');
    if (apiInput && document.activeElement !== apiInput) apiInput.value = settings.apiUrl || '';
    const outInput = byId('settingsOut');
    if (outInput && document.activeElement !== outInput) outInput.value = settings.defaultOut;
    const modeInput = byId('settingsMode');
    if (modeInput && document.activeElement !== modeInput) modeInput.value = settings.defaultMode;
    const triageInput = byId('settingsTriage');
    if (triageInput && document.activeElement !== triageInput) triageInput.value = settings.defaultTriage;
    setText('settingsStatus', connection.message);
  }

  function applyDefaultsToForm() {
    if (formInitialized) return;
    byId('guiOut').value = settings.defaultOut;
    byId('guiMode').value = settings.defaultMode;
    byId('guiTriage').value = settings.defaultTriage;
    byId('guiStop').value = MODE_STOPS[settings.defaultMode] || 'cog6';
    byId('guiMaxTokens').value = settings.defaultMode === 'quick' ? '5000' : '100000';
    ENGINES.forEach((engine) => { engineState[engine.id] = settings.defaultMode === 'full' || settings.defaultMode === '' ? true : MODE_ENGINES[settings.defaultMode]?.includes(engine.id) || false; });
    renderEngines();
    formInitialized = true;
    updateFormHints();
  }

  function connectSocket() {
    const base = apiBase();
    if (!base || !/^https?:/.test(base)) return;
    const token = getToken();
    const url = `${base.replace(/^http/, 'ws')}/ws/scans${token ? `?token=${encodeURIComponent(token)}` : ''}`;
    if (socket && socketUrl === url && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) return;
    if (socket) socket.close();
    socketUrl = url;
    try {
      socket = new WebSocket(url);
      socket.onmessage = (event) => {
        let message;
        try { message = JSON.parse(event.data); } catch (_) { return; }
        const id = message.scan_id;
        if (!id) return;
        if (message.type === 'event') {
          const events = eventsByScan.get(id) || [];
          events.push({ level: message.level || 'info', message: message.message || '', time: new Date().toLocaleTimeString() });
          eventsByScan.set(id, events.slice(-500));
          const scan = scans.find((item) => item.id === id);
          if (scan && Number.isInteger(message.stage)) scan.stage = message.stage;
        }
        if (message.type === 'stage') {
          const scan = scans.find((item) => item.id === id);
          if (scan && Number.isInteger(message.stage)) scan.stage = message.stage;
        }
        if (message.type === 'done') {
          const scan = scans.find((item) => item.id === id);
          if (scan) {
            scan.status = message.status || scan.status;
            scan.findings_list = message.findings || scan.findings_list || [];
            scan.findings = (message.findings || []).length;
            scan.exit_code = message.exit_code;
            artifactsByScan.delete(id);
          }
          refresh({ silent: true });
        }
        if (id === selectedId) renderLive();
      };
      socket.onopen = () => setConnection('online', connection.mode === 'demo' ? 'DEMO · Live stream' : 'ONLINE · Live stream', connection.mode);
      socket.onclose = () => {
        if (connection.state === 'online' && !reconnectTimer) reconnectTimer = setTimeout(() => { reconnectTimer = null; connectSocket(); }, 3000);
      };
      socket.onerror = () => { /* HTTP refresh remains the fallback. */ };
    } catch (_) { /* Polling still reconciles scan state. */ }
  }

  function exportJson(filename, payload) {
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function runDiff() {
    const a = byId('vaultDiffA')?.value;
    const b = byId('vaultDiffB')?.value;
    if (!a || !b || a === b) {
      setHTML('vaultDiffOut', '<p class="muted">Select two different audits to compare.</p>');
      return;
    }
    setHTML('vaultDiffOut', '<p class="muted">Loading path diff…</p>');
    try {
      const diff = await apiRequest(`/api/trove/${encodeURIComponent(a)}/diff/${encodeURIComponent(b)}`);
      const section = (title, values, className = '') => `<div class="diff-section"><h4>${esc(title)} (${values.length})</h4>${values.length ? values.map((value) => `<div class="diff-path ${className}">${esc(value)}</div>`).join('') : '<p class="muted">None</p>'}</div>`;
      const deltas = Object.entries(diff.counts_delta || {}).map(([key, value]) => `<div class="data-row"><div class="data-row-main"><strong>${esc(key)}</strong><small>${esc(value.a ?? 0)} → ${esc(value.b ?? 0)}</small></div><span class="data-row-meta">${value.delta >= 0 ? '+' : ''}${esc(value.delta)}</span></div>`).join('');
      setHTML('vaultDiffOut', `<div class="data-list">${deltas || '<p class="muted">No count changes.</p>'}</div>${section('New paths', diff.new_paths || [], 'new')}${section('Fixed / gone paths', diff.fixed_paths || [], 'fixed')}${section('Shared paths', diff.shared_paths || [])}`);
    } catch (error) {
      setHTML('vaultDiffOut', `<p class="form-error">${esc(error.message)}</p>`);
    }
  }

  async function saveConnection() {
    settings.apiUrl = byId('settingsApiUrl')?.value.trim().replace(/\/+$/, '') || '';
    const token = byId('settingsToken')?.value.trim() || '';
    if (token) setToken(token);
    persistSettings();
    setConnection('checking', 'Testing EchoGraph backend…');
    const ok = await refresh();
    if (ok) {
      connectSocket();
      setText('settingsStatus', `Connected: ${connection.message}`);
      toast('EchoGraph backend connected.');
    } else {
      setText('settingsStatus', connection.message);
      toast('Could not connect to EchoGraph. Check the URL and token.', true);
    }
  }

  function bindEvents() {
    document.addEventListener('click', (event) => {
      const viewButton = event.target.closest('[data-view]');
      if (viewButton) { event.preventDefault(); navigate(viewButton.dataset.view); return; }
      const action = event.target.closest('[data-action]');
      if (action) {
        if (action.dataset.action === 'new-scan') navigate('new-scan');
        if (action.dataset.action === 'reset-scan') resetScanForm();
        return;
      }
      const open = event.target.closest('[data-open-scan]');
      if (open) { openScan(open.dataset.openScan); return; }
      const vault = event.target.closest('[data-vault-id]');
      if (vault) { selectedId = vault.dataset.vaultId; renderVault(); renderLive(); }
    });
    byId('guiScanForm')?.addEventListener('submit', submitScan);
    byId('guiMode')?.addEventListener('change', (event) => applyMode(event.target.value));
    byId('guiEngines')?.addEventListener('change', (event) => {
      const input = event.target.closest('[data-engine-toggle]');
      if (!input) return;
      engineState[input.dataset.engineToggle] = input.checked;
      updateFormHints();
    });
    ['guiTarget', 'guiOut', 'guiTargetType', 'guiStop', 'guiTriage', 'guiOffline', 'guiMaxTokens', 'guiMaxPlugins', 'guiPreferPhpBridge', 'guiRequirePhpBridge', 'guiAllowPythonFallback', 'guiAllowTreeSitterFallback', 'guiProgramPolicy', 'guiOwnBounty', 'guiMvdpIndex', 'guiAsOf'].forEach((id) => {
      byId(id)?.addEventListener('input', updateFormHints);
      byId(id)?.addEventListener('change', updateFormHints);
    });
    ['historySearch', 'historyFilter'].forEach((id) => byId(id)?.addEventListener('input', renderHistory));
    byId('historyRefresh')?.addEventListener('click', () => refresh().then((ok) => toast(ok ? 'Audit history refreshed.' : connection.message, !ok)));
    byId('historyExport')?.addEventListener('click', () => exportJson('echograph-audits.json', scans));
    byId('vaultSearch')?.addEventListener('input', renderVault);
    byId('vaultShowDemo')?.addEventListener('change', (event) => {
      settings.includeDemo = event.target.checked;
      persistSettings();
      refresh({ silent: true });
    });
    byId('vaultDiffButton')?.addEventListener('click', runDiff);
    byId('liveClearLog')?.addEventListener('click', () => { if (selectedId) eventsByScan.set(selectedId, []); renderLive(); });
    byId('settingsBackendForm')?.addEventListener('submit', (event) => event.preventDefault());
    byId('settingsTest')?.addEventListener('click', saveConnection);
    byId('settingsSave')?.addEventListener('click', saveConnection);
    byId('settingsClearToken')?.addEventListener('click', () => { setToken(''); byId('settingsToken').value = ''; setText('settingsStatus', 'Session token cleared.'); });
    byId('settingsDefaultsSave')?.addEventListener('click', () => {
      settings.defaultOut = byId('settingsOut')?.value.trim() || DEFAULT_SETTINGS.defaultOut;
      settings.defaultMode = byId('settingsMode')?.value || 'full';
      settings.defaultTriage = byId('settingsTriage')?.value || 'real';
      persistSettings();
      formInitialized = false;
      applyDefaultsToForm();
      setText('settingsDefaultsStatus', 'Defaults saved for the next audit.');
      toast('Audit defaults saved.');
    });
    window.addEventListener('hashchange', () => {
      const view = window.location.hash.slice(1);
      if (VIEW_META[view] && view !== currentView) navigate(view, { updateHash: false });
    });
    window.addEventListener('beforeunload', () => { if (socket) socket.close(); });
  }

  function init() {
    if (byId('vaultShowDemo')) byId('vaultShowDemo').checked = Boolean(settings.includeDemo);
    renderEngines();
    applyDefaultsToForm();
    initializeSettingsForm();
    bindEvents();
    const initialView = window.location.hash.slice(1);
    if (VIEW_META[initialView]) navigate(initialView, { updateHash: false });
    else renderAll();
    refresh().then((ok) => { if (ok) connectSocket(); });
    setInterval(() => {
      if (connection.state === 'online' && scans.some((scan) => scan.status === 'running')) refresh({ silent: true });
    }, 5000);
  }

  init();
})();
