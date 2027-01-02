const $=s=>document.querySelector(s), $$=s=>[...document.querySelectorAll(s)];
const COGS=[
 {id:'cog1',n:'COG 1',name:'Intake',desc:'Ingest ZIP/dir, canonicalize, provenance'},
 {id:'cog2',n:'COG 2',name:'Eligibility',desc:'Program & scope policies'},
 {id:'cog3',n:'COG 3',name:'Graph',desc:'PHP AST, hooks, call graph → SQLite'},
 {id:'cog4',n:'COG 4',name:'Gates',desc:'Deterministic checks, receipts'},
 {id:'cog5',n:'COG 5',name:'Triage',desc:'Evidence-backed candidate review'},
 {id:'cog6',n:'COG 6',name:'Export',desc:'SARIF + JSONL remediation packet'},
];
const SEV=[['Critical','#fb7185'],['High','#fb923c'],['Medium','#fbbf24'],['Low','#22d3ee'],['Info','#94a3b8']];
const LS='echograph.cp.v1';
let state=load();
function load(){try{return JSON.parse(localStorage.getItem(LS))||{}}catch{return{}}}
function save(){localStorage.setItem(LS,JSON.stringify(state))}
let scans=state.scans||[
 {id:'EG-0042',target:'sample-plugin v2.4.1',source:'demo',mode:'full',status:'completed',findings:17,at:'Today 09:14',dur:'3m 12s'},
 {id:'EG-0041',target:'checkout-extras.zip',source:'demo',mode:'echograph',status:'completed_partial',findings:4,at:'Yesterday 17:40',dur:'1m 48s'},
 {id:'EG-0040',target:'D:\\plugins\\forms-suite',source:'demo',mode:'offline',status:'completed',findings:9,at:'Yesterday 11:02',dur:'2m 05s'},
 {id:'EG-0039',target:'legacy-widgets.zip',source:'demo',mode:'full',status:'failed',findings:0,at:'Mon 15:22',dur:'0m 31s'},
];
let running=null, timers=[], startTs=0, elapsedTimer=null;

function toast(msg){const t=$('#toast');t.textContent=msg;t.classList.remove('hidden');clearTimeout(t._h);t._h=setTimeout(()=>t.classList.add('hidden'),3200)}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function pipelineHTML(activeIdx=-1,doneUpTo=-1,failedIdx=-1){
 return `<div class="pipe">${COGS.map((c,i)=>{
   const cls=i===failedIdx?'failed':(i===activeIdx?'active':(i<=doneUpTo?'done':''));
   const st=i===failedIdx?'FAILED':(i===activeIdx?'RUNNING':(i<=doneUpTo?'✓ DONE':'QUEUED'));
   return `<div class="stage ${cls}"><div class="n">${c.n}</div><b>${c.name}</b><p>${c.desc}</p><span class="st">${st}</span></div>`}).join('')}</div>`}
function sevCounts(){const base={Critical:2,High:5,Medium:9,Low:14,Info:23};scans.forEach(s=>{if(running&&s.id===running.id){base.Critical+=1;base.High+=2}});return base}

// --- auth ---
async function probeAuth(){const note=$('#authModeNote');if(!note)return;try{const base=($('#loginApiUrl')?.value||'').trim().replace(/\/$/,'')||'';const r=await fetch(base+'/health');if(!r.ok)throw new Error('HTTP '+r.status);const j=await r.json();note.innerHTML=j.auth==='required'?'Backend <b>requires</b> ECHOGRAPH_API_TOKEN (paste it above; sent as x-token, session only). Mode: <b>'+esc(j.mode)+'</b>.':'<b>Local mode — no token needed</b> (loopback-open backend). Mode: <b>'+esc(j.mode)+'</b>.'}catch(err){note.innerHTML='No backend reachable at this origin/URL — use <b>Demo shell</b> below (simulated scans, stored only in this browser).'}}
probeAuth();
$('#authPipeline').innerHTML=COGS.map(c=>`<span>${esc(c.n)} ${esc(c.name)}</span>`).join('');
$('#authStats').innerHTML=[['Pipeline stages','6 cogs'],['Engines','Static · EchoGraph · PHP worker'],['Output','SARIF / JSONL / packets'],['Mode','Offline-first, fail-closed']].map(([k,v])=>`<div class="stat-row"><span>${k}</span><b>${v}</b></div>`).join('');
$('#loginForm').addEventListener('submit',e=>{e.preventDefault();const tk=$('#loginToken').value.trim();if(tk)sessionStorage.setItem('eg_token',tk);const u=$('#loginApiUrl').value.trim();if(u){state.settings.apiUrl=u.replace(/\/$/,'');state.api=state.settings.apiUrl;save()}enterApp('Operator')});
$('#demoLink').addEventListener('click',e=>{e.preventDefault();enterApp('Operator (demo shell)')});
function enterApp(email){
 state.user=email;save();
 $('#authView').classList.add('hidden');$('#appView').classList.remove('hidden');
 $('#avatar').textContent=(email.split('@')[0].slice(0,2)||'OP').toUpperCase();
 const _we=$('#whoEmail2'); if(_we)_we.textContent=email;
 const h=new Date().getHours(),g=h<12?'Good morning':h<18?'Good afternoon':'Good evening';
 $('#greeting').textContent=`${g}, Operator`;
 applySettingsToForm(); applyAppearance(); applyDefaultsToScanForm(); renderAll(); toast('Signed in — welcome to the control panel');
}
$('#logoutBtn').addEventListener('click',()=>{sessionStorage.removeItem('eg_token');stopRun(false);$('#appView').classList.add('hidden');$('#authView').classList.remove('hidden')});

// --- navigation ---
function goto(view){
 $$('#tabs button').forEach(b=>b.classList.toggle('active',b.dataset.view===view));
 $$('.view').forEach(v=>v.classList.add('hidden'));
 $('#view-'+view).classList.remove('hidden');
 if(view==='dashboard')drawChart(); if(view==='settings'){applySettingsToForm();} if(view==='trove'){renderTrove(); hydrateTrove();} if(view==='newscan'){applyDefaultsToScanForm();}
 window.scrollTo({top:0,behavior:'smooth'});
}
$('#tabs').addEventListener('click',e=>{const b=e.target.closest('[data-view]');if(b)goto(b.dataset.view)});
document.addEventListener('click',e=>{const b=e.target.closest('[data-goto]');if(b)goto(b.dataset.goto)});

// --- dashboard ---
function renderKPIs(){
 const total=scans.length, done=scans.filter(s=>s.status.startsWith('completed')).length;
 const finds=scans.reduce((a,s)=>a+s.findings,0);
 const counts=sevCounts();
 $('#kpis').innerHTML=[
  ['▣',total,'Total scans','vio'],['✓',done,'Completed','green'],
  ['⚑',finds,'Findings recorded','amber'],['🔴',counts.Critical,'Critical (OPEN)','red'],
 ].map(([i,v,l,c])=>`<div class="kpi ${c}"><span>${i} ${l}</span><b>${v}</b><span>via Cog 4 gate receipts</span></div>`).join('');
 $('#watchBadge') && null;
}
function renderRecent(){
 $('#recentList').innerHTML=scans.slice(0,5).map(s=>`<div class="item"><div><b>${esc(s.id)}</b> · ${esc(s.target)}<small>${esc(s.at)} · ${s.dur} · mode ${esc(s.mode)} · ${s.findings} findings</small></div><span class="badge ${s.status==='failed'?'fail':s.status==='running'?'run':s.status==='completed_partial'?'part':''}">${esc(s.status.toUpperCase())}</span></div>`).join('')||'<p class="muted">No scans yet.</p>';
}
function renderCoverage(){
 const rows=[['PHP AST coverage','87% of files parsed','ok'],['PHP worker','not enabled — candidate coverage reduced','warn'],['EchoGraph sink dedupe','OPEN primary kept, MERGED corroboration','ok'],['Unresolved paths','parked for human review, never auto-promoted','warn']];
 $('#coverageList').innerHTML=rows.map(([k,v])=>`<div class="item"><div><b>${k}</b><small>${v}</small></div><span class="badge ${k.includes('worker')||k.includes('Unresolved')?'warn':''}">${k.includes('worker')||k.includes('Unresolved')?'REVIEW':'OK'}</span></div>`).join('');
}
function drawChart(){
 const cv=$('#sevChart');if(!cv)return;const dpr=devicePixelRatio||1;
 const W=cv.clientWidth||480,H=190;cv.width=W*dpr;cv.height=H*dpr;
 const ctx=cv.getContext('2d');ctx.scale(dpr,dpr);ctx.clearRect(0,0,W,H);
 const counts=sevCounts();const vals=SEV.map(([k])=>counts[k]);const max=Math.max(...vals,1);
 const bw=(W-40)/vals.length;
 vals.forEach((v,i)=>{
   const h=(H-50)*v/max, x=20+i*bw+bw*.18, y=H-28-h;
   const grd=ctx.createLinearGradient(0,y,0,H-28);grd.addColorStop(0,SEV[i][1]);grd.addColorStop(1,SEV[i][1]+'44');
   ctx.fillStyle=grd;ctx.beginPath();ctx.roundRect(x,y,bw*.64,h,8);ctx.fill();
   ctx.fillStyle='#e6eefc';ctx.font='bold 13px system-ui';ctx.textAlign='center';ctx.fillText(v,x+bw*.32,y-6);
   ctx.fillStyle='#8aa0c2';ctx.font='11px system-ui';ctx.fillText(SEV[i][0],x+bw*.32,H-10);
 });
 $('#sevLegend').innerHTML=SEV.map(([k,c],i)=>`<span><i style="background:${c}"></i>${k} · ${vals[i]}</span>`).join('');
}
function renderAll(){ if(typeof renderTrove==='function') renderTrove();
 $('#pipeline').innerHTML=pipelineHTML(running?running.stage:-1,running?running.stage-1:-1);
 $('#pipeBadge').textContent=running?'RUNNING':'IDLE';$('#pipeBadge').className='badge '+(running?'run':'');
 renderKPIs();renderRecent();renderCoverage();renderScanTable();drawChart();
}

// --- new scan form ---
let targetType='plugin-dir';
$('#targetSeg').addEventListener('click',e=>{const b=e.target.closest('[data-t]');if(!b)return;targetType=b.dataset.t;$$('#targetSeg button').forEach(x=>x.classList.toggle('active',x===b));updateCmd()});
// --- engines (toggle + focus) ---
const ENGINES=[
 {id:'echograph', name:'EchoGraph', flag:'--run-echograph', color:'var(--teal)',
  tip:'Offline static detector for unauthenticated / low-privilege update_option() paths reached through plugin hooks (e.g. wp_ajax_nopriv_*). Candidates land in cog4/echograph_candidates.jsonl.',
  desc:'Unauth / low-priv update_option() paths via hooks',
  },
 {id:'phpstan', name:'PHPStan', flag:'--run-phpstan', color:'var(--vio)',
  tip:'Static type & code analysis. Catches undefined variables/functions, wrong types, dead code and WP-specific misuse before runtime. Great first pass on unfamiliar codebases.',
  desc:'Types, undefined vars/calls, WP misuse',
  },
 {id:'psalm', name:'Psalm', flag:'--run-psalm', color:'var(--cyan)',
  tip:'Static taint tracking: follows user input (tainted data) from entry points to dangerous sinks like echo, SQL queries and file paths — the classic XSS/SQLi data-flow hunt.',
  desc:'Taint tracking: input → sink data flow',
  },
 {id:'opengrep', name:'OpenGrep', flag:'--run-opengrep', color:'var(--amber)',
  tip:'Semgrep-fork pattern search with YAML rules. Fast, regex-like AST matching — ideal for sweeping many small patterns (dangerous functions, deprecated APIs) across a big tree.',
  desc:'YAML pattern rules across the whole tree',
  },
 {id:'semgrep', name:'Semgrep', flag:'--run-semgrep', color:'var(--green)',
  tip:'Pattern-based scanner using language-aware rules (registry + custom YAML). Complements OpenGrep: pick it when you want the community rule packs or your own org rules. Same idea, different rule ecosystem.',
  desc:'Community + custom YAML rule packs (runs via the OpenGrep/Semgrep bridge)',
  flagNote:'--run-opengrep',
  },
 {id:'phpworker', name:'PHP Worker (AST slicing)', flag:'--run-php-worker', color:'var(--vio)',
  tip:'Runs the pinned PHP parser in a worker subprocess, slices the AST around interesting calls, and emits candidates. If it times out the run is marked completed_partial — coverage loss is recorded, never hidden.',
  desc:'PHP AST slicing around interesting calls',
  },
 {id:'cpg', name:'CPG (code property graph)', flag:'(mode-controlled)', color:'var(--cyan)',
  tip:'Joined AST + control-flow + data-flow graph (Cog 3). There is no --cpg flag — CPG is switched by the scan-mode preset (all modes except quick enable it). Lets later cogs ask path questions like “can untrusted input reach this sink?” instead of grepping text.',
  desc:'Graph reachability: input → sink paths (enabled by mode preset)',
  },
];
const MODE_INFO={
 full:'All engines, all classes, through Cog 6 export. Slowest, deepest — the default for a serious audit.',
 quick:'Builtin gates only, stops at Cog 4. No triage/export. The fast “is anything screaming?” screen.',
 decjan:'Wordfence Dec 15–Jan 15 high-threat window: only the seven high-threat classes survive Cog 4’s fail-closed scope gate.',
 'rest-api':'Only register_rest_route endpoints: broken access control, SSRF, stored/reflected XSS on REST callbacks.',
 ajax:'Only wp_ajax_* / admin_post_* handlers: auth bypass, CSRF, arbitrary options update, file upload/delete via AJAX.',
 shortcode:'Only add_shortcode handlers: stored/reflected/DOM XSS and missing auth around shortcode output.',
 'file-ops':'Upload/read/delete & traversal sinks: arbitrary file upload, LFI, path traversal, command injection.',
 database:'$wpdb layer only: SQL injection via unprepared queries plus the auth checks around them.',
 auth:'Auth bypass & privilege escalation paths: missing capability checks, broken access control, session issues.',
 xss:'Stored / reflected / DOM XSS: unescaped output of user-controlled data anywhere it lands.',
 deserialization:'unserialize() and PHP object injection paths, up to RCE / command injection sinks.',
};
const MODE_STOPS={full:'cog6 (full export)',quick:'cog4 (gates only — fast)','rest-api':'cog5',ajax:'cog5',shortcode:'cog5','file-ops':'cog5',database:'cog5',auth:'cog5',xss:'cog5',deserialization:'cog5',decjan:'cog6 (full export)'};
const MODE_ENGINES={
 full:['echograph','phpstan','psalm','opengrep','phpworker','cpg'],
 quick:[], decjan:['opengrep','phpworker','cpg'],
 'rest-api':['opengrep','phpworker','cpg'], ajax:['opengrep','phpworker','cpg'],
 shortcode:['opengrep','phpworker','cpg'], 'file-ops':['psalm','opengrep','phpworker','cpg'],
 database:['psalm','phpstan','opengrep','phpworker','cpg'], auth:['opengrep','phpworker','cpg'],
 xss:['psalm','opengrep','phpworker','cpg'], deserialization:['psalm','phpstan','opengrep','phpworker','cpg'],
};
let engineState={};
ENGINES.forEach(e=>engineState[e.id]={on:MODE_ENGINES.full.includes(e.id)});

function renderEngines(){
 $('#engineList').innerHTML=ENGINES.map(e=>{
   const st=engineState[e.id];
   return `<div class="engine ${st.on?'on':'off'}" data-engine="${e.id}">
     <div class="engine-h"><div><b style="color:${e.color}">● ${esc(e.name)}</b> <code>${e.flag}</code>
       <span class="info-dot" tabindex="0" data-tip="${esc(e.tip)}">i</span></div>
       <label class="switch" data-tip="Turn ${esc(e.name)} on or off for this run."><input type="checkbox" data-eng-toggle="${e.id}" ${st.on?'checked':''}><i></i></label></div>
     <p class="help">${esc(e.desc)}</p>
   </div>`}).join('');
}
function setEnginesFromMode(mode){
 const ids=MODE_ENGINES[mode]||[];
 ENGINES.forEach(e=>engineState[e.id].on=ids.includes(e.id));
 if(mode==='quick')engineState.echograph.on=false;
 renderEngines();renderFocusChips();
}
function applyPreset(p){
 $$('#presets .preset').forEach(b=>b.classList.toggle('active',b.dataset.preset===p));
 if(p==='quick'){$('#fMode').value='quick';setEnginesFromMode('quick');$('#fStop').value=MODE_STOPS.quick}
 else if(p==='full'){$('#fMode').value='full';setEnginesFromMode('full');$('#fStop').value=MODE_STOPS.full}
 else{$('#fMode').value='full';setEnginesFromMode('full')}
 $('#modeHelp').textContent=MODE_INFO[$('#fMode').value]||'';
 updateCmd();
}
$('#presets').addEventListener('click',e=>{const b=e.target.closest('[data-preset]');if(b)applyPreset(b.dataset.preset)});
$('#engineList').addEventListener('change',e=>{
 const t=e.target.closest('[data-eng-toggle]');if(!t)return;
 engineState[t.dataset.engToggle].on=t.checked;
 $$('#presets .preset').forEach(b=>b.classList.toggle('active',b.dataset.preset==='custom'));
 renderEngines();updateCmd();
});
// S10: focus shortcuts map to real scan modes (no per-engine rule input exists in the CLI).
const FOCUS_SHORTCUTS=[['ajax','AJAX handlers'],['rest-api','REST routes'],['xss','XSS'],['database','Database / $wpdb'],['auth','Auth & privilege'],['file-ops','File operations']];
function renderFocusChips(){
 if(!$('#focusChips'))return;
 const cur=$('#fMode').value;
 $('#focusChips').innerHTML=FOCUS_SHORTCUTS.map(function(x){var m=x[0],label=x[1];return '<button type="button" class="chip '+(cur===m?'active':'')+'" data-focus-mode="'+m+'" data-tip="Sets scan mode to '+m+' -- a real CLI input (--scan-mode '+m+').">'+esc(label)+'</button>'}).join('');
}
$('#focusChips').addEventListener('click',function(e){
 const c=e.target.closest('[data-focus-mode]');if(!c)return;
 $('#fMode').value=c.dataset.focusMode;
 $('#fMode').dispatchEvent(new Event('change'));
});

$('#fMode').addEventListener('change',()=>{
 const m=$('#fMode').value;
 $('#modeHelp').textContent=MODE_INFO[m]||'';
 setEnginesFromMode(m);
 if(MODE_STOPS[m])$('#fStop').value=MODE_STOPS[m];
 $$('#presets .preset').forEach(b=>b.classList.toggle('active',b.dataset.preset===(m==='quick'?'quick':m==='full'?'full':'custom')));
 updateCmd();
});
function enabledEngines(){return ENGINES.filter(e=>engineState[e.id].on)}
function cmdText(){
 const stop=$('#fStop').value.split(' ')[0];
 const isBatch=targetType==='repo'||targetType==='zip-folder';
 let parts=isBatch?[`Batch preview: run each immediate *.zip in "${$('#fTarget').value||'<target>'}" separately`,`python -m wp_audit_harness --plugin-zip "<plugin>.zip" --out-dir "${$('#fOut').value||'<out>'}/<plugin>"`]:[`python -m wp_audit_harness --${targetType} "${$('#fTarget').value||'<target>'}" --out-dir "${$('#fOut').value||'<out>'}"`];
 if(isBatch)parts.push(`# Batch limit: ${Number($('#fMax')?.value||50)} ZIP(s)`);
 if($('#fOffline').checked)parts.push('--offline');
 parts.push(`--scan-mode ${$('#fMode').value}`);
 const eng=enabledEngines().filter(e=>e.flag.startsWith('--'));
 if($('#fMode').value===''){ eng.forEach(e=>parts.push(e.flag)); }
 parts.push('--triage-mode '+($('#fTriage')?.value||'real'));
 // Real CLI: --scan-mode overrides engine flags + stop-after + tokens. Show the truth, note the override.
 const modeStop=(MODE_STOPS[$('#fMode').value]||'').split(' ')[0];
 const effStop=modeStop||stop;
 parts.push(`--stop-after ${stop}`);

 let txt=parts.join(' ');
 txt+='\n# NOTE: in the real CLI, --scan-mode overrides stop-after ('+effStop+'), token budget and engine selection above.\n# Toggling engines only takes effect per-scan when no preset is forced (Custom/"" mode). CPG is preset-controlled.\n# Semgrep runs through the OpenGrep (--run-opengrep) bridge.';
 return txt;
}
function updateCmd(){$('#cmdPreview').textContent=cmdText()}
['fTarget','fOut','fStop','fOffline','fTriage','fMax'].forEach(id=>{document.addEventListener('input',e=>{if(e.target.id===id)updateCmd()})});
renderEngines();renderFocusChips();$('#modeHelp').textContent=MODE_INFO.full;updateCmd();
// --- simulated run (replace with backend WS stream) ---
// build the simulated script from enabled engines only
function buildScript(engines){
 const s=[
  ['cog1','info','[DEMO] Intake opened target — canonicalizing source, filtering noise…'],
  ['cog1','ok','Provenance recorded. Artifact history sealed.'],
  ['cog2','info','Eligibility policy applied (fail-closed defaults).'],
  ['cog2','ok','In scope. No exclusion policy hit.'],
  ['cog3','info','Building PHP graph — hooks & call relationships into SQLite…'],
 ];
 if(engines.some(e=>e.id==='cpg'))s.push(['cog3','ok','CPG built: input→sink reachability paths indexed.']);
 s.push(['cog3','warn','12 files hit parser limits; coverage flagged, not hidden.']);
 s.push(['cog4','info',`Running deterministic gates (${engines.length?engines.map(e=>e.name).join(' + '):'builtin only'})…`]);
 engines.forEach(e=>{
   s.push(['cog4','info','[DEMO] '+e.name+' would run here ('+e.flag+') - simulated, no real result.']);
 });
 if(!engines.length)s.push(['cog4','warn','No optional engines — builtin gates only (quick preset).']);
 s.push(['cog4','ok','Same-sink findings deduped: OPEN primary + MERGED corroboration.']);
 if($('#fStop').value.startsWith('cog4')){
   s.push(['cog4','ok','Stopped after Cog 4 by request — no triage/export.']);
 }else{
   s.push(['cog5','info','Triaging candidates against evidence & dedupe…']);
   s.push(['cog5','ok','Unknowns parked for human review (never auto-promoted).']);
   s.push(['cog6','info','Exporting SARIF + JSONL remediation packet…']);
   s.push(['cog6','ok','Run complete. Receipts sealed.']);
 }
 return s;
}
const SCRIPT_OLD=[
 ['cog1','info','[DEMO] Intake opened target — canonicalizing source, filtering noise…'],
 ['cog1','ok','Provenance recorded. Artifact history sealed.'],
 ['cog2','info','Eligibility policy applied (fail-closed defaults).'],
 ['cog2','ok','In scope. No exclusion policy hit.'],
 ['cog3','info','Building PHP graph — hooks & call relationships into SQLite…'],
 ['cog3','warn','12 files hit parser limits; coverage flagged, not hidden.'],
 ['cog4','info','Running deterministic gates…'],
 ['cog4','ok','EchoGraph: 1 unauthenticated update_option path (deduped → OPEN).'],
 ['cog4','warn','PHP worker not enabled — slice coverage reduced.'],
 ['cog5','info','Triaging candidates against evidence & dedupe…'],
 ['cog5','ok','Unknowns parked for human review (never auto-promoted).'],
 ['cog6','info','Exporting SARIF + JSONL remediation packet…'],
 ['cog6','ok','Run complete. Receipts sealed.'],
];
const FINDINGS=[
 ['critical','Unauthenticated update_option via nopriv AJAX','cog4/echograph_candidates.jsonl'],
 ['high','Missing capability check on settings handler','cog4 gate receipt'],
 ['medium','Unescaped output in admin notice','cog5 triage queue'],
];
function logLine(cls,msg){
 const el=$('#eventLog');const t=new Date().toLocaleTimeString([],{hour12:false});
 el.insertAdjacentHTML('beforeend',`<div><span class="t">${t}</span> <span class="${cls}">●</span> ${esc(msg)}</div>`);
 el.scrollTop=el.scrollHeight;
}
function setStage(idx,failed=-1){
 const done=failed>=0?COGS.length-1:idx-1;
 $('#pipeline').innerHTML=pipelineHTML(idx,idx-1,failed);
 $('#watchPipeline').innerHTML=pipelineHTML(idx,idx-1,failed);
 const pct=Math.round(((idx+ (failed>=0?0:0.5))/COGS.length)*100);
 $('#progBar').style.width=Math.min(100,pct)+'%';$('#progLabel').textContent=Math.min(100,pct)+'% complete';
}
function stopRun(finish=true){
 timers.forEach(clearTimeout);timers=[];clearInterval(elapsedTimer);
 if(running&&finish){
   running.status='completed';running.dur=fmtDur(Date.now()-startTs);running.findings=FINDINGS.length;
   state.scans=scans;save();
 }
 running=null;$('#liveDot').classList.add('hidden');renderAll();
}
function fmtDur(ms){const s=Math.floor(ms/1000);return `${String(Math.floor(s/60)).padStart(2,'0')}m ${String(s%60).padStart(2,'0')}s`}

// --- real backend wiring (used when Settings has a backend URL) ---
function apiBase(){return (state.settings?.apiUrl||state.api||'').replace(/\/$/,'')}
function apiToken(){return sessionStorage.getItem('eg_token')||state.settings?.token||''}
let ws=null;
function connectWS(){
  if(ws && ws.readyState===1) return;
  const base=apiBase(); if(!base) return;
  const tk=apiToken(); const url=base.replace(/^http/,'ws')+'/ws/scans'+(tk?('?token='+encodeURIComponent(tk)):'');
  try{
    ws=new WebSocket(url);
    ws.onmessage=ev=>{
      let m; try{m=JSON.parse(ev.data)}catch{return}
      if(m.type==='event'){ logLine(m.level==='err'?'err':m.level==='warn'?'warn':m.level==='ok'?'ok':'info', m.message||''); if(typeof m.stage==='number'){running.stage=m.stage; setStage(m.stage);} }
      if(m.type==='stage'){ running.stage=m.stage; setStage(m.stage); }
      if(m.type==='done'){
        $('#watchBadge').textContent=(m.status||'done').toUpperCase(); $('#watchBadge').className='badge '+(m.status==='failed'?'fail':m.status==='completed'?'run':'part');
        $('#progBar').style.width='100%'; $('#progLabel').textContent='100% complete';
        logLine(m.status==='failed'?'err':'ok', '✓ '+m.status+' (exit '+ (m.exit_code??'') +')');
        (m.findings||[]).forEach((f,i)=>{ $('#findCount').textContent=i+1;
          $('#watchFindings').insertAdjacentHTML('afterbegin', `<div class="item"><div><b>${esc(f.title||'finding')}</b><small>${esc(f.source||'')}</small></div><span class="sev ${esc(f.severity||'info')}">${esc((f.severity||'info').toUpperCase())}</span></div>`); });
        if((m.findings||[]).length) $('#watchFindings').querySelector('.muted')?.remove();
        showDegraded(m); running.status=m.status; running.findings=(m.findings||[]).length; running.dur=fmtDur(Date.now()-startTs);
        state.scans=scans; save(); const dur=running.dur; stopRun(false); renderAll();
        toast(`Scan ${running.id} ${m.status} (${dur})`); notifyDone('EchoGraph scan '+m.status, `${running.id} · ${running.findings} findings`);
      }
    };
    ws.onopen=()=>{ $('#healthText').textContent='Backend online'; $('#healthPill').classList.add('ok'); };
    ws.onerror=()=>{};
  }catch(e){ /* fall back to simulation */ }
}
async function submitReal(scan){
  const base=apiBase();
  const payload={ target:$('#fTarget').value.trim(), target_type:targetType, out_dir:$('#fOut').value.trim()||'./wp_audit_out/run-001',
    max_plugins:Number($('#fMax')?.value)||50,
    mode:$('#fMode').value, stop_after:$('#fStop').value.split(' ')[0],
    engines:enabledEngines().map(e=>({id:e.id,on:true,focus:[]})),
    triage_mode:($('#fTriage')?.value||'real'), offline:$('#fOffline').checked };
  const headers={'Content-Type':'application/json'}; const tk=apiToken(); if(tk)headers['x-token']=tk;
  const r=await fetch(base+'/api/scans',{method:'POST',headers,body:JSON.stringify(payload)});
  if(!r.ok) throw new Error('HTTP '+r.status+' '+await r.text().catch(()=>''));
  return r.json();
}

async function hydrateTrove(){
  const base=apiBase(); if(!base) return false;
  try{
    const headers={}; const tk=apiToken(); if(tk) headers['x-token']=tk;
    const r=await fetch(base+'/api/trove',{headers}); if(!r.ok) return false;
    const recs=await r.json(); if(!Array.isArray(recs)) return false;
    const byId=new Map(scans.map(s=>[s.id,s]));
    for(const rec of recs){ if(!rec || !rec.id) continue;
      const norm={...rec, at:rec.at||rec.stored_at||'', dur:rec.dur||'', findings:(typeof rec.findings==='number'?rec.findings:(Array.isArray(rec.findings_list)?rec.findings_list.length:0))};
      byId.set(rec.id, norm); }
    scans=[...byId.values()];
    scans.sort((a,b)=>String(b.stored_at||b.at||'').localeCompare(String(a.stored_at||a.at||'')));
    state.scans=scans; try{save();}catch(e){}
    if(typeof renderTrove==='function') renderTrove();
    if(typeof renderAll==='function') renderAll();
    return true;
  }catch(e){ return false; }
}
$('#scanForm').addEventListener('submit',async e=>{
 e.preventDefault();
 const target=$('#fTarget').value.trim()||'plugin';
 const scan={id:'EG-'+String(42+scans.length).padStart(4,'0'),target,mode:$('#fMode').value,status:'running',findings:0,at:'Just now',dur:'—',engines:enabledEngines().map(e=>e.name)};
 scans.unshift(scan);running={...scan,stage:0};
 $('#eventLog').innerHTML='';$('#watchFindings').innerHTML='<p class="muted">Waiting for Cog 4…</p>';$('#findCount').textContent='0';
 $('#watchTitle').textContent=`${scan.id} — ${target}`;$('#watchSub').textContent=`mode ${scan.mode} · engines: ${enabledEngines().map(e=>e.name).join(', ')||'builtin only'} · DEMO simulation (no backend)`;
 $('#watchBadge').textContent='RUNNING';$('#watchBadge').className='badge run';$('#liveDot').classList.remove('hidden');
 goto('watch');renderAll();
 if(apiBase()){ try{ connectWS(); logLine('info','Connected to backend — submitting real scan…'); const created=await submitReal(scan); logLine('ok','Backend accepted scan '+created.id); scans[0].id=created.id; renderAll(); }catch(err){ logLine('err','Backend submit failed: '+err.message+' — falling back to simulation'); }
   // when backend is live we still run the local script only if WS silent? backend drives UI via WS; skip sim:
   if(apiBase()){ startTs=Date.now(); elapsedTimer=setInterval(()=>{$('#elapsed').textContent=fmtDur(Date.now()-startTs).replace('m ',':')},500); return; } }
 if(!apiBase()){startTs=Date.now();elapsedTimer=setInterval(()=>{$('#elapsed').textContent=fmtDur(Date.now()-startTs).replace('m ',':')},500);}
 let delay=400, found=0;
 const SCRIPT=buildScript(enabledEngines());
 SCRIPT.forEach(([cog,cls,msg],i)=>{
   timers.push(setTimeout(()=>{
     const idx=COGS.findIndex(c=>c.id===cog);running.stage=idx;setStage(idx);
     logLine(cls==="ok"?"ok":cls,msg);
     if(cog==='cog4'&&cls==='ok'){
       FINDINGS.forEach((f,j)=>{timers.push(setTimeout(()=>{
         found++;$('#findCount').textContent=found;
         $('#watchFindings').insertAdjacentHTML('afterbegin',`<div class="item"><div><b>${esc(f[1])}</b><small>${esc(f[2])}</small></div><span class="sev ${f[0]}">${f[0].toUpperCase()}</span></div>`);
         if(found===1)$('#watchFindings').querySelector('.muted')?.remove();
       },350*(j+1)))});
     }
   },delay));
   delay+=850;
 });
 timers.push(setTimeout(()=>{
   setStage(5);$('#progBar').style.width='100%';$('#progLabel').textContent='100% complete';
   $('#watchBadge').textContent='COMPLETED';$('#watchBadge').className='badge run';
   logLine('ok','✓ Scan finished — view receipts in Scans.');
   const dur=fmtDur(Date.now()-startTs);
   setTimeout(()=>{stopRun(true);toast(`Scan ${scan.id} completed (${dur}) — ${FINDINGS.length} findings`); notifyDone('EchoGraph scan complete', `${scan.id} · ${FINDINGS.length} findings · ${dur}`);renderAll();$('#watchPipeline').innerHTML=pipelineHTML(-1,5)},700);
 },delay+400));
});
$('#clearLog').addEventListener('click',()=>{$('#eventLog').innerHTML=''});

// --- scans table ---
function renderScanTable(){
 const q=($('#scanSearch')?.value||'').toLowerCase(), f=$('#scanFilter')?.value||'';
 const rows=scans.filter(s=>(!f||s.status===f)&&(!q||`${s.id} ${s.target} ${s.mode} ${s.status}`.toLowerCase().includes(q)));
 $('#scanTableWrap').innerHTML=rows.length?`<table><thead><tr><th>ID</th><th>Target</th><th>Mode</th><th>Status</th><th>Findings</th><th>When</th><th></th></tr></thead><tbody>${rows.map(s=>`<tr><td><b>${esc(s.id)}</b></td><td>${esc(s.target)}</td><td>${esc(s.mode)}</td><td><span class="badge ${s.status==='failed'?'fail':s.status==='running'?'run':s.status==='completed_partial'?'part':''}">${esc(s.status.toUpperCase())}</span></td><td>${s.findings}</td><td class="muted">${esc(s.at)} · ${esc(s.dur)}</td><td><button class="ghost small" data-watch="${esc(s.id)}">Watch</button></td></tr>`).join('')}</tbody></table>`:'<p class="muted">No scans match.</p>';
}
['scanSearch','scanFilter'].forEach(id=>document.addEventListener('input',e=>{if(e.target.id===id)renderScanTable()}));
document.addEventListener('click',e=>{const b=e.target.closest('[data-watch]');if(b){goto('watch');toast('Showing '+b.dataset.watch+' — start a new scan to stream it live')}});
$('#exportBtn').addEventListener('click',()=>{
 const blob=new Blob([JSON.stringify(scans,null,2)],{type:'application/json'});
 const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='echograph-scans.json';a.click();toast('Exported scan history');
});


// --- Vault / trove (findings, survivors, graphs, version diff) ---
let troveDetailId = null;
function scanSlug(s){ return (s.summary?.plugin_slug || s.target || '').toString().split(/[\\/]/).pop().replace(/\.zip$/i,'') || 'unknown'; }
function scanVer(s){ return s.summary?.plugin_version || '—'; }
function scanCounts(s){
  const c = s.summary?.counts || {};
  return {
    files: c.files_ingested ?? s.files ?? null,
    nodes: c.graph_nodes ?? null, edges: c.graph_edges ?? null, paths: c.graph_paths ?? null,
    open: c.open_paths_after_cog4 ?? s.findings ?? 0,
    killed: c.killed_paths ?? null, merged: c.merged_duplicate_paths ?? null,
  };
}
function degradedInfo(s){const sum=(s&&s.summary)||{};const rr=(s&&s.run_receipt_summary)||{};const d=(sum.degraded!==undefined&&sum.degraded!==null)?sum.degraded:rr.degraded;const reasons=sum.degraded_reasons||rr.degraded_reasons||[];const label=sum.degraded_label||rr.degraded_label||'';return (d===true||d==='true')?{label:label,reasons:Array.isArray(reasons)?reasons:[reasons]}:null}
function showDegraded(m){const b=$('#degradedBanner');if(!b)return;const di=degradedInfo(m);if(di){b.textContent='DEGRADED RUN'+(di.label?' — '+di.label:'')+(di.reasons.length?' — '+di.reasons.join('; '):'');b.classList.remove('hidden')}else{b.classList.add('hidden')}}
function scanFindings(s){
  if(Array.isArray(s.findings_paths) && s.findings_paths.length) return s.findings_paths.map(function(p){return {severity:'high',title:(p.class_id||'path')+' — '+(p.sink||'')+' ('+(p.file||'')+':'+(p.line||'')+')',source:'gates.db OPEN path',class_id:p.class_id,sink:p.sink,file:p.file,line:p.line}});
  if(Array.isArray(s.findings_list) && s.findings_list.length) return s.findings_list;
  if(Array.isArray(s.findings) && s.findings.length && typeof s.findings[0]==='object') return s.findings;
  // demo-mode fallback derived from counts
  const c = scanCounts(s);
  const out = [];
  if(c.open) out.push({severity:'high', title:`${c.open} OPEN path(s) after Cog 4 gates`, source:'cog4 summary (demo/local)'});
  if(c.killed) out.push({severity:'info', title:`${c.killed} path(s) killed by fail-closed gates`, source:'cog4 summary'});
  return out;
}
function renderTroveKpis(){
  const total = scans.length;
  const open = scans.reduce((a,s)=>a+(scanCounts(s).open||0),0);
  const killed = scans.reduce((a,s)=>a+(scanCounts(s).killed||0),0);
  const slugs = new Set(scans.map(scanSlug)).size;
  $('#troveKpis').innerHTML = [
    ['🗄', total, 'Scans stored',''],['⚑', open, 'Open paths (survivors)','red'],
    ['✕', killed, 'Killed by gates','amber'],['🧩', slugs, 'Distinct plugins','vio'],
  ].map(([i,v,l,c])=>`<div class="kpi ${c}"><span>${i} ${l}</span><b>${v}</b><span>persistent trove index</span></div>`).join('');
  $('#troveCount').textContent = total;
}
function troveFiltered(){
  const q = ($('#troveSearch')?.value||'').toLowerCase(), f = $('#troveFilter')?.value||'';
  return scans.filter(s=>($('#troveShowDemo')?.checked||s.source!=='demo')&&(!f||s.status===f)&&(!q||`${s.id} ${s.target} ${scanSlug(s)} ${scanVer(s)} ${s.mode} ${s.status}`.toLowerCase().includes(q)));
}
function renderTroveList(){
  const rows = troveFiltered();
  $('#troveList').innerHTML = rows.length ? rows.map(s=>{
    const c = scanCounts(s);
    return `<div class="item" style="cursor:pointer;${s.id===troveDetailId?'background:#12233f;border-radius:10px;padding-left:.6rem;padding-right:.6rem':''}" data-trove-pick="${esc(s.id)}">
      <div><b>${esc(s.id)}</b> · ${esc(scanSlug(s))} <span class="muted">v${esc(scanVer(s))}</span>
        <small>${esc(s.at||'')} · mode ${esc(s.mode)} · ${s.engines?.length?esc(s.engines.join(', ')):'builtin'} · open ${c.open}${c.killed!=null?' · killed '+c.killed:''}</small></div>
      <span class="badge ${s.status==='failed'?'fail':s.status==='running'?'run':s.status==='completed_partial'?'part':''}">${esc((s.status||'').toUpperCase())}</span></div>`;
  }).join('') : '<p class="muted">No scans in the trove match. Run a scan and it lands here automatically.</p>';
}
function barChart(el, data, color){
  // data: [label, value][]
  const max = Math.max(1, ...data.map(d=>d[1]));
  el.innerHTML = data.map(([l,v])=>`
    <div style="display:flex;align-items:center;gap:.6rem;margin:.35rem 0">
      <span style="width:130px;color:var(--mut);font-size:.82rem">${esc(l)}</span>
      <div style="flex:1;height:14px;background:#081120;border:1px solid var(--line);border-radius:999px;overflow:hidden">
        <div style="height:100%;width:${Math.round(100*v/max)}%;background:${color};border-radius:999px;transition:width .6s"></div></div>
      <b style="width:44px;text-align:right">${v??'—'}</b></div>`).join('');
}
function graphSVG(s){
  const c = scanCounts(s);
  const nodes = [
    ['Plugin', scanSlug(s)+' v'+scanVer(s), '#2dd4bf'],
    ['Graph', `${c.nodes??'—'} nodes · ${c.edges??'—'} edges`, '#22d3ee'],
    ['Paths', `${c.paths??'—'} candidate paths`, '#818cf8'],
    ['Survivors', `${c.open} OPEN`, '#fb7185'],
    ['Killed', `${c.killed??'—'} by gates`, '#fbbf24'],
  ];
  const W=480,H=64*nodes.length+20; let edges='', circles='';
  nodes.forEach((n,i)=>{
    const x=90, y=40+i*64;
    if(i) edges+=`<line x1="${x}" y1="${y-64}" x2="${x}" y2="${y}" stroke="#2dd4bf" stroke-opacity=".45" stroke-width="2"/>`;
    circles+=`<circle cx="${x}" cy="${y}" r="17" fill="${n[2]}22" stroke="${n[2]}" stroke-width="2"/>
      <text x="${x+26}" y="${y-2}" fill="#e6eefc" font-size="13" font-weight="700">${esc(n[0])}</text>
      <text x="${x+26}" y="${y+16}" fill="#8aa0c2" font-size="11">${esc(n[1])}</text>`;
  });
  return `<svg viewBox="0 0 ${W} ${H}" style="width:100%;max-width:520px" role="img" aria-label="Scan graph">${edges}${circles}</svg>`;
}
function renderScanDetail(){
  const s = scans.find(x=>x.id===troveDetailId);
  if(!s){ $('#scanDetail').innerHTML='<p class="muted">Select a scan on the left to see its charts, findings and artifacts.</p>'; $('#scanDetailBadge').textContent='—'; return; }
  const c = scanCounts(s), finds = scanFindings(s);
  $('#scanDetailTitle').textContent = `${s.id} — ${scanSlug(s)} v${scanVer(s)}`;
  $('#scanDetailBadge').textContent = (s.status||'').toUpperCase();
  $('#scanDetailBadge').className = 'badge '+(s.status==='failed'?'fail':s.status==='running'?'run':s.status==='completed_partial'?'part':'');
  $('#scanDetail').innerHTML = `
    <div class="stat-row"><span>Target</span><b style="color:var(--txt)">${esc(s.target)}</b></div>
    <div class="stat-row"><span>Mode / engines</span><b>${esc(s.mode)} · ${esc((s.engines||[]).join(', ')||'builtin')}</b></div>
    <div class="stat-row"><span>When</span><b>${esc(s.at||'')} · ${esc(s.dur||'')}</b></div>
    <p class="section-tag">PIPELINE GRAPH — THIS SCAN</p>${graphSVG(s)}
    <p class="section-tag">COUNTS</p><div id="scanBars"></div>
    <p class="section-tag">FINDINGS &amp; SURVIVORS (${finds.length})</p>
    ${finds.length?finds.map(f=>`<div class="item"><div><b>${esc(f.title||'finding')}</b><small>${esc(f.source||'')}</small></div><span class="sev ${esc(f.severity||'info')}">${esc((f.severity||'info').toUpperCase())}</span></div>`).join(''):'<p class="muted">No findings recorded for this scan.</p>'}
    ${s.out_dir||s.summary?`<p class="section-tag">ARTIFACTS</p><p class="tiny">Output: <code>${esc(s.out_dir||'—')}</code> · summary counts, cog4_summary.json, receipts and SARIF/JSONL live there. Backend mode serves them from the trove folder.</p>`:''}
  `;
  const _di=degradedInfo(s); if((s.summary?.triage_mode||s.triage_mode)==='mock'){$('#scanDetail').insertAdjacentHTML('afterbegin','<div class="banner degraded">MOCK TRIAGE — dry run only; never treat as confirmed findings.</div>')} if(_di){$('#scanDetail').insertAdjacentHTML('afterbegin','<div class="banner degraded">DEGRADED RUN'+(_di.label?' — '+esc(_di.label):'')+(_di.reasons.length?' — '+esc(_di.reasons.join('; ')):'')+'</div>')} if(Array.isArray(s.findings_paths)&&s.findings_paths.length){$('#scanDetail').insertAdjacentHTML('beforeend','<p class="section-tag">OPEN PATHS FROM gates.db ('+s.findings_paths.length+')</p>'+s.findings_paths.map(function(p){return '<div class="item"><div><b>'+esc(p.class_id||'')+'</b><small>'+esc(p.sink||'')+' — '+esc(p.file||'')+':'+esc(p.line)+'</small></div><span class="sev high">'+esc(p.status||'OPEN')+'</span></div>'}).join(''))} barChart($('#scanBars'), [['Files ingested',c.files],['Graph nodes',c.nodes],['Graph edges',c.edges],['Candidate paths',c.paths],['OPEN survivors',c.open],['Killed paths',c.killed],['Merged dupes',c.merged]].filter(d=>d[1]!=null), 'linear-gradient(90deg,var(--teal),var(--cyan))');
}
function fitKey(f){ if(f.class_id||f.file) return [f.class_id||'',f.sink||f.title||'',f.file||'',f.line||''].join('|').toLowerCase(); return (f.title||'').replace(/\s*\d+\s*OPEN.*$/,'').replace(/\s*\d+.*$/,'').trim().toLowerCase(); }
function renderDiffOptions(){
  const opts = scans.map(s=>`<option value="${esc(s.id)}">${esc(s.id)} — ${esc(scanSlug(s))} v${esc(scanVer(s))} (${esc(s.mode)}, ${esc(s.status)})</option>`).join('');
  const keepA = $('#diffA').value, keepB = $('#diffB').value;
  $('#diffA').innerHTML = opts || '<option>No scans yet</option>';
  $('#diffB').innerHTML = opts || '<option>No scans yet</option>';
  if(keepA) $('#diffA').value = keepA;
  if(keepB) $('#diffB').value = keepB;
  if(!keepB && scans.length>1) $('#diffB').value = scans[0].id;
  if(!keepA && scans.length>1) $('#diffA').value = scans[1].id;
}
$('#diffBtn')?.addEventListener('click', ()=>{
  const a = scans.find(s=>s.id===$('#diffA').value), b = scans.find(s=>s.id===$('#diffB').value);
  const out = $('#diffOut');
  if(!a||!b){ out.innerHTML='<p class="muted">Pick two scans first.</p>'; return; }
  if(a.id===b.id){ out.innerHTML='<p class="muted">Pick two different scans to compare.</p>'; return; }
  const fa = scanFindings(a), fb = scanFindings(b);
  const ka = new Set(fa.filter(f=>(f.severity||'info')!=='info').map(fitKey));
  const kb = new Set(fb.filter(f=>(f.severity||'info')!=='info').map(fitKey));
  const isNewApi = apiBase();
  const ca = scanCounts(a), cb = scanCounts(b);
  const line=(label,x,y)=>`<div class="stat-row"><span>${label}</span><b>${x} → ${y} (${y-x>=0?'+':''}${y-x})</b></div>`;
  const list=(arr,t)=>arr.length?`<p class="section-tag">${t} (${arr.length})</p>`+arr.map(k=>`<div class="item"><div><b>${esc(k)}</b></div></div>`).join(''):`<p class="tiny">${t}: none</p>`;
  out.innerHTML = `
    <p class="help">Comparing <b>${esc(a.id)}</b> (${esc(scanSlug(a))} v${esc(scanVer(a))}, ${esc(a.mode)}) → <b>${esc(b.id)}</b> (${esc(scanSlug(b))} v${esc(scanVer(b))}, ${esc(b.mode)})${scanSlug(a)!==scanSlug(b)?' — <b>different plugins</b>, treat as informational':''}. ${isNewApi?'Backend data.':'Local demo data — connect the backend for real file-level diffs.'}</p>
    ${line('Files ingested', ca.files??0, cb.files??0)}
    ${line('Graph nodes', ca.nodes??0, cb.nodes??0)}
    ${line('OPEN survivors', ca.open||0, cb.open||0)}
    ${line('Killed paths', ca.killed??0, cb.killed??0)}
    ${line('Merged duplicates', ca.merged??0, cb.merged??0)}
    ${list([...kb].filter(k=>!ka.has(k)),'NEW in newer scan')}
    ${list([...ka].filter(k=>!kb.has(k)),'FIXED / gone in newer scan')}
    ${list([...ka].filter(k=>kb.has(k)),'SHARED (still open in both)')}`;
});
function renderFindTable(){
  const q = ($('#findSearch')?.value||'').toLowerCase(), sev = $('#findSev')?.value||'';
  const all = [];
  scans.forEach(s=>scanFindings(s).forEach(f=>all.push({...f, scan:s.id, slug:scanSlug(s), ver:scanVer(s)})));
  const rows = all.filter(f=>(!sev||f.severity===sev)&&(!q||`${f.title} ${f.source} ${f.scan}`.toLowerCase().includes(q)));
  $('#findTableWrap').innerHTML = rows.length ? `<table><thead><tr><th>Severity</th><th>Finding</th><th>Source</th><th>Scan</th><th>Plugin</th></tr></thead><tbody>
    ${rows.map(f=>`<tr><td><span class="sev ${esc(f.severity||'info')}">${esc((f.severity||'info').toUpperCase())}</span></td><td>${esc(f.title||'')}</td><td class="muted">${esc(f.source||'')}</td><td><button class="ghost small" data-trove-pick="${esc(f.scan)}">${esc(f.scan)}</button></td><td>${esc(f.slug)} <span class="muted">v${esc(f.ver)}</span></td></tr>`).join('')}</tbody></table>`
    : '<p class="muted">No findings match. Run a scan — its findings land in the trove automatically.</p>';
}
function renderTrove(){
  renderTroveKpis(); renderTroveList(); renderScanDetail(); renderDiffOptions(); renderFindTable();
}
document.addEventListener('click', e=>{
  const p = e.target.closest('[data-trove-pick]');
  if(p){ troveDetailId = p.dataset.trovePick; renderTroveList(); renderScanDetail(); goto('trove'); }
});
['troveSearch','troveFilter','troveShowDemo','findSearch','findSev'].forEach(id=>document.addEventListener('input', e=>{ if(e.target.id===id){ if(id.startsWith('trove')) renderTroveList(); else renderFindTable(); } }));
$('#troveExport')?.addEventListener('click', ()=>{
  const blob = new Blob([JSON.stringify({exportedAt:new Date().toISOString(), scans:scans.map(s=>({...s, findings:scanFindings(s)}))},null,2)],{type:'application/json'});
  const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download='echograph-trove.json'; a.click(); toast('Trove exported');
});
// --- settings (persisted in state.settings) ---
state.settings = state.settings || {};
let S = state.settings;
function applySettingsToForm(){
  $('#apiUrl').value = S.apiUrl||''; $('#apiToken').value=''; $('#apiRemember').checked=!!S.apiRemember;
  $('#connStatus').textContent = S.apiUrl ? 'Configured' : 'Demo mode';
  $('#connMode').textContent = S.backendMode||'—';
  $('#connLast').textContent = S.lastHealth||'never';
  $('#setMode').value = S.defMode||'full';
  $('#setStop').value = S.defStop||'cog6 (full export)';
  $('#setOut').value = S.defOut||'.\\wp_audit_out\\run-001';
  $('#setTimeout').value = S.timeout||300;
  $('#setBudget').value = S.budget||'100k (full)';
  $('#setOffline').checked = S.offline!==false;
  $('#setDedupe').checked = S.dedupe!==false;
  $('#setNotifyDone').checked = S.notifyDone!==false;
  $('#setNotifyCrit').checked = S.notifyCrit!==false;
  $('#setSound').checked = !!S.sound;
  $('#setToasts').checked = S.toasts!==false;
  $('#setAccent').value = S.accent||'teal';
  $('#setSonar').checked = S.sonar!==false;
  $('#setGlow').checked = S.glow!==false;
  $('#setReduced').checked = !!S.reduced;
  $('#setName').value = S.displayName||'';
  $('#whoEmail2').textContent = state.user||'—'; const _wb=$('#whoWs'); if(_wb)_wb.textContent=S.apiUrl||'demo shell (browser only)';
  $('#storedCount').textContent = scans.length;
  if(S.apiUrl && !$('#healthText').textContent.includes('online')) $('#healthText').textContent='Backend configured';
}
function applyAppearance(){
  const acc=S.accent||'teal';
  const map={teal:['#2dd4bf','#22d3ee'],violet:['#818cf8','#a78bfa'],amber:['#fbbf24','#fb923c'],rose:['#fb7185','#f472b6']};
  document.documentElement.style.setProperty('--teal',map[acc][0]);
  document.documentElement.style.setProperty('--cyan',map[acc][1]);
  $('#sonarBg').style.display = S.sonar===false ? 'none':'';
  document.querySelectorAll('.glow').forEach(g=>g.style.opacity = S.glow===false ? '0':'.35');
  document.body.classList.toggle('reduced-motion', !!S.reduced);
  if(S.displayName && state.user){
    $('#avatar').textContent = S.displayName.trim().slice(0,2).toUpperCase();
  }
  drawChart();
}
async function testBackend(){
  const out=$('#apiTest'), base=(S.apiUrl||'').replace(/\/$/,'');
  if(!base){out.textContent='Demo mode — no backend URL saved.';$('#healthText').textContent='Demo mode';$('#healthPill').classList.remove('ok');S.backendMode='—';$('#connMode').textContent='—';save();return}
  out.textContent='Testing…';
  try{
    const r=await fetch(base+'/health'); if(!r.ok) throw new Error('HTTP '+r.status);
    const j=await r.json();
    S.backendMode=j.mode||'ok'; S.lastHealth=new Date().toLocaleString();
    save(); applySettingsToForm();
    out.textContent='✓ Connected: '+(j.status||'ok')+' · mode '+(j.mode||'?')+' · '+j.scans+' scans server-side';
    $('#healthText').textContent='Backend online'; $('#healthPill').classList.add('ok');
  }catch(err){
    out.textContent='✕ Could not reach '+base+' ('+err.message+'). Demo mode still works.';
    $('#healthText').textContent='Backend unreachable'; $('#healthPill').classList.remove('ok');
  }
}
$('#saveApi').addEventListener('click',()=>{
  S.apiUrl=$('#apiUrl').value.trim().replace(/\/$/,'');
  S.apiRemember=$('#apiRemember').checked;
  if($('#apiToken').value) S.token=$('#apiToken').value; else if(!S.apiRemember) delete S.token;
  state.api=S.apiUrl; save(); applySettingsToForm(); testBackend();
});
$('#clearApi').addEventListener('click',()=>{
  S.apiUrl=''; delete S.token; S.backendMode='—'; state.api=''; save(); applySettingsToForm();
  $('#apiUrl').value='';$('#apiToken').value='';$('#healthText').textContent='Demo mode';$('#healthPill').classList.remove('ok');
  $('#apiTest').textContent='Disconnected — demo mode.';
});
$('#saveDefaults').addEventListener('click',()=>{
  S.defMode=$('#setMode').value; S.defStop=$('#setStop').value; S.defOut=$('#setOut').value;
  S.timeout=parseInt($('#setTimeout').value||'300',10); S.budget=$('#setBudget').value;
  S.offline=$('#setOffline').checked; S.dedupe=$('#setDedupe').checked; save();
  $('#defaultsNote').textContent='✓ Saved — New Scan will open with these.';
  applyDefaultsToScanForm(); toast('Scan defaults saved');
});
function applyDefaultsToScanForm(){
  if(S.defMode){$('#fMode').value=S.defMode; $('#modeHelp').textContent=MODE_INFO[S.defMode]||''; setEnginesFromMode(S.defMode);}
  if(S.defStop)$('#fStop').value=S.defStop;
  if(S.defOut)$('#fOut').value=S.defOut;
  if(S.offline!==undefined)$('#fOffline').checked=S.offline;
  if(S.dedupe!==undefined && $('#fDedupe'))$('#fDedupe').checked=S.dedupe;
  updateCmd();
}
function bindNotify(id,key){
  document.addEventListener('change',e=>{ if(e.target.id===id){S[key]=e.target.checked; save();} });
}
['setNotifyDone','notifyDone','setNotifyCrit','notifyCrit','setSound','sound','setToasts','toasts'].reduce((a,v,i,arr)=>{if(i%2===0)a.push([v,arr[i+1]]);return a},[]).forEach(([id,key])=>bindNotify(id,key));
$('#testNotify').addEventListener('click',async()=>{
  const n=$('#notifyNote');
  if(!('Notification' in window)){n.textContent='Browser notifications not supported here.';return}
  let perm=Notification.permission;
  if(perm==='default') perm=await Notification.requestPermission();
  if(perm==='granted'){new Notification('EchoGraph', {body:'Test notification — scan alerts are on.'}); n.textContent='✓ Sent (check your notifications).';}
  else n.textContent='Permission not granted — toasts still work.';
});
$('#saveAppear').addEventListener('click',()=>{
  S.accent=$('#setAccent').value; S.sonar=$('#setSonar').checked; S.glow=$('#setGlow').checked; S.reduced=$('#setReduced').checked;
  save(); applyAppearance(); $('#appearNote').textContent='✓ Applied.'; toast('Appearance applied');
});
$('#saveName').addEventListener('click',()=>{
  S.displayName=$('#setName').value.trim(); save(); applyAppearance(); toast('Display name saved');
});
const doLogout=()=>{sessionStorage.removeItem('eg_token');stopRun(false);$('#appView').classList.add('hidden');$('#authView').classList.remove('hidden')};
$('#logoutBtn2').addEventListener('click',doLogout);
function confirmDanger(btn,label,fn){
  if(btn.dataset.armed){btn.dataset.armed='';btn.textContent=label;fn();}
  else{btn.dataset.armed='1';btn.textContent='Click again to confirm';setTimeout(()=>{btn.dataset.armed='';btn.textContent=label},3000);}
}
$('#wipeBtn').addEventListener('click',e=>confirmDanger(e.currentTarget,'Clear demo data',()=>{
  localStorage.removeItem(LS); scans=[]; state={settings:{}}; S=state.settings;
  $('#healthText').textContent='Demo mode'; $('#dataNote').textContent='All local demo data cleared.';
  renderAll(); applySettingsToForm(); applyAppearance(); toast('Demo data cleared');
}));
$('#wipeScansBtn').addEventListener('click',e=>confirmDanger(e.currentTarget,'Clear scan history only',()=>{
  scans=[]; state.scans=[]; save(); renderAll(); applySettingsToForm(); $('#dataNote').textContent='Scan history cleared; settings kept.';
}));
$('#exportSettingsBtn').addEventListener('click',()=>{
  const payload={exportedAt:new Date().toISOString(), operator:state.user||null, settings:{...S, token:undefined}, scans};
  const blob=new Blob([JSON.stringify(payload,null,2)],{type:'application/json'});
  const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download='echograph-settings.json'; a.click();
  toast('Settings exported (token excluded)');
});
// notifications on scan completion (hooked into existing flow via MutationObserver-free patch below)
const _origToast = toast;
toast = function(msg){ if(S.toasts!==false) _origToast(msg); };
function notifyDone(title,body){
  if(S.notifyDone===false) return;
  if('Notification' in window && Notification.permission==='granted') new Notification(title,{body});
  if(S.sound){ try{ const ctx=new (window.AudioContext||window.webkitAudioContext)(); const o=ctx.createOscillator(),g=ctx.createGain(); o.frequency.value=880; o.connect(g); g.connect(ctx.destination); g.gain.setValueAtTime(.12,ctx.currentTime); g.gain.exponentialRampToValueAtTime(.001,ctx.currentTime+.4); o.start(); o.stop(ctx.currentTime+.4);}catch{} }
}


// --- background sonar canvas ---
(function(){
 const cv=$('#sonarBg'),ctx=cv.getContext('2d');let W,H,r=0;
 function size(){W=cv.width=cv.clientWidth;H=cv.height=cv.clientHeight}size();addEventListener('resize',size);
 (function draw(){
   ctx.clearRect(0,0,W,H);const cx=W/2,cy=H/2;
   for(let i=0;i<4;i++){const rr=((r+i*45)%180);ctx.beginPath();ctx.arc(cx,cy,rr,0,7);ctx.strokeStyle=`rgba(45,212,191,${1-rr/180})`;ctx.lineWidth=1.5;ctx.stroke()}
   ctx.beginPath();const a=r*.02;ctx.moveTo(cx,cy);ctx.lineTo(cx+Math.cos(a)*180,cy+Math.sin(a)*180);ctx.strokeStyle='rgba(34,211,238,.7)';ctx.stroke();
   ctx.fillStyle='#2dd4bf';ctx.beginPath();ctx.arc(cx,cy,4,0,7);ctx.fill();
   r+=1.2;requestAnimationFrame(draw);
 })();
})();

// restore session
probeAuth();if(sessionStorage.getItem('eg_token')){enterApp('Operator')}else if(state.user){enterApp(state.user)}
// Boot hydration: pull server trove into Vault when a backend is configured
if(typeof hydrateTrove==='function') hydrateTrove();
addEventListener('resize',()=>{if(!$('#view-dashboard').classList.contains('hidden'))drawChart()});