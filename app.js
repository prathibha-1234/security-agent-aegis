/* AEGIS dashboard client — vanilla JS, no build step. */
'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const state = {
  info: null,
  tasks: [],
  taskId: null,
  snapshot: null,
  activity: [],
  graph: null,
  es: null,
  follow: true,
  filter: '',
  loadingSnapshot: false,
  loadingFor: null,
  lastTick: null,
};

const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/* ------------------------------------------------------------------ utils */
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k === 'html') node.innerHTML = v;
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
    else if (k === 'dataset') Object.assign(node.dataset, v);
    else node.setAttribute(k, v === true ? '' : v);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function fmtTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso).slice(11, 19);
  return d.toLocaleTimeString([], { hour12: false });
}

function fmtDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function fmtNum(n) {
  n = Number(n) || 0;
  if (n >= 1e6) return (n / 1e6).toFixed(1).replace(/\.0$/, '') + 'M';
  if (n >= 1e3) return (n / 1e3).toFixed(1).replace(/\.0$/, '') + 'k';
  return String(n);
}

function titleCase(s) { return String(s || '').replace(/^./, c => c.toUpperCase()); }

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    cache: 'no-store',
    ...opts,
  });
  let body = null;
  try { body = await res.json(); } catch (_) { /* no body */ }
  if (res.status === 401) {
    // session expired / auth required: bounce to the server login page
    if (!location.pathname.startsWith('/login')) location.href = '/';
    throw new Error((body && body.error) || 'Authentication required');
  }
  if (!res.ok) throw new Error((body && body.error) || `HTTP ${res.status}`);
  return body;
}

function toast(message, kind = '') {
  const node = el('div', { class: `toast ${kind}`, text: message });
  $('#toasts').append(node);
  setTimeout(() => node.remove(), 4500);
}

function setConn(live) {
  const wrap = $('.conn');
  wrap.classList.toggle('live', !!live);
  wrap.classList.toggle('down', !live);
  $('#conn-text').textContent = live ? 'live feed' : 'reconnecting…';
}

/* ----------------------------------------------------------------- nav */
function bindUI() {
  $('#refresh').addEventListener('click', () => {
    if (state.taskId) { loadSnapshot(); loadActivity(0, true); loadGraph(); }
    loadTasks();
  });
  $('#new-scan').addEventListener('click', openScanModal);
  $('#cancel').addEventListener('click', cancelRun);
  $('#logout').addEventListener('click', async () => {
    try { await api('/api/logout', { method: 'POST', body: '{}' }); } catch (_) { /* ignore */ }
    location.href = '/';
  });
  $('#finding-filter').addEventListener('input', (e) => {
    state.filter = e.target.value.trim().toLowerCase();
    renderFindings();
  });
  $('#follow').addEventListener('change', (e) => {
    state.follow = e.target.checked;
    if (state.follow) scrollFeed();
  });
  $$('.tabs button').forEach(btn => btn.addEventListener('click', () => switchTab(btn.dataset.tab)));
  $$('[data-close-drawer], .drawer-scrim').forEach(n => n.addEventListener('click', closeDrawer));
  $$('[data-close-modal], .modal-scrim').forEach(n => n.addEventListener('click', closeScanModal));
  $('#scan-form').addEventListener('submit', submitScan);
  window.addEventListener('hashchange', () => {
    const id = parseHash();
    if (id && id !== state.taskId) selectTask(id);
  });
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if (!$('#scan-modal').hidden) closeScanModal();
    else closeDrawer();
  });
  // Safety-net poll in case SSE cannot connect (proxies, sleep/resume).
  setInterval(() => {
    if (state.taskId && (!state.es || state.es.readyState === EventSource.CLOSED)) {
      connectSSE();
      loadSnapshot();
    }
  }, 8000);
}

function parseHash() {
  const m = /(\d+)/.exec(location.hash || '');
  return m ? Number(m[1]) : null;
}

function switchTab(name) {
  $$('.tabs button').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
  $$('.panel').forEach(p => p.classList.toggle('active', p.id === `panel-${name}`));
  if (name === 'graph' && state.taskId) loadGraph();
}

/* ---------------------------------------------------------------- boot */
async function init() {
  bindUI();
  try {
    state.info = await api('/api/info');
    applyInfo();
  } catch (err) {
    toast(`Cannot reach API: ${err.message}`, 'error');
  }
  await loadTasks();
  const wanted = parseHash() || Number(localStorage.getItem('aegis.task')) || null;
  const exists = state.tasks.some(t => t.id === wanted);
  if (wanted && exists) selectTask(wanted, false);
  else if (state.tasks.length) selectTask(state.tasks[0].id, false);
  else renderIdle();
}

function applyInfo() {
  const info = state.info || {};
  $('#new-scan').hidden = !info.launch_enabled;
  const mode = info.read_only ? 'read-only' : (info.launch_enabled ? 'launch enabled' : 'monitor');
  const auth = info.auth_required ? ' · auth' : '';
  $('#rail-meta').textContent = `${mode}${auth} · ${info.mock ? 'mock' : 'llm'}`;
  $('#logout').hidden = !info.auth_required;
  $('#scan-model').placeholder = info.model || '';
  $('#scan-private').checked = !!info.allow_private;
  $('#scan-mock').checked = !!info.mock;
}

async function loadTasks() {
  try {
    const data = await api('/api/tasks');
    state.tasks = data.tasks || [];
  } catch (err) {
    toast(`Failed to load tasks: ${err.message}`, 'error');
    return;
  }
  renderTasks();
  $('#task-count').textContent = String(state.tasks.length);
}

function renderTasks() {
  const list = $('#task-list');
  list.replaceChildren();
  for (const t of state.tasks) {
    const item = el('button', {
      class: `task-item${t.id === state.taskId ? ' active' : ''}`,
      type: 'button',
      title: t.goal,
      dataset: { id: String(t.id) },
      onclick: () => selectTask(t.id),
    },
      el('div', { class: 'ti-top' },
        el('span', { class: `dot s-${t.status}` }),
        el('span', { class: 'ti-id', text: `#${t.id}` }),
        el('span', { class: 'ti-name', text: t.name })),
      el('div', { class: 'ti-meta' },
        el('span', {}, 'findings ', el('b', { text: String(t.findings) })),
        el('span', {}, 'assets ', el('b', { text: String(t.assets) })),
        el('span', { text: t.status })));
    list.append(item);
  }
  if (!state.tasks.length) {
    list.append(el('div', { class: 'empty', style: 'padding:24px 8px' },
      el('p', { text: 'No runs yet.' }),
      el('p', { class: 'dim', text: 'Start one from the CLI or use New scan.' })));
  }
}

/* ------------------------------------------------------------- selection */
async function selectTask(id, updateHash = true) {
  state.taskId = id;
  state.snapshot = null;
  state.activity = [];
  state.graph = null;
  state.filter = '';
  state.loadingSnapshot = false;
  state.loadingFor = null;
  $('#finding-filter').value = '';
  localStorage.setItem('aegis.task', String(id));
  if (updateHash && parseHash() !== id) location.hash = String(id);
  renderTasks();
  $('#task-id').textContent = `#${id}`;
  await loadSnapshot();
  loadActivity(0, true);
  loadGraph();
  connectSSE();
}

function disconnectSSE() {
  if (state.es) { state.es.close(); state.es = null; }
  setConn(false);
}

function connectSSE() {
  disconnectSSE();
  if (!state.taskId) return;
  const es = new EventSource(`/api/stream?task_id=${state.taskId}`);
  state.es = es;
  es.addEventListener('tick', (evt) => {
    try { onTick(JSON.parse(evt.data)); } catch (_) { /* ignore malformed frame */ }
  });
  es.addEventListener('gone', () => { setConn(false); es.close(); });
  es.onopen = () => setConn(true);
  es.onerror = () => setConn(false);
}

function onTick(tick) {
  state.lastTick = tick;
  setStatusPill(tick.status);
  if (state.snapshot) {
    const s = state.snapshot;
    const changed = tick.graph_seq !== s.task.graph_seq
      || tick.status !== s.task.status
      || tick.findings !== s.counts.finding;
    if (changed && !state.loadingSnapshot) loadSnapshot(true);
    if (tick.activity_last > lastActivityId()) loadActivity(lastActivityId());
    if (tick.activity_last === 0 && state.activity.length === 0) loadActivity(0, true);
  }
  // keep the rail row in sync without a full reload
  const row = $(`.task-item[data-id="${tick.id}"]`);
  if (row) {
    const dot = $('.dot', row);
    if (dot) dot.className = `dot s-${tick.status}`;
    const meta = row.querySelectorAll('.ti-meta span');
    if (meta[0]) meta[0].innerHTML = `findings <b>${tick.findings}</b>`;
    if (meta[2]) meta[2].textContent = tick.status;
  }
  const task = state.tasks.find(t => t.id === tick.id);
  if (task) { task.status = tick.status; task.findings = tick.findings; }
}

function lastActivityId() {
  return state.activity.length ? state.activity[state.activity.length - 1].id : 0;
}

/* --------------------------------------------------------------- snapshot */
async function loadSnapshot(quiet = false) {
  const tid = state.taskId;
  if (!tid) return;
  if (state.loadingSnapshot && state.loadingFor === tid) return;
  state.loadingSnapshot = true;
  state.loadingFor = tid;
  try {
    const snap = await api(`/api/tasks/${tid}`);
    if (tid !== state.taskId) return;
    state.snapshot = snap;
    renderHeader(snap);
    renderKpis(snap);
    renderFindings();
    renderAssets(snap);
  } catch (err) {
    if (!quiet) toast(`Failed to load run: ${err.message}`, 'error');
  } finally {
    if (state.loadingFor === tid) {
      state.loadingSnapshot = false;
      state.loadingFor = null;
    }
  }
}

function renderIdle() {
  state.snapshot = null;
  state.taskId = null;
  disconnectSSE();
  $('#task-id').textContent = '—';
  $('#task-title').textContent = state.tasks.length ? 'Select a run' : 'No runs yet';
  $('#task-targets').replaceChildren();
  setStatusPill('idle');
  $('#cancel').hidden = true;
  $('#kpis').replaceChildren();
  $('#findings-list').replaceChildren();
  $('#findings-empty').hidden = false;
  $('#activity-list').replaceChildren();
  $('#assets-table').replaceChildren();
  $('#graph-wrap').replaceChildren();
  $('#tab-findings-count').textContent = '';
  $('#tab-assets-count').textContent = '';
}

function renderHeader(snap) {
  const t = snap.task;
  $('#task-id').textContent = `#${t.id}`;
  $('#task-title').textContent = t.name;
  $('#task-title').title = t.goal;
  $('#task-targets').replaceChildren(...(t.targets || []).map(target => el('span', { text: target })));
  if (t.goal && t.goal !== t.name) {
    $('#task-targets').append(el('span', { text: t.goal.length > 90 ? t.goal.slice(0, 90) + '…' : t.goal, title: t.goal }));
  }
  setStatusPill(t.status);
  $('#cancel').hidden = !t.running_here;
  document.title = `AEGIS · #${t.id} ${t.name}`;
}

function setStatusPill(status) {
  const pill = $('#status-pill');
  pill.className = `pill ${status === 'idle' ? 'muted' : status}`;
  pill.textContent = status;
}

function renderKpis(snap) {
  const t = snap.task, c = snap.counts, sev = snap.severity, spend = snap.spend;
  const cards = [
    { label: 'Status', value: t.status, sub: `updated ${fmtTime(t.updated_at)}`, cls: statusCls(t.status) },
    { label: 'Findings', value: c.finding, sub: `${snap.evidence_count} evidence records`, cls: c.finding ? 'accent' : '' },
    { label: 'Critical / High', value: `${sev.critical} / ${sev.high}`, sub: `medium ${sev.medium} · low ${sev.low}`, cls: sev.critical ? 'crit' : sev.high ? 'high' : '' },
    { label: 'Assets', value: snap.assets.length, sub: `${c.facts} facts · ${c.hint} hints`, cls: '' },
    { label: 'Intents', value: `${c.intents_done}/${c.intent}`, sub: `${t.planner_rounds} planner rounds`, cls: '' },
    { label: 'Tokens', value: fmtNum(spend.total), sub: `${spend.calls} LLM calls`, cls: '' },
  ];

  const wrap = $('#kpis');
  wrap.replaceChildren(...cards.map(card => el('div', {
    class: `kpi ${card.cls || ''}`,
    title: String(card.sub || ''),
  },
    el('div', { class: 'kpi-label', text: card.label }),
    el('div', { class: 'kpi-value', text: String(card.value) }),
    el('div', { class: 'kpi-sub', text: card.sub || '' }))));
  $('#tab-findings-count').textContent = c.finding ? String(c.finding) : '';
  $('#tab-assets-count').textContent = snap.assets.length ? String(snap.assets.length) : '';
}

function statusCls(status) {
  if (status === 'done') return 'ok';
  if (status === 'running') return 'accent';
  if (status === 'failed' || status === 'cancelled') return 'crit';
  return '';
}

/* --------------------------------------------------------------- findings */
function renderFindings() {
  const list = $('#findings-list');
  const empty = $('#findings-empty');
  const snap = state.snapshot;
  if (!snap) { list.replaceChildren(); empty.hidden = false; return; }
  const q = state.filter;
  const items = snap.findings
    .filter(f => {
      if (!q) return true;
      const hay = `${f.title} ${f.body} ${f.severity} ${(f.data && f.data.cwe) || ''}`.toLowerCase();
      return hay.includes(q);
    })
    .sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9));

  list.replaceChildren(...items.map(f => findingCard(f)));
  empty.hidden = items.length > 0;
  if (!items.length) {
    empty.querySelector('p').textContent = q ? 'No findings match this filter.' : 'No findings for this run yet.';
  }
}

function findingCard(f) {
  const data = f.data || {};
  const meta = [];
  if (data.cwe) meta.push(el('span', { text: data.cwe }));
  if (data.poe) meta.push(el('span', { text: `POE: ${String(data.poe).slice(0, 70)}` }));
  if (data.asset) meta.push(el('span', { text: data.asset }));
  const evCount = (data.evidence_ids || []).length;
  return el('article', {
    class: `finding sev-${f.severity}`,
    onclick: () => openFinding(f.id),
    tabindex: '0',
    onkeydown: (e) => { if (e.key === 'Enter') openFinding(f.id); },
  },
    el('div', { class: 'sev', text: f.severity }),
    el('div', { class: 'finding-main' },
      el('h4', { text: f.title }),
      el('p', { text: f.body || '(no description)' }),
      el('div', { class: 'meta' }, ...meta)),
    el('div', { class: 'finding-side' },
      evCount ? el('span', { class: 'badge', text: `${evCount} evidence` }) : null,
      el('span', { class: 'chev', text: '›' })));
}

function openFinding(id) {
  const f = state.snapshot && state.snapshot.findings.find(x => x.id === id);
  if (!f) return;
  const d = f.data || {};
  const drawer = $('#drawer');
  $('#drawer-sev').className = `pill ${f.severity}`;
  $('#drawer-sev').textContent = f.severity;
  $('#drawer-title').textContent = f.title;

  const body = $('#drawer-body');
  body.replaceChildren();
  body.append(
    el('p', { text: f.body || '(no description)' }),
    el('h4', { text: 'Classification' }),
    el('dl', { class: 'kv' },
      kv('CWE', d.cwe || '—'),
      kv('Proof of exploitability', d.poe || '—'),
      kv('Asset', d.asset || '—'),
      kv('Recommendation', d.recommendation || '—'),
      kv('Node status', f.status),
      kv('Recorded', fmtDate(f.created_at))));

  const evidenceIds = d.evidence_ids || [];
  body.append(el('h4', { text: `Evidence (${evidenceIds.length})` }));
  if (!evidenceIds.length) {
    body.append(el('p', { class: 'dim', text: 'No evidence attached to this finding.' }));
  } else {
    for (const evId of evidenceIds) {
      const box = el('div', { class: 'ev-block' },
        el('header', {}, el('strong', { text: `Evidence #${evId}` }), el('span', { text: 'loading…' })),
        el('pre', { class: 'http', text: '' }));
      body.append(box);
      loadEvidence(evId, box);
    }
  }

  drawer.hidden = false;
  drawer.setAttribute('aria-hidden', 'false');
  document.body.style.overflow = 'hidden';
}

async function loadEvidence(evId, box) {
  try {
    const ev = await api(`/api/tasks/${state.taskId}/evidence/${evId}`);
    const header = box.querySelector('header');
    header.replaceChildren(
      el('strong', { text: `Evidence #${ev.id} · ${ev.kind}` }),
      el('span', { text: ev.title || '' }));
    const pre = box.querySelector('pre');
    pre.textContent = `${ev.request || '(no request)'}\n\n──────── response ────────\n\n${ev.response || '(no response)'}`;
    const sha = el('div', { class: 'kv' }, kv('sha256', ev.sha256 || '—'));
    box.append(sha);
  } catch (err) {
    box.querySelector('pre').textContent = `failed to load evidence: ${err.message}`;
  }
}

function kv(k, v) {
  return [el('dt', { text: k }), el('dd', { text: String(v) })];
}

function closeDrawer() {
  const drawer = $('#drawer');
  drawer.hidden = true;
  drawer.setAttribute('aria-hidden', 'true');
  if ($('#scan-modal').hidden) document.body.style.overflow = '';
}

/* --------------------------------------------------------------- activity */
async function loadActivity(after = 0, reset = false) {
  if (!state.taskId) return;
  const tid = state.taskId;
  try {
    const data = await api(`/api/tasks/${tid}/activity?after=${after}`);
    if (tid !== state.taskId) return;
    const incoming = data.activity || [];
    if (reset) {
      state.activity = incoming;
      renderActivity();
    } else if (incoming.length) {
      const seen = new Set(state.activity.map(a => a.id));
      const fresh = incoming.filter(a => !seen.has(a.id));
      state.activity.push(...fresh);
      if (state.activity.length > 800) state.activity.splice(0, state.activity.length - 800);
      appendActivity(fresh);
    }
    if (state.follow) scrollFeed();
  } catch (err) {
    if (!reset) toast(`Activity error: ${err.message}`, 'error');
  }
}

function feedRow(a) {
  return el('div', { class: 'feed-row' },
    el('span', { class: 'time', text: fmtTime(a.ts) }),
    el('span', { class: `role ${a.role}`, text: a.role }),
    el('span', { class: 'msg', text: a.message }));
}

function renderActivity() {
  const feed = $('#activity-list');
  feed.replaceChildren(...state.activity.map(feedRow));
  scrollFeed();
}

function appendActivity(items) {
  if (!items.length) return;
  const feed = $('#activity-list');
  feed.append(...items.map(feedRow));
  while (feed.children.length > 800) feed.firstElementChild.remove();
}

function scrollFeed() {
  const feed = $('#activity-list');
  if (state.follow && $('#panel-activity').classList.contains('active')) {
    feed.scrollTop = feed.scrollHeight;
  }
}

/* ----------------------------------------------------------------- assets */
function renderAssets(snap) {
  const wrap = $('#assets-table');
  const rows = [el('div', { class: 'asset-row head' },
    el('span', { text: 'Type' }), el('span', { text: 'Value' }), el('span', { text: 'Linked nodes' }))];
  const assets = [...snap.assets].sort((a, b) => a.type.localeCompare(b.type) || a.value.localeCompare(b.value));
  for (const a of assets) {
    rows.push(el('div', { class: 'asset-row' },
      el('span', { class: 'asset-type', text: a.type }),
      el('span', { class: 'asset-value', text: a.value, title: a.value }),
      el('span', { class: 'asset-links', text: String(a.links) })));
  }
  if (!assets.length) {
    rows.push(el('div', { class: 'asset-row' }, el('span', { text: '—' }), el('span', { text: 'No assets discovered yet.' }), el('span', { text: '' })));
  }
  wrap.replaceChildren(...rows);
}

/* ------------------------------------------------------------------ graph */
async function loadGraph() {
  if (!state.taskId) return;
  const tid = state.taskId;
  try {
    const graph = await api(`/api/tasks/${tid}/graph`);
    if (tid !== state.taskId) return;
    if (graph.nodes.length === 0 && state.graph) return;
    state.graph = graph;
    renderGraph(graph);
  } catch (err) {
    toast(`Graph error: ${err.message}`, 'error');
  }
}

const SVG_NS = 'http://www.w3.org/2000/svg';
function svg(tag, attrs = {}, text = null) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text !== null) node.textContent = text;
  return node;
}

function typeColor(type, severity) {
  if (type === 'finding') {
    return { critical: '#ff4d6d', high: '#ff8a3d', medium: '#ffd166', low: '#4ade80', info: '#7dd3fc' }[severity] || '#7dd3fc';
  }
  return { goal: '#38bdf8', intent: '#818cf8', fact: '#34d399', hint: '#94a3b8', asset: '#64748b' }[type] || '#64748b';
}

function truncate(s, n) {
  s = String(s || '');
  return s.length > n ? s.slice(0, n - 1) + '…' : s;
}

function renderGraph(graph) {
  const wrap = $('#graph-wrap');
  wrap.replaceChildren();
  const cols = [
    { type: 'goal', label: 'Goal' },
    { type: 'intent', label: 'Intent' },
    { type: 'fact', label: 'Fact' },
    { type: 'finding', label: 'Finding' },
    { type: 'hint', label: 'Hint' },
    { type: 'asset', label: 'Asset' },
  ];
  const byCol = new Map(cols.map(c => [c.type, []]));
  for (const n of graph.nodes) {
    if (byCol.has(n.type)) byCol.get(n.type).push(n);
  }
  byCol.set('asset', graph.assets.slice(0, 80));

  const NODE_W = 214, NODE_H = 50, COL_W = 276, PAD_X = 22, PAD_TOP = 44, GAP_Y = 12;
  const maxRows = Math.max(1, ...cols.map(c => (byCol.get(c.type) || []).length));
  const width = PAD_X * 2 + COL_W * cols.length;
  const height = PAD_TOP + maxRows * (NODE_H + GAP_Y) + 24;

  const root = svg('svg', {
    width, height, viewBox: `0 0 ${width} ${height}`,
    role: 'img', 'aria-label': 'Exploration graph',
  });
  const defs = svg('defs');
  const marker = svg('marker', {
    id: 'arrow', viewBox: '0 0 10 10', refX: '9', refY: '5',
    markerWidth: '6', markerHeight: '6', orient: 'auto-start-reverse',
  });
  marker.append(svg('path', { d: 'M 0 0 L 10 5 L 0 10 z', fill: '#3b4d70' }));
  defs.append(marker);
  root.append(defs);

  // pass 1: column labels + node positions
  const pos = new Map();
  cols.forEach((c, ci) => {
    const x = PAD_X + ci * COL_W;
    root.append(svg('text', {
      x, y: 18, fill: '#5f6f8c', 'font-size': '10',
      'letter-spacing': '1.6', 'font-family': 'ui-monospace, monospace',
    }, c.label.toUpperCase()));
    (byCol.get(c.type) || []).forEach((n, ri) => {
      const y = PAD_TOP + ri * (NODE_H + GAP_Y);
      const key = n.type === 'asset' ? `a${n.id}` : `n${n.id}`;
      pos.set(key, { x, y, node: n });
    });
  });

  // pass 2: edges underneath the nodes
  const edgeLayer = svg('g', {});
  root.append(edgeLayer);
  const drawEdge = (p1, p2, dashed) => {
    const x1 = p1.x + NODE_W, y1 = p1.y + NODE_H / 2;
    const x2 = p2.x, y2 = p2.y + NODE_H / 2;
    const bend = Math.max(34, Math.abs(x2 - x1) * 0.35);
    const d = `M ${x1} ${y1} C ${x1 + bend} ${y1}, ${x2 - bend} ${y2}, ${x2} ${y2}`;
    edgeLayer.append(svg('path', {
      d, fill: 'none', stroke: '#3b4d70', 'stroke-width': '1.2',
      'marker-end': 'url(#arrow)', 'stroke-dasharray': dashed ? '4 4' : '',
      opacity: '.8',
    }));
  };
  for (const e of graph.edges) {
    const a = pos.get(`n${e.src}`), b = pos.get(`n${e.dst}`);
    if (a && b) drawEdge(a, b, e.type === 'derived_from');
  }
  for (const an of graph.anchors) {
    const a = pos.get(`n${an.node_id}`), b = pos.get(`a${an.asset_id}`);
    if (a && b) drawEdge(a, b, true);
  }

  // pass 3: node cards on top
  const nodeLayer = svg('g', {});
  root.append(nodeLayer);
  for (const p of pos.values()) {
    const n = p.node;
    const color = typeColor(n.type, n.severity);
    const isAsset = n.type === 'asset';
    const label = isAsset ? n.value : n.title;
    const sub = isAsset ? n.type : `${n.type} · ${n.status}${n.severity ? ' · ' + n.severity : ''}`;
    const g = svg('g', { class: 'graph-node', 'data-type': n.type, style: 'cursor:pointer' });
    g.append(svg('title', {}, label));
    g.append(svg('rect', {
      x: p.x, y: p.y, rx: 9, width: NODE_W, height: NODE_H,
      fill: '#0d1524', stroke: color,
      'stroke-opacity': isAsset ? '.35' : '.65',
      'stroke-width': isAsset ? '1' : '1.3',
    }));
    g.append(svg('rect', {
      x: p.x, y: p.y + 8, width: 3, height: NODE_H - 16, rx: 2,
      fill: color, opacity: '.9',
    }));
    g.append(svg('text', {
      x: p.x + 13, y: p.y + 21, fill: '#dbe6f8', 'font-size': '11.5',
      'font-family': 'Segoe UI, system-ui, sans-serif',
    }, truncate(label, 30)));
    g.append(svg('text', {
      x: p.x + 13, y: p.y + 37, fill: '#7d8da8', 'font-size': '9.5',
      'font-family': 'ui-monospace, monospace',
    }, truncate(sub, 38)));
    if (n.type === 'finding') g.addEventListener('click', () => openFinding(n.id));
    nodeLayer.append(g);
  }

  const legend = el('div', { class: 'graph-legend' },
    ...cols.map(c => el('span', {}, el('i', { style: `background:${typeColor(c.type, 'info')}` }), c.label)));
  wrap.append(root, legend);
}

/* ------------------------------------------------------------- scan modal */
function openScanModal() {
  $('#scan-error').hidden = true;
  $('#scan-modal').hidden = false;
  $('#scan-modal').setAttribute('aria-hidden', 'false');
  document.body.style.overflow = 'hidden';
  setTimeout(() => $('#scan-targets').focus(), 30);
}

function closeScanModal() {
  $('#scan-modal').hidden = true;
  $('#scan-modal').setAttribute('aria-hidden', 'true');
  if ($('#drawer').hidden) document.body.style.overflow = '';
}

async function submitScan(evt) {
  evt.preventDefault();
  const targets = $('#scan-targets').value
    .split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
  if (!targets.length) {
    showScanError('Enter at least one target.');
    return;
  }
  const payload = {
    targets,
    goal: $('#scan-goal').value.trim(),
    noise: $('#scan-noise').value,
    model: $('#scan-model').value.trim(),
    allow_private: $('#scan-private').checked,
    mock: $('#scan-mock').checked,
  };
  const btn = $('#scan-submit');
  btn.disabled = true;
  btn.textContent = 'Starting…';
  try {
    const res = await api('/api/tasks', { method: 'POST', body: JSON.stringify(payload) });
    closeScanModal();
    toast(`Run #${res.task_id} started`, 'ok');
    await loadTasks();
    selectTask(res.task_id);
    $('#scan-targets').value = '';
    $('#scan-goal').value = '';
  } catch (err) {
    showScanError(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Start run';
  }
}

function showScanError(message) {
  const box = $('#scan-error');
  box.textContent = message;
  box.hidden = false;
}

async function cancelRun() {
  if (!state.taskId) return;
  try {
    await api(`/api/tasks/${state.taskId}/cancel`, { method: 'POST', body: '{}' });
    toast('Cancellation requested — the engine will stop at the next loop boundary.');
  } catch (err) {
    toast(err.message, 'error');
  }
}

/* --------------------------------------------------------------- boot */
document.addEventListener('DOMContentLoaded', init);
