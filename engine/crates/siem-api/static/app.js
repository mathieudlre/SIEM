// Interface SOC (lots 6a à 14). Toutes les données affichées (dont celles venues
// des logs, donc potentiellement de l'attaquant) passent par textContent : jamais
// d'interprétation HTML. Aucun script en ligne : la CSP l'interdit.
'use strict';
let me = { role: 'viewer', name: '' };
const canTriage = () => ['analyst', 'responder', 'admin'].includes(me.role);
const canDecide = () => ['responder', 'admin'].includes(me.role);
const $ = (id) => document.getElementById(id);
const ROLE = { viewer: 'Lecture', analyst: 'Analyste', responder: 'Réponse', admin: 'Administration' };
const STATUS = {
  new: 'nouvelle', acknowledged: 'prise en compte', in_progress: 'en cours', closed: 'close',
  open: 'ouvert', triage: 'triage', investigating: 'investigation', containment: 'confinement',
  eradication: 'éradication', recovery: 'rétablissement', post_incident: 'post-incident',
  pending_approval: 'à approuver', simulated: 'simulée', executed: 'exécutée', failed: 'échec',
  rejected: 'refusée', expired: 'expirée', rolled_back: 'annulée', rollback_failed: 'annulation en échec',
};
const VERDICT = { true_positive: 'vrai positif', false_positive: 'faux positif', benign: 'légitime' };
const LEVEL = { critical: 'critique', high: 'haute', medium: 'moyenne', low: 'basse', informational: 'info' };
const VIEWS = {
  alertes: ['Alertes', 'Tri, investigation et réponse'],
  incidents: ['Incidents', 'Cycle de vie, preuves et chronologie'],
  reponse: ['Réponse (SOAR)', 'Actions proposées par les playbooks, validées par des humains'],
  recherche: ['Recherche', 'Événements et alertes, en langage naturel ou en syntaxe simple'],
  actifs: ['Actifs et rapports', 'Inventaire, criticité et rapport SOC périodique'],
};

async function api(path, method = 'GET', body) {
  const opts = { method, credentials: 'same-origin', headers: {} };
  if (method !== 'GET') { opts.headers['X-SIEM-Request'] = '1'; }
  if (body !== undefined) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
  const r = await fetch(path, opts);
  if (r.status === 401) { location.href = '/login'; throw new Error('session expirée'); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) { throw new Error(data.error || r.statusText); }
  return data;
}

let toastTimer = null;
function say(text) {
  $('msg').textContent = text || '';
  clearTimeout(toastTimer);
  if (text) { toastTimer = setTimeout(() => { $('msg').textContent = ''; }, 6000); }
}

const when = (t) => (t ? new Date(t).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' }) : '');
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) { e.className = cls; }
  if (text != null) { e.textContent = String(text); }
  return e;
}
function cell(tr, text, cls) {
  const td = el('td', cls, text == null ? '' : text);
  tr.appendChild(td);
  return td;
}
function pillCell(tr, level) {
  const td = cell(tr, '');
  td.appendChild(el('span', 'pill ' + (level || ''), LEVEL[level] || level || '—'));
  return td;
}
function chip(status, extra) { return el('span', 'chip ' + (status || ''), (STATUS[status] || status || '') + (extra || '')); }
function button(parent, label, onclick, cls) {
  const b = el('button', cls || 'small', label);
  b.type = 'button'; b.addEventListener('click', onclick);
  parent.appendChild(b);
  return b;
}
function emptyRow(tbody, cols, text) {
  const tr = document.createElement('tr');
  const td = el('td', 'empty', text); td.colSpan = cols; tr.appendChild(td); tbody.appendChild(tr);
}
function li(list, text) { const e = el('li', null, text); list.appendChild(e); return e; }

// --- Navigation -----------------------------------------------------------------
function show(view) {
  if (!VIEWS[view]) { view = 'alertes'; }
  for (const v of Object.keys(VIEWS)) { $('v-' + v).hidden = v !== view; }
  for (const a of document.querySelectorAll('.nav a')) {
    if (a.dataset.view === view) { a.setAttribute('aria-current', 'page'); } else { a.removeAttribute('aria-current'); }
  }
  $('vtitle').textContent = VIEWS[view][0];
  $('vsub').textContent = VIEWS[view][1];
  document.title = 'SIEM lab — ' + VIEWS[view][0];
  if (view === 'actifs') { loadAssets(); }
}

// --- Indicateurs ----------------------------------------------------------------
async function loadKpis() {
  const set = (id, v) => { $(id).textContent = v == null ? '—' : String(v); };
  try {
    const c = await api('/api/alerts/counts');
    const fresh = c.by_status.new || 0;
    set('kpi-new', fresh);
    $('nav-alerts').textContent = fresh ? String(fresh) : '';
    set('kpi-crit', (c.open_by_level.critical || 0) + (c.open_by_level.high || 0));
  } catch (e) { set('kpi-new', null); set('kpi-crit', null); }
  try {
    const m = await api('/api/incidents/metrics?days=30');
    set('kpi-inc', m.active);
    $('nav-incidents').textContent = m.active ? String(m.active) : '';
    const fmt = (s) => (s == null ? '—' : (s / 60).toFixed(1) + ' min');
    $('kpi-inc-sub').textContent = '30 j : MTTA ' + fmt(m.mtta_seconds) + ' · MTTR ' + fmt(m.mttr_seconds);
  } catch (e) { set('kpi-inc', null); }
}

// --- Alertes --------------------------------------------------------------------
let selected = null;

async function act(a, body, path) {
  try {
    await api('/api/alerts/' + encodeURIComponent(a.alert_id) + path, 'POST', Object.assign({ version: a.version }, body));
    say('');
  } catch (e) { say(e.message); }
  await load();
  if (selected && selected.alert_id === a.alert_id) { detail(a.alert_id); }
  loadKpis();
}

function triageButtons(box, a) {
  box.replaceChildren();
  if (!canTriage()) { box.appendChild(el('span', 'note', 'Lecture seule : le triage demande le rôle analyst.')); return; }
  if (a.status === 'new') { button(box, 'Prendre en compte', () => act(a, { to: 'acknowledged' }, '/transition')); }
  if (a.status === 'new' || a.status === 'acknowledged') { button(box, 'Commencer', () => act(a, { to: 'in_progress' }, '/transition')); }
  if (a.status !== 'closed') {
    button(box, 'Vrai positif', () => act(a, { to: 'closed', verdict: 'true_positive' }, '/transition'), 'small danger');
    button(box, 'Faux positif', () => act(a, { to: 'closed', verdict: 'false_positive' }, '/transition'), 'small ok');
    button(box, 'Légitime', () => act(a, { to: 'closed', verdict: 'benign' }, '/transition'), 'small ok');
  } else { button(box, 'Rouvrir', () => act(a, { to: 'in_progress' }, '/transition')); }
  if (a.assignee !== me.name) { button(box, 'Me l\'assigner', () => act(a, { assignee: me.name }, '/assign')); }
  button(box, 'Créer un incident', () => createIncident(a), 'small primary');
}

async function detail(id) {
  let d;
  try { d = await api('/api/alerts/' + encodeURIComponent(id)); } catch (e) { say(e.message); return; }
  const a = d.state || {};
  selected = a;
  $('dtitle').textContent = a.rule_name || 'Alerte';
  $('dsub').textContent = when(a.alert_ts) + (a.alert_id ? ' · ' + a.alert_id : '');
  const facts = $('dfacts'); facts.replaceChildren();
  const fact = (k, v) => {
    if (v == null || v === '') { return; }
    facts.appendChild(el('dt', null, k));
    const dd = el('dd');
    if (v instanceof Node) { dd.appendChild(v); } else { dd.textContent = String(v); }
    facts.appendChild(dd);
  };
  fact('Niveau', el('span', 'pill ' + a.level, LEVEL[a.level] || a.level));
  fact('Risque', a.risk_score);
  fact('Statut', chip(a.status, a.verdict ? ' · ' + (VERDICT[a.verdict] || a.verdict) : ''));
  fact('Hôte', a.host_name);
  fact('Source', a.source_ip);
  fact('Assignée à', a.assignee || 'personne');
  fact('Message', a.message);
  triageButtons($('dactions'), a);
  $('doc').textContent = JSON.stringify(d, null, 2);
  assistButton($('aiassist'), '/api/alerts/' + encodeURIComponent(a.alert_id) + '/assist');
  $('detail').hidden = false;
  for (const tr of $('rows').children) { tr.classList.toggle('selected', tr.dataset.id === a.alert_id); }
  $('detail').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function load() {
  const status = $('status').value;
  const byPriority = $('order').value === 'priority';
  let list;
  try {
    list = byPriority ? await api('/api/alerts/priority')
      : await api('/api/alerts' + (status ? '?status=' + encodeURIComponent(status) : ''));
  } catch (e) { say(e.message); return; }
  const rows = $('rows'); rows.replaceChildren();
  $('rows').closest('table').classList.toggle('no-prio', !byPriority);
  $('rowcount').textContent = list.length + ' alerte(s)';
  if (!list.length) { emptyRow(rows, 9, 'Aucune alerte pour ce filtre.'); return; }
  for (const a of list) {
    const tr = document.createElement('tr');
    tr.dataset.id = a.alert_id;
    if (selected && selected.alert_id === a.alert_id) { tr.classList.add('selected'); }
    cell(tr, when(a.alert_ts), 'when');
    pillCell(tr, a.level);
    cell(tr, a.risk_score, 'num');
    const p = cell(tr, a.priority == null ? '' : a.priority.toFixed(1), 'num c-prio');
    if (a.priority_explain) { p.title = a.priority_explain; p.classList.add('prio'); }
    cell(tr, a.rule_name, 'rule');
    const ent = cell(tr, '', 'entity');
    if (a.host_name) { ent.appendChild(el('span', 'mono', a.host_name)); }
    if (a.source_ip) { ent.appendChild(el('span', 'mono sub', a.source_ip)); }
    cell(tr, '').appendChild(chip(a.status, a.verdict ? ' · ' + (VERDICT[a.verdict] || a.verdict) : ''));
    cell(tr, a.assignee || '', 'c-assignee');
    const td = cell(tr, '');
    button(td, 'Ouvrir', (ev) => { ev.stopPropagation(); detail(a.alert_id); });
    td.className = 'actions';
    tr.classList.add('clickable');
    tr.addEventListener('click', () => detail(a.alert_id));
    rows.appendChild(tr);
  }
}

// --- Incidents (lot 7) ------------------------------------------------------------
const NEXT = {
  open: ['triage'], triage: ['investigating', 'closed'], investigating: ['containment'],
  containment: ['investigating', 'eradication'], eradication: ['recovery'], recovery: ['post_incident'],
  post_incident: ['closed'], closed: [],
};
let current = null;

async function createIncident(a) {
  try {
    const inc = await api('/api/incidents', 'POST', { title: a.rule_name + ' — ' + (a.source_ip || a.host_name || ''), severity: ['low', 'medium', 'high', 'critical'].includes(a.level) ? a.level : 'medium', alert_ids: [a.alert_id] });
    say(''); location.hash = '#incidents'; await loadIncidents(); showIncident(inc.id);
  } catch (e) { say(e.message); }
}

async function incidentPost(path, body) {
  try { await api('/api/incidents/' + encodeURIComponent(current.incident.id) + path, 'POST', body); say(''); }
  catch (e) { say(e.message); }
  showIncident(current.incident.id); loadIncidents();
}

async function showIncident(id) {
  try { current = await api('/api/incidents/' + encodeURIComponent(id)); } catch (e) { say(e.message); return; }
  const i = current.incident;
  $('incident').hidden = false;
  $('ititle').textContent = i.title;
  $('iinfo').textContent = 'Sévérité ' + (LEVEL[i.severity] || i.severity) + ' · ' + (STATUS[i.status] || i.status) + ' · assigné à ' + (i.assignee || 'personne') + ' · ouvert le ' + when(i.opened_at) + (i.resolution ? ' · résolution : ' + i.resolution : '');
  const acts = $('iactions'); acts.replaceChildren();
  const rep = el('a', 'btn', 'Rapport (Markdown)'); rep.href = '/api/incidents/' + encodeURIComponent(i.id) + '/report'; acts.appendChild(rep);
  if (canTriage()) {
    for (const to of NEXT[i.status] || []) {
      button(acts, '→ ' + (STATUS[to] || to), () => {
        const reason = to === 'closed' ? window.prompt('Motif de clôture (obligatoire)') : null;
        if (to === 'closed' && !reason) { return; }
        incidentPost('/transition', { to: to, reason: reason, version: i.version });
      }, to === 'closed' ? 'small ok' : 'small primary');
    }
    if (i.assignee !== me.name) { button(acts, 'Me l\'assigner', () => incidentPost('/assign', { assignee: me.name, version: i.version })); }
  }
  $('iwork').hidden = !canTriage() || i.status === 'closed';
  assistButton($('iai'), '/api/incidents/' + encodeURIComponent(i.id) + '/assist');
  const fill = (id, items, render, none) => {
    const list = $(id); list.replaceChildren();
    if (!items.length) { list.appendChild(el('li', 'note', none)); return; }
    for (const it of items) { render(list, it); }
  };
  fill('ialerts', current.alerts, (list, a) => {
    const e = li(list, '');
    e.appendChild(el('span', 'pill ' + a.level, LEVEL[a.level] || a.level));
    e.appendChild(el('span', null, a.rule_name));
    e.appendChild(el('span', 'mono', [a.host_name, a.source_ip].filter(Boolean).join(' / ')));
    e.appendChild(chip(a.status));
    if (canTriage() && i.status !== 'closed') { button(e, 'Détacher', () => incidentPost('/alerts/' + encodeURIComponent(a.alert_id) + '/detach')); }
  }, 'Aucune alerte rattachée.');
  fill('isoar', current.actions, (list, s) => {
    const e = li(list, ''); e.appendChild(chip(s.status));
    e.appendChild(el('span', null, s.mode + ' · ' + (s.action || {}).type + ' → ' + (s.action || {}).target));
  }, 'Aucune action de réponse.');
  fill('itasks', current.tasks, (list, t) => {
    const e = li(list, (t.status === 'done' ? '✔ ' : '☐ ') + t.title + (t.done_by ? ' (faite par ' + t.done_by + ')' : ''));
    if (canTriage() && t.status === 'todo') { button(e, 'Faite', () => incidentPost('/tasks/' + encodeURIComponent(t.id) + '/done'), 'small ok'); }
  }, 'Aucune tâche.');
  fill('ievidence', current.evidence, (list, p) => {
    const e = li(list, p.kind + ' · ' + p.name + ' · ' + p.size + ' octets · ' + p.collected_by);
    e.appendChild(el('span', 'mono', 'SHA-256 ' + p.sha256));
    if (p.kind === 'file' || p.kind === 'event') {
      const d = el('a', null, 'télécharger'); d.href = '/api/incidents/' + encodeURIComponent(i.id) + '/evidence/' + encodeURIComponent(p.id); e.appendChild(d);
    }
  }, 'Aucune preuve.');
  fill('itimeline', current.timeline, (list, t) => {
    li(list, when(t.at) + ' · ' + t.actor + ' · ' + t.kind + ' · ' + (t.kind === 'comment' ? t.data.body : JSON.stringify(t.data)));
  }, 'Chronologie vide.');
}

async function loadIncidents() {
  const status = $('istatus').value;
  let list;
  try { list = await api('/api/incidents' + (status ? '?status=' + encodeURIComponent(status) : '')); }
  catch (e) { say(e.message); return; }
  const rows = $('incidents'); rows.replaceChildren();
  if (!list.length) { emptyRow(rows, 7, 'Aucun incident pour ce filtre.'); }
  for (const i of list) {
    const tr = document.createElement('tr');
    cell(tr, when(i.opened_at), 'when');
    pillCell(tr, i.severity);
    cell(tr, i.title);
    cell(tr, i.alert_count, 'num');
    cell(tr, '').appendChild(chip(i.status));
    cell(tr, i.assignee || '');
    button(cell(tr, ''), 'Ouvrir', () => showIncident(i.id));
    rows.appendChild(tr);
  }
  try {
    const m = await api('/api/incidents/metrics?days=30');
    const fmt = (s) => (s == null ? '—' : (s / 60).toFixed(1) + ' min');
    $('imetrics').textContent = '30 jours : ' + m.opened + ' ouverts, ' + m.closed + ' clos · MTTA ' + fmt(m.mtta_seconds) + ' · MTTR ' + fmt(m.mttr_seconds);
  } catch (e) { $('imetrics').textContent = ''; }
}

function readFileBase64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result).split(',')[1] || '');
    r.onerror = () => reject(new Error('lecture du fichier impossible'));
    r.readAsDataURL(file);
  });
}

function wireIncidents() {
  $('istatus').addEventListener('change', loadIncidents);
  $('iaddtask').addEventListener('click', () => { const t = $('itask').value.trim(); if (t) { $('itask').value = ''; incidentPost('/tasks', { title: t }); } });
  $('iaddcomment').addEventListener('click', () => { const c = $('icomment').value.trim(); if (c) { $('icomment').value = ''; incidentPost('/comments', { body: c }); } });
  $('iaddfile').addEventListener('click', async () => {
    const f = $('ifile').files[0];
    if (!f) { return; }
    if (f.size > 1048576) { say('fichier de plus de 1 Mio'); return; }
    try { incidentPost('/evidence', { kind: 'file', name: f.name, content_base64: await readFileBase64(f) }); }
    catch (e) { say(e.message); }
  });
}

// --- Actions de réponse (SOAR), relayées par siem-api -----------------------------
async function decide(a, verb) {
  try { await api('/api/actions/' + encodeURIComponent(a.id) + '/' + verb, 'POST'); say(''); }
  catch (e) { say(e.message); }
  loadActions();
}

async function loadActions() {
  let list;
  try { list = await api('/api/actions'); } catch (e) { say(e.message); return; }
  const rows = $('actions'); rows.replaceChildren();
  const pending = list.filter((a) => a.status === 'pending_approval').length;
  $('kpi-pend').textContent = String(pending);
  $('nav-actions').textContent = pending ? String(pending) : '';
  if (!list.length) { emptyRow(rows, 7, 'Aucune action de réponse.'); return; }
  for (const a of list) {
    const tr = document.createElement('tr');
    cell(tr, when(a['@timestamp']), 'when');
    const need = a.required_approvals || 1, got = (a.approvals || []).length;
    const count = need > 1 && (a.status === 'pending_approval' || got > 0) ? ' (' + got + '/' + need + ')' : '';
    cell(tr, '').appendChild(chip(a.status, count));
    cell(tr, a.mode);
    cell(tr, a.action && a.action.type);
    cell(tr, a.action && a.action.target, 'mono');
    const last = (a.history || []).at(-1) || {};
    cell(tr, (a.playbook || {}).name + ' — ' + (a.alert || {}).rule + (last.detail ? ' · ' + last.detail : ''));
    const td = cell(tr, '');
    if (canDecide() && a.status === 'pending_approval') {
      button(td, 'Approuver', () => decide(a, 'approve'), 'small ok');
      button(td, 'Refuser', () => decide(a, 'reject'), 'small danger');
    }
    if (canDecide() && (a.status === 'executed' || a.status === 'rollback_failed')) {
      button(td, 'Retour arrière', () => decide(a, 'rollback'));
    }
    rows.appendChild(tr);
  }
}

// --- Assistant SOC (lot 12) : résumé vérifié, tracé, jamais suivi d'effet ----------
// Le texte vient d'un modèle qui a lu des logs (potentiellement hostiles) :
// affiché par textContent, comme tout le reste, et marqué « généré par IA ».
function banner(box, text) { box.appendChild(el('p', 'banner', text)); }

function renderAnalysis(box, r) {
  box.replaceChildren();
  banner(box, 'Généré par IA (' + r.provider + ', ' + Math.round((r.latency_ms || 0) / 100) / 10 + ' s) : à vérifier dans les documents cités. Aucune action n\'a été faite.');
  if (r.status !== 'verified') {
    box.appendChild(el('p', 'rejected', (r.status === 'rejected' ? 'Réponse rejetée par les garde-fous : ' : 'Erreur : ') + (r.reason || '')));
    return;
  }
  const o = r.output;
  box.appendChild(el('p', null, o.summary));
  const section = (title, items, fmt) => {
    if (!items.length) { return; }
    box.appendChild(el('h4', null, title));
    const ul = el('ul'); box.appendChild(ul);
    for (const it of items) { fmt(li(ul, ''), it); }
  };
  const cited = (e, it) => { e.textContent = it.text + ' '; e.appendChild(el('cite', null, '[' + it.citations.join(', ') + ']')); };
  section('Faits', o.facts, cited);
  section('Hypothèses', o.hypotheses, (e, it) => { cited(e, it); e.insertBefore(document.createTextNode('(' + it.confidence + ') '), e.firstChild); });
  section('À vérifier', o.next_steps, (e, it) => { e.textContent = it; });
  section('Retiré par les garde-fous', r.issues || [], (e, it) => { e.textContent = it; });
}

function assistButton(box, path) {
  box.replaceChildren();
  if (!canTriage()) { box.appendChild(el('p', 'note', 'Réservé aux rôles analyst et au-dessus.')); return; }
  button(box, 'Résumé par l\'IA', async () => {
    box.replaceChildren(el('p', 'note', 'Analyse en cours (modèle local, jusqu\'à 2 min)…'));
    try { renderAnalysis(box, await api(path, 'POST')); }
    catch (e) { box.replaceChildren(el('p', 'rejected', 'Assistant : ' + e.message)); }
  }, 'small primary');
}

// --- Recherche ------------------------------------------------------------------
function hitsTable(box, hits) {
  const t = el('table'); const head = el('thead'); const hr = document.createElement('tr');
  for (const h of ['Date', 'Source', 'Règle / message', 'Compte / adresse / hôte']) { hr.appendChild(el('th', null, h)); }
  head.appendChild(hr); t.appendChild(head);
  const tb = el('tbody'); t.appendChild(tb);
  for (const h of hits) {
    const tr = document.createElement('tr');
    cell(tr, when(h['@timestamp']), 'when');
    cell(tr, (h.event && (h.event.module || h.event.dataset)) || '');
    const msg = String((h.rule && h.rule.name) || h.message || '');
    const m = cell(tr, msg.length > 220 ? msg.slice(0, 220) + '…' : msg);
    if (msg.length > 220) { m.title = msg; }
    cell(tr, [h.user && h.user.name, h.source && h.source.ip, h.host && h.host.name].filter(Boolean).join(' / '), 'mono');
    tb.appendChild(tr);
  }
  const wrap = el('div', 'table-wrap'); wrap.appendChild(t); box.appendChild(wrap);
}

// Recherche en langage naturel (lot 12b) : plan proposé par l'IA, vérifié. Le plan
// est TOUJOURS affiché ; les résultats viennent d'une requête bornée construite
// par siem-api, pas par le modèle.
async function askSearch() {
  const q = $('nlq').value.trim(); const box = $('nlout');
  if (!q) { return; }
  if (!canTriage()) { box.replaceChildren(el('p', 'note', 'Réservé aux rôles analyst et au-dessus.')); return; }
  box.replaceChildren(el('p', 'note', 'Traduction de la question (modèle local, jusqu\'à 2 min)…'));
  let r;
  try { r = await api('/api/search/assist', 'POST', { question: q }); }
  catch (e) { box.replaceChildren(el('p', 'rejected', 'Recherche assistée : ' + e.message)); return; }
  box.replaceChildren();
  banner(box, 'Plan généré par IA (' + r.provider + ', ' + Math.round((r.latency_ms || 0) / 100) / 10 + ' s), vérifié par le SIEM.');
  if (r.status !== 'verified') {
    box.appendChild(el('p', 'rejected', (r.status === 'rejected' ? 'Plan refusé : ' : 'Erreur : ') + (r.reason || '')));
    return;
  }
  const o = r.output;
  box.appendChild(el('p', null, o.explanation));
  box.appendChild(el('p', 'note mono', 'cible ' + o.target + ' · ' + o.hours + ' h' + o.filters.map((f) => ' · ' + f.field + ' = ' + f.value).join('') + (o.text ? ' · mots-clés « ' + o.text + ' »' : '')));
  const res = r.results || {};
  if (res.error) { box.appendChild(el('p', 'rejected', res.error)); return; }
  box.appendChild(el('p', 'note', (res.total || 0) + ' résultat(s)' + ((res.hits || []).length < (res.total || 0) ? ', les ' + res.hits.length + ' plus récents affichés' : '')));
  if ((res.hits || []).length) { hitsTable(box, res.hits); }
}

async function directSearch() {
  const q = $('sq').value.trim(); const box = $('sout');
  if (!q) { return; }
  box.replaceChildren(el('p', 'note', 'Recherche…'));
  let r;
  try { r = await api('/api/search?q=' + encodeURIComponent(q) + '&target=' + encodeURIComponent($('starget').value)); }
  catch (e) { box.replaceChildren(el('p', 'rejected', e.message)); return; }
  box.replaceChildren(el('p', 'note', (r.total || 0) + ' résultat(s) sur 24 h' + (r.timed_out ? ' (délai dépassé : résultats partiels)' : '')));
  if ((r.hits || []).length) { hitsTable(box, r.hits); }
}

// --- Actifs et rapport (lot 13b) ----------------------------------------------------
const CRIT = { critical: 'critique', high: 'élevée', medium: 'moyenne', low: 'faible' };

async function loadAssets() {
  let r;
  try { r = await api('/api/assets'); } catch (e) { say(e.message); return; }
  const rows = $('assetrows'); rows.replaceChildren();
  $('assetnote').textContent = r.open_alerts_uninventoried + ' alerte(s) ouverte(s) sur des hôtes non inventoriés';
  if (!r.assets.length) { emptyRow(rows, 6, 'Inventaire vide.'); return; }
  for (const x of r.assets) {
    const a = x.asset; const tr = document.createElement('tr');
    const name = cell(tr, a.name); if (a.description) { name.title = a.description; }
    cell(tr, '').appendChild(el('span', 'pill ' + a.criticality, CRIT[a.criticality] || a.criticality));
    cell(tr, '× ' + String(x.factor).replace('.', ','), 'num');
    cell(tr, a.owner);
    cell(tr, a.hosts.join(', '), 'mono');
    cell(tr, x.open_alerts, 'num');
    rows.appendChild(tr);
  }
}

function reportLinks() {
  const days = $('repdays').value;
  const sections = [...document.querySelectorAll('#repform input[type=checkbox]:checked')].map((c) => c.value);
  const q = 'days=' + encodeURIComponent(days) + (sections.length ? '&sections=' + encodeURIComponent(sections.join(',')) : '');
  $('report').href = '/api/reports/soc?format=markdown&' + q;
  $('reportjson').href = '/api/reports/soc?' + q;
  const none = String(!sections.length);
  $('report').setAttribute('aria-disabled', none);
  $('reportjson').setAttribute('aria-disabled', none);
}

// --- Démarrage ----------------------------------------------------------------------
document.addEventListener('DOMContentLoaded', async () => {
  $('out').addEventListener('click', async () => {
    await fetch('/logout', { method: 'POST', headers: { 'X-SIEM-Request': '1' }, credentials: 'same-origin' });
    location.href = '/login';
  });
  $('reload').addEventListener('click', () => { load(); loadActions(); loadKpis(); });
  $('status').addEventListener('change', load);
  $('order').addEventListener('change', () => { $('status').disabled = $('order').value === 'priority'; load(); });
  $('dclose').addEventListener('click', () => {
    $('detail').hidden = true; selected = null;
    for (const tr of $('rows').children) { tr.classList.remove('selected'); }
  });
  $('nlform').addEventListener('submit', (ev) => { ev.preventDefault(); askSearch(); });
  for (const b of $('nlexamples').querySelectorAll('button')) { b.addEventListener('click', () => { $('nlq').value = b.textContent; $('nlq').focus(); }); }
  $('sform').addEventListener('submit', (ev) => { ev.preventDefault(); directSearch(); });
  $('repform').addEventListener('change', reportLinks);
  $('repform').addEventListener('submit', (ev) => ev.preventDefault());
  for (const id of ['report', 'reportjson']) {
    $(id).addEventListener('click', (ev) => { if ($(id).getAttribute('aria-disabled') === 'true') { ev.preventDefault(); say('Choisir au moins une section.'); } });
  }
  window.addEventListener('hashchange', () => show(location.hash.slice(1)));
  try { me = await api('/api/whoami'); } catch (e) { return; }
  $('who').textContent = me.name;
  $('role').textContent = ROLE[me.role] || me.role;
  $('avatar').textContent = (me.name || '?').slice(0, 2);
  show(location.hash.slice(1));
  reportLinks();
  wireIncidents();
  load(); loadActions(); loadIncidents(); loadKpis();
  setInterval(() => { load(); loadActions(); loadIncidents(); loadKpis(); }, 15000);
});
