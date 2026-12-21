// Interface de triage. Toutes les données affichées (dont celles venues des
// logs, donc potentiellement de l'attaquant) passent par textContent : jamais
// d'interprétation HTML. Aucun script en ligne : la CSP l'interdit.
'use strict';
let me = { role: 'viewer' };
const canTriage = () => ['analyst', 'responder', 'admin'].includes(me.role);
const $ = (id) => document.getElementById(id);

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

function cell(tr, text, cls) {
  const td = document.createElement('td');
  td.textContent = text == null ? '' : String(text);
  if (cls) { td.className = cls; }
  tr.appendChild(td);
  return td;
}

function button(td, label, onclick) {
  const b = document.createElement('button');
  b.type = 'button'; b.textContent = label; b.addEventListener('click', onclick);
  td.appendChild(b);
}

async function act(a, body, path) {
  try {
    await api('/api/alerts/' + encodeURIComponent(a.alert_id) + path, 'POST', Object.assign({ version: a.version }, body));
    $('msg').textContent = '';
  } catch (e) { $('msg').textContent = e.message; }
  load();
}

async function detail(a) {
  try {
    const d = await api('/api/alerts/' + encodeURIComponent(a.alert_id));
    $('doc').textContent = JSON.stringify(d, null, 2);
    assistButton($('aiassist'), '/api/alerts/' + encodeURIComponent(a.alert_id) + '/assist');
    $('detail').hidden = false;
  } catch (e) { $('msg').textContent = e.message; }
}

async function load() {
  const status = $('status').value;
  const byPriority = $('order').value === 'priority';
  let list;
  try {
    list = byPriority ? await api('/api/alerts/priority')
      : await api('/api/alerts' + (status ? '?status=' + encodeURIComponent(status) : ''));
  }
  catch (e) { $('msg').textContent = e.message; return; }
  const rows = $('rows'); rows.replaceChildren();
  for (const a of list) {
    const tr = document.createElement('tr');
    cell(tr, new Date(a.alert_ts).toLocaleString());
    cell(tr, a.level, a.level);
    cell(tr, a.risk_score);
    const p = cell(tr, a.priority == null ? '' : a.priority.toFixed(1));
    if (a.priority_explain) { p.title = a.priority_explain; p.className = 'prio'; }
    cell(tr, a.rule_name);
    cell(tr, [a.host_name, a.source_ip].filter(Boolean).join(' / '));
    cell(tr, a.status + (a.verdict ? ' (' + a.verdict + ')' : ''));
    cell(tr, a.assignee || '');
    const td = cell(tr, '');
    button(td, 'Détail', () => detail(a));
    if (canTriage()) {
      if (a.status === 'new') { button(td, 'Prendre en compte', () => act(a, { to: 'acknowledged' }, '/transition')); }
      if (a.status === 'new' || a.status === 'acknowledged') { button(td, 'Commencer', () => act(a, { to: 'in_progress' }, '/transition')); }
      if (a.status !== 'closed') {
        button(td, 'Vrai positif', () => act(a, { to: 'closed', verdict: 'true_positive' }, '/transition'));
        button(td, 'Faux positif', () => act(a, { to: 'closed', verdict: 'false_positive' }, '/transition'));
        button(td, 'Légitime', () => act(a, { to: 'closed', verdict: 'benign' }, '/transition'));
      } else { button(td, 'Rouvrir', () => act(a, { to: 'in_progress' }, '/transition')); }
      if (a.assignee !== me.name) { button(td, 'Me l\'assigner', () => act(a, { assignee: me.name }, '/assign')); }
      button(td, 'Créer un incident', () => createIncident(a));
    }
    rows.appendChild(tr);
  }
}


// --- Incidents (lot 7) ---
const NEXT = {
  open: ['triage'], triage: ['investigating', 'closed'], investigating: ['containment'],
  containment: ['investigating', 'eradication'], eradication: ['recovery'], recovery: ['post_incident'],
  post_incident: ['closed'], closed: [],
};
let current = null;

function li(list, text) { const e = document.createElement('li'); e.textContent = text; list.appendChild(e); return e; }

async function createIncident(a) {
  try {
    const inc = await api('/api/incidents', 'POST', { title: a.rule_name + ' — ' + (a.source_ip || a.host_name || ''), severity: ['low', 'medium', 'high', 'critical'].includes(a.level) ? a.level : 'medium', alert_ids: [a.alert_id] });
    $('msg').textContent = ''; loadIncidents(); showIncident(inc.id);
  } catch (e) { $('msg').textContent = e.message; }
}

async function incidentPost(path, body) {
  try { await api('/api/incidents/' + encodeURIComponent(current.incident.id) + path, 'POST', body); $('msg').textContent = ''; }
  catch (e) { $('msg').textContent = e.message; }
  showIncident(current.incident.id); loadIncidents();
}

async function showIncident(id) {
  try { current = await api('/api/incidents/' + encodeURIComponent(id)); } catch (e) { $('msg').textContent = e.message; return; }
  const i = current.incident;
  $('incident').hidden = false;
  $('ititle').textContent = i.title;
  $('iinfo').textContent = 'Sévérité ' + i.severity + ' · statut ' + i.status + ' · assigné à ' + (i.assignee || 'personne') + ' · ouvert le ' + new Date(i.opened_at).toLocaleString() + (i.resolution ? ' · résolution : ' + i.resolution : '');
  const acts = $('iactions'); acts.replaceChildren();
  const rep = document.createElement('a'); rep.textContent = 'Rapport (Markdown)'; rep.href = '/api/incidents/' + encodeURIComponent(i.id) + '/report'; acts.appendChild(rep);
  acts.appendChild(document.createTextNode(' '));
  if (canTriage()) {
    for (const to of NEXT[i.status] || []) {
      button(acts, '→ ' + to, () => {
        const reason = to === 'closed' ? window.prompt('Motif de clôture (obligatoire)') : null;
        if (to === 'closed' && !reason) { return; }
        incidentPost('/transition', { to: to, reason: reason, version: i.version });
      });
    }
    if (i.assignee !== me.name) { button(acts, 'Me l\'assigner', () => incidentPost('/assign', { assignee: me.name, version: i.version })); }
  }
  $('iwork').hidden = !canTriage() || i.status === 'closed';
  assistButton($('iai'), '/api/incidents/' + encodeURIComponent(i.id) + '/assist');
  const al = $('ialerts'); al.replaceChildren();
  for (const a of current.alerts) {
    const e = li(al, new Date(a.alert_ts).toLocaleString() + ' · ' + a.level + ' · ' + a.rule_name + ' · ' + [a.host_name, a.source_ip].filter(Boolean).join(' / ') + ' · ' + a.status + ' ');
    if (canTriage() && i.status !== 'closed') { button(e, 'Détacher', () => incidentPost('/alerts/' + encodeURIComponent(a.alert_id) + '/detach')); }
  }
  const so = $('isoar'); so.replaceChildren();
  for (const s of current.actions) { li(so, s.status + ' · ' + s.mode + ' · ' + (s.action || {}).type + ' → ' + (s.action || {}).target); }
  const ta = $('itasks'); ta.replaceChildren();
  for (const t of current.tasks) {
    const e = li(ta, (t.status === 'done' ? '✔ ' : '☐ ') + t.title + (t.done_by ? ' (faite par ' + t.done_by + ')' : '') + ' ');
    if (canTriage() && t.status === 'todo') { button(e, 'Faite', () => incidentPost('/tasks/' + encodeURIComponent(t.id) + '/done')); }
  }
  const ev = $('ievidence'); ev.replaceChildren();
  for (const p of current.evidence) {
    const e = li(ev, p.kind + ' · ' + p.name + ' · ' + p.size + ' octets · SHA-256 ' + p.sha256 + ' · ' + p.collected_by + ' ');
    if (p.kind === 'file' || p.kind === 'event') {
      const d = document.createElement('a'); d.textContent = 'télécharger';
      d.href = '/api/incidents/' + encodeURIComponent(i.id) + '/evidence/' + encodeURIComponent(p.id); e.appendChild(d);
    }
  }
  const tl = $('itimeline'); tl.replaceChildren();
  for (const t of current.timeline) {
    li(tl, new Date(t.at).toLocaleString() + ' · ' + t.actor + ' · ' + t.kind + ' · ' + (t.kind === 'comment' ? t.data.body : JSON.stringify(t.data)));
  }
}

async function loadIncidents() {
  const status = $('istatus').value;
  let list;
  try { list = await api('/api/incidents' + (status ? '?status=' + encodeURIComponent(status) : '')); }
  catch (e) { $('msg').textContent = e.message; return; }
  const rows = $('incidents'); rows.replaceChildren();
  for (const i of list) {
    const tr = document.createElement('tr');
    cell(tr, new Date(i.opened_at).toLocaleString());
    cell(tr, i.severity, i.severity);
    cell(tr, i.title);
    cell(tr, i.alert_count);
    cell(tr, i.status);
    cell(tr, i.assignee || '');
    button(cell(tr, ''), 'Ouvrir', () => showIncident(i.id));
    rows.appendChild(tr);
  }
  try {
    const m = await api('/api/incidents/metrics?days=30');
    const fmt = (s) => s == null ? '—' : (s / 60).toFixed(1) + ' min';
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
    if (f.size > 1048576) { $('msg').textContent = 'fichier de plus de 1 Mio'; return; }
    try { incidentPost('/evidence', { kind: 'file', name: f.name, content_base64: await readFileBase64(f) }); }
    catch (e) { $('msg').textContent = e.message; }
  });
}

// --- Actions de réponse (SOAR), relayées par siem-api ---
const canDecide = () => ['responder', 'admin'].includes(me.role);

async function decide(a, verb) {
  try { await api('/api/actions/' + encodeURIComponent(a.id) + '/' + verb, 'POST'); $('msg').textContent = ''; }
  catch (e) { $('msg').textContent = e.message; }
  loadActions();
}

async function loadActions() {
  let list;
  try { list = await api('/api/actions'); } catch (e) { $('msg').textContent = e.message; return; }
  const rows = $('actions'); rows.replaceChildren();
  for (const a of list) {
    const tr = document.createElement('tr');
    cell(tr, new Date(a['@timestamp']).toLocaleString());
    const need = a.required_approvals || 1, got = (a.approvals || []).length;
    const count = need > 1 && (a.status === 'pending_approval' || got > 0) ? ' (' + got + '/' + need + ' approbations)' : '';
    cell(tr, a.status + count, a.status);
    cell(tr, a.mode);
    cell(tr, a.action && a.action.type);
    cell(tr, a.action && a.action.target);
    const last = (a.history || []).at(-1) || {};
    cell(tr, (a.playbook || {}).name + ' — ' + (a.alert || {}).rule + (last.detail ? ' · ' + last.detail : ''));
    const td = cell(tr, '');
    if (canDecide() && a.status === 'pending_approval') {
      button(td, 'Approuver', () => decide(a, 'approve'));
      button(td, 'Refuser', () => decide(a, 'reject'));
    }
    if (canDecide() && (a.status === 'executed' || a.status === 'rollback_failed')) {
      button(td, 'Retour arrière', () => decide(a, 'rollback'));
    }
    rows.appendChild(tr);
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  $('out').addEventListener('click', async () => {
    await fetch('/logout', { method: 'POST', headers: { 'X-SIEM-Request': '1' }, credentials: 'same-origin' });
    location.href = '/login';
  });
  $('reload').addEventListener('click', () => { load(); loadActions(); });
  $('status').addEventListener('change', load);
  $('order').addEventListener('change', () => { $('status').disabled = $('order').value === 'priority'; load(); });
  $('nlform').addEventListener('submit', (ev) => { ev.preventDefault(); askSearch(); });
  try { me = await api('/api/whoami'); $('who').textContent = me.name + ' (' + me.role + ')'; } catch (e) { return; }
  wireIncidents();
  load(); loadActions(); loadIncidents();
  setInterval(() => { load(); loadActions(); loadIncidents(); }, 15000);
});

// --- Assistant SOC (lot 12) : résumé vérifié, tracé, jamais suivi d'effet ---
// Le texte vient d'un modèle qui a lu des logs (potentiellement hostiles) :
// affiché par textContent, comme tout le reste, et marqué « généré par IA ».
function renderAnalysis(box, r) {
  box.replaceChildren();
  const banner = document.createElement('p'); banner.className = 'banner';
  banner.textContent = 'Généré par IA (' + r.provider + ', ' + Math.round((r.latency_ms || 0) / 100) / 10 + ' s) : à vérifier dans les documents cités. Aucune action n\'a été faite.';
  box.appendChild(banner);
  if (r.status !== 'verified') {
    const p = document.createElement('p'); p.className = 'rejected';
    p.textContent = (r.status === 'rejected' ? 'Réponse rejetée par les garde-fous : ' : 'Erreur : ') + (r.reason || '');
    box.appendChild(p); return;
  }
  const o = r.output;
  const s = document.createElement('p'); s.textContent = o.summary; box.appendChild(s);
  const section = (title, items, fmt) => {
    if (!items.length) { return; }
    const h = document.createElement('h4'); h.textContent = title; box.appendChild(h);
    const ul = document.createElement('ul'); box.appendChild(ul);
    for (const it of items) { fmt(li(ul, ''), it); }
  };
  const cited = (e, it) => {
    e.textContent = it.text + ' ';
    const c = document.createElement('cite'); c.textContent = '[' + it.citations.join(', ') + ']'; e.appendChild(c);
  };
  section('Faits', o.facts, cited);
  section('Hypothèses', o.hypotheses, (e, it) => { cited(e, it); e.insertBefore(document.createTextNode('(' + it.confidence + ') '), e.firstChild); });
  section('À vérifier', o.next_steps, (e, it) => { e.textContent = it; });
  section('Retiré par les garde-fous', r.issues || [], (e, it) => { e.textContent = it; });
}

function assistButton(box, path) {
  box.replaceChildren();
  if (!canTriage()) { return; }
  button(box, 'Résumé par l\'IA', async () => {
    box.replaceChildren(document.createTextNode('Analyse en cours (modèle local, jusqu\'à 2 min)…'));
    try { renderAnalysis(box, await api(path, 'POST')); }
    catch (e) { box.textContent = 'Assistant : ' + e.message; }
  });
}

// --- Recherche en langage naturel (lot 12b) : plan proposé par l'IA, vérifié ---
// Le plan est TOUJOURS affiché : l'analyste voit ce qui a été cherché et peut
// refaire la recherche à la main. Les résultats viennent d'une requête bornée
// construite par siem-api, pas par le modèle.
async function askSearch() {
  const q = $('nlq').value.trim(); const box = $('nlout');
  if (!q) { return; }
  if (!canTriage()) { box.textContent = 'Réservé aux rôles analyst et au-dessus.'; return; }
  box.replaceChildren(document.createTextNode('Traduction de la question (modèle local, jusqu\'à 2 min)…'));
  let r;
  try { r = await api('/api/search/assist', 'POST', { question: q }); }
  catch (e) { box.textContent = 'Recherche assistée : ' + e.message; return; }
  box.replaceChildren();
  const banner = document.createElement('p'); banner.className = 'banner';
  banner.textContent = 'Plan généré par IA (' + r.provider + ', ' + Math.round((r.latency_ms || 0) / 100) / 10 + ' s), vérifié par le SIEM.';
  box.appendChild(banner);
  if (r.status !== 'verified') {
    const p = document.createElement('p'); p.className = 'rejected';
    p.textContent = (r.status === 'rejected' ? 'Plan refusé : ' : 'Erreur : ') + (r.reason || '');
    box.appendChild(p); return;
  }
  const o = r.output;
  const plan = document.createElement('p');
  plan.textContent = o.explanation + ' — cible : ' + o.target + ', ' + o.hours + ' h'
    + o.filters.map((f) => ', ' + f.field + ' = ' + f.value).join('') + (o.text ? ', mots-clés : « ' + o.text + ' »' : '');
  box.appendChild(plan);
  const res = r.results || {};
  if (res.error) { const p = document.createElement('p'); p.className = 'rejected'; p.textContent = res.error; box.appendChild(p); return; }
  const n = document.createElement('p'); n.className = 'note';
  n.textContent = (res.total || 0) + ' résultat(s)' + ((res.hits || []).length < (res.total || 0) ? ', les ' + res.hits.length + ' plus récents affichés' : '');
  box.appendChild(n);
  const t = document.createElement('table'); const tb = document.createElement('tbody'); t.appendChild(tb);
  for (const h of res.hits || []) {
    const tr = document.createElement('tr');
    cell(tr, h['@timestamp'] ? new Date(h['@timestamp']).toLocaleString() : '');
    cell(tr, (h.event && (h.event.module || h.event.dataset)) || '');
    cell(tr, (h.rule && h.rule.name) || h.message || '');
    cell(tr, [h.user && h.user.name, h.source && h.source.ip, h.host && h.host.name].filter(Boolean).join(' / '));
    tb.appendChild(tr);
  }
  box.appendChild(t);
}
