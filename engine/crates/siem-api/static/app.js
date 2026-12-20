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
    $('detail').hidden = false;
  } catch (e) { $('msg').textContent = e.message; }
}

async function load() {
  const status = $('status').value;
  let list;
  try { list = await api('/api/alerts' + (status ? '?status=' + encodeURIComponent(status) : '')); }
  catch (e) { $('msg').textContent = e.message; return; }
  const rows = $('rows'); rows.replaceChildren();
  for (const a of list) {
    const tr = document.createElement('tr');
    cell(tr, new Date(a.alert_ts).toLocaleString());
    cell(tr, a.level, a.level);
    cell(tr, a.risk_score);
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
    }
    rows.appendChild(tr);
  }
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
  try { me = await api('/api/whoami'); $('who').textContent = me.name + ' (' + me.role + ')'; } catch (e) { return; }
  load(); loadActions();
  setInterval(() => { load(); loadActions(); }, 15000);
});
