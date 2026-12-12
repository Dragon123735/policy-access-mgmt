/* Policy-as-Code UI. Plain JS, no build step. Talks to the same REST API as the CLI.
 *
 * Security notes:
 *  - All dynamic text is inserted with textContent (never innerHTML) => no XSS from policy
 *    names, audit subjects, or server error messages.
 *  - The JWT lives in sessionStorage (cleared when the tab closes). Trade-off: readable by any
 *    script running on this origin, hence the strict no-innerHTML rule above. An HttpOnly
 *    cookie would be stronger but brings CSRF concerns; see README.
 */
(() => {
  'use strict';

  const API = ''; // same origin: nginx proxies /api to the Spring Boot app
  // Keycloak's token endpoint is reached through nginx on the same origin (no CORS involved).
  // INTERIM (phase 1): resource-owner password grant via the dev client "pac-ui". Phase 6 replaces
  // this with Authorization Code + PKCE and turns direct grants off.
  const OIDC = '/auth/token'; // same-origin: nginx proxies it to Keycloak's token endpoint
  const AUDIT_PAGE = 25;
  const state = { token: sessionStorage.getItem('token'), refresh: sessionStorage.getItem('refresh'), roles: JSON.parse(sessionStorage.getItem('roles') || '[]'),
                  user: sessionStorage.getItem('user'), auditOffset: 0, auditTotal: 0, editingId: null };

  const $ = (id) => document.getElementById(id);

  /** Tiny element builder: el('td', {class: 'mono'}, 'text', childNode) */
  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'onclick') node.addEventListener('click', v); else node.setAttribute(k, v);
    }
    for (const c of children) node.append(c instanceof Node ? c : document.createTextNode(String(c ?? '')));
    return node;
  }

  function show(id, visible) { $(id).classList.toggle('d-none', !visible); }

  function notify(message, kind = 'danger') {
    const box = $('alert');
    box.className = `alert alert-${kind}`;
    box.textContent = message;
    if (kind === 'success') setTimeout(() => show('alert', false), 3000);
  }
  function clearNotice() { show('alert', false); }

  async function api(method, path, body, retried = false) {
    const headers = { 'Accept': 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (state.token) headers['Authorization'] = `Bearer ${state.token}`;
    let res;
    try {
      res = await fetch(API + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    } catch (e) {
      throw new Error('Cannot reach the API');
    }
    if (res.status === 401 && !retried) {
      // Access tokens are short-lived (5 min); use the refresh token once. Keycloak rotates it on use.
      if (await refreshTokens()) return api(method, path, body, true);
      logout();
      throw new Error('Session expired, please sign in again');
    }
    if (res.status === 429) throw new Error('Rate limit exceeded, slow down');
    const text = await res.text();
    const data = text ? JSON.parse(text) : null;
    if (res.status === 403) throw new Error(`Forbidden (403): ${(data && data.message) || 'not allowed'}`);
    if (!res.ok) {
      const details = data && data.details && data.details.length ? ` (${data.details.join('; ')})` : '';
      throw new Error(((data && data.message) || `HTTP ${res.status}`) + details);
    }
    return data;
  }

  const isAdmin = () => state.roles.includes('ADMIN');

  // Decode (NOT verify) the token payload for display purposes only; the server verifies every request.
  function claimsOf(jwt) {
    try { return JSON.parse(atob(jwt.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))); } catch (e) { return {}; }
  }

  function storeTokens(t) {
    state.token = t.access_token; state.refresh = t.refresh_token;
    const c = claimsOf(t.access_token);
    state.roles = (c.realm_access && c.realm_access.roles) || [];
    state.user = c.preferred_username || 'unknown';
    sessionStorage.setItem('token', state.token);
    sessionStorage.setItem('refresh', state.refresh || '');
    sessionStorage.setItem('roles', JSON.stringify(state.roles));
    sessionStorage.setItem('user', state.user);
  }

  async function tokenRequest(params) {
    const res = await fetch(OIDC, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                                    body: new URLSearchParams({ client_id: 'pac-ui', ...params }) });
    if (!res.ok) return null;
    return res.json();
  }

  async function refreshTokens() {
    if (!state.refresh) return false;
    const t = await tokenRequest({ grant_type: 'refresh_token', refresh_token: state.refresh });
    if (!t) return false;
    storeTokens(t);
    return true;
  }

  // ---------- auth / navigation ----------------------------------------------------------------
  function render() {
    const loggedIn = !!state.token;
    show('login-view', !loggedIn);
    show('dashboard-view', loggedIn);
    show('userbox', loggedIn);
    if (!loggedIn) return;
    $('whoami').textContent = `${state.user} (${state.roles.join(', ')})`;
    document.querySelectorAll('.admin-only').forEach((n) => n.classList.toggle('d-none', !isAdmin()));
    switchTab('test');
    if (isAdmin()) refreshPendingBadge();
  }

  function logout() {
    sessionStorage.clear();
    Object.assign(state, { token: null, refresh: null, roles: [], user: null });
    render();
  }

  function switchTab(name) {
    clearNotice();
    ['test', 'policies', 'approvals', 'rebac', 'audit'].forEach((t) => show(`tab-${t}`, t === name));
    document.querySelectorAll('#tabs .nav-link').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
    if (name === 'policies') loadPolicies();
    if (name === 'audit') loadAudit();
    if (name === 'approvals') loadChanges();
    if (name === 'rebac' && !$('rb-subject').value) $('rb-subject').value = `user:${state.user}`;
  }

  $('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearNotice();
    try {
      const t = await tokenRequest({ grant_type: 'password', username: $('username').value, password: $('password').value });
      if (!t) throw new Error('Invalid username or password');
      storeTokens(t);
      $('password').value = '';
      render();
    } catch (err) { notify(err.message); }
  });
  $('logout').addEventListener('click', logout);
  document.querySelectorAll('#tabs .nav-link').forEach((b) => b.addEventListener('click', () => switchTab(b.dataset.tab)));

  // ---------- test authorization -----------------------------------------------------------------
  $('authz-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearNotice();
    let payload;
    try {
      payload = { subject: JSON.parse($('az-subject').value), resource: JSON.parse($('az-resource').value),
                  action: $('az-action').value, context: JSON.parse($('az-context').value || '{}') };
    } catch (err) { return notify(`Invalid JSON: ${err.message}`); }
    try {
      const r = await api('POST', '/api/v1/authorize', payload);
      $('az-result').replaceChildren(
        el('div', { class: `alert ${r.allowed ? 'alert-success' : 'alert-danger'} mb-2` },
          el('strong', {}, r.allowed ? 'ALLOWED' : 'DENIED'), ` — ${r.reason}`),
        el('div', { class: 'small text-muted' }, 'Decision ID: ', el('span', { class: 'mono' }, r.decision_id)));
    } catch (err) { notify(err.message); }
  });

  // ---------- policies -----------------------------------------------------------------------------
  async function loadPolicies() {
    try {
      const policies = await api('GET', '/api/v1/policies');
      const rows = policies.map((p) => el('tr', {},
        el('td', {}, p.name), el('td', {}, p.description || ''), el('td', {}, p.version),
        el('td', { class: 'mono' }, new Date(p.updated_at).toLocaleString()),
        el('td', { class: 'text-end text-nowrap' },
          el('button', { class: 'btn btn-sm btn-outline-secondary me-1', onclick: () => openHistory(p) }, 'History'),
          el('button', { class: 'btn btn-sm btn-outline-primary me-1', onclick: () => openEditor(p) }, 'Edit'),
          el('button', { class: 'btn btn-sm btn-outline-danger', onclick: () => removePolicy(p) }, 'Delete'))));
      $('policy-rows').replaceChildren(...(rows.length ? rows : [el('tr', {}, el('td', { colspan: 5, class: 'text-muted' }, 'No policies yet')) ]));
    } catch (err) { notify(err.message); }
  }

  function openEditor(policy) {
    state.editingId = policy ? policy.id : null;
    $('editor-title').textContent = policy ? `Edit "${policy.name}" (v${policy.version})` : 'New policy';
    $('p-name').value = policy ? policy.name : '';
    $('p-desc').value = policy ? (policy.description || '') : '';
    $('p-rego').value = policy ? policy.rego_code : 'package authz\n\nimport rego.v1\n\nallow if {\n\tinput.action == "read"\n}\n';
    show('policy-editor', true);
  }
  $('new-policy').addEventListener('click', () => openEditor(null));
  $('cancel-edit').addEventListener('click', () => show('policy-editor', false));

  $('policy-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearNotice();
    const body = { name: $('p-name').value, description: $('p-desc').value, rego_code: $('p-rego').value };
    try {
      const cr = state.editingId ? await api('PUT', `/api/v1/policies/${state.editingId}`, body)
                                 : await api('POST', '/api/v1/policies', body);
      show('policy-editor', false);
      notify(cr.status === 'APPROVED' ? 'Change applied' : 'Change request submitted: another admin must approve it (Approvals tab)', 'success');
      loadPolicies(); refreshPendingBadge();
    } catch (err) { notify(err.message); } // includes OPA's Rego compile errors
  });

  async function removePolicy(p) {
    if (!confirm(`Request deletion of policy "${p.name}"? A second admin must approve it.`)) return;
    try { await api('DELETE', `/api/v1/policies/${p.id}`); notify('Deletion requested: another admin must approve it', 'success'); loadPolicies(); refreshPendingBadge(); }
    catch (err) { notify(err.message); }
  }

  // ---------- audit ---------------------------------------------------------------------------------
  async function loadAudit() {
    try {
      const page = await api('GET', `/api/v1/audit?limit=${AUDIT_PAGE}&offset=${state.auditOffset}`);
      state.auditTotal = page.total;
      const rows = page.items.map((a) => el('tr', {},
        el('td', { class: 'mono' }, a.seq ?? '—'),
        el('td', { class: 'mono text-nowrap' }, new Date(a.timestamp).toLocaleString()),
        el('td', { class: 'text-nowrap' }, a.kind),
        el('td', {}, el('span', { class: `badge ${a.allowed ? 'text-bg-success' : 'text-bg-danger'}` }, a.allowed ? 'ALLOW' : 'DENY')),
        el('td', { class: 'text-nowrap' }, a.action),
        el('td', { class: 'mono' }, JSON.stringify(a.subject)),
        el('td', { class: 'mono' }, JSON.stringify(a.resource)),
        el('td', { class: 'wrap' }, a.reason || ''),
        el('td', { class: 'mono' }, a.decision_id)));
      $('audit-rows').replaceChildren(...(rows.length ? rows : [el('tr', {}, el('td', { colspan: 9, class: 'text-muted' }, 'No decisions recorded yet'))]));
      const from = page.total === 0 ? 0 : state.auditOffset + 1;
      $('audit-range').textContent = `${from}–${Math.min(state.auditOffset + AUDIT_PAGE, page.total)} of ${page.total}`;
      $('audit-prev').disabled = state.auditOffset === 0;
      $('audit-next').disabled = state.auditOffset + AUDIT_PAGE >= page.total;
    } catch (err) { notify(err.message); }
  }
  $('audit-prev').addEventListener('click', () => { state.auditOffset = Math.max(0, state.auditOffset - AUDIT_PAGE); loadAudit(); });
  $('audit-next').addEventListener('click', () => { state.auditOffset += AUDIT_PAGE; loadAudit(); });
  $('audit-refresh').addEventListener('click', () => { state.auditOffset = 0; loadAudit(); });

  // ---------- policy history, diff, simulate ---------------------------------------------------------
  function diffText(d) { return `${d.lines.join('\n')}\n\n+${d.additions} -${d.deletions}`; }

  async function openHistory(p) {
    try {
      const versions = await api('GET', `/api/v1/policies/${p.id}/versions`);
      $('history-title').textContent = `History of "${p.name}"`;
      const rows = versions.map((v, i) => el('tr', {},
        el('td', {}, `v${v.version}`), el('td', {}, v.name), el('td', {}, v.created_by),
        el('td', { class: 'mono' }, new Date(v.created_at).toLocaleString()),
        el('td', { class: 'text-end text-nowrap' },
          i + 1 < versions.length ? el('button', { class: 'btn btn-sm btn-outline-secondary me-1', onclick: async () => {
            try { const d = await api('GET', `/api/v1/policies/${p.id}/diff?from=${versions[i + 1].version}&to=${v.version}`);
                  $('diff-view').textContent = diffText(d); show('diff-view', true); } catch (err) { notify(err.message); } } }, 'Diff vs previous') : '',
          i > 0 ? el('button', { class: 'btn btn-sm btn-outline-warning', onclick: async () => {
            if (!confirm(`Request rollback to v${v.version}? This adds a NEW version with the old content and needs a second admin.`)) return;
            try { await api('POST', `/api/v1/policies/${p.id}/rollback`, { target_version: v.version });
                  notify('Rollback requested: another admin must approve it', 'success'); refreshPendingBadge(); } catch (err) { notify(err.message); } } }, 'Roll back to this') : '')));
      $('history-rows').replaceChildren(...rows);
      show('diff-view', false); show('history', true);
    } catch (err) { notify(err.message); }
  }

  $('simulate').addEventListener('click', async () => {
    clearNotice();
    try {
      const body = { rego_code: $('p-rego').value, limit: 100 };
      if (state.editingId) body.policy_id = state.editingId;
      const r = await api('POST', '/api/v1/policies/simulate', body);
      const summary = el('div', { class: `alert ${r.newly_allowed || r.newly_denied ? 'alert-warning' : 'alert-success'} mb-2` },
        `Replayed ${r.evaluated} recent decisions: ${r.unchanged} unchanged, ${r.newly_allowed} would become ALLOWED, ${r.newly_denied} would become DENIED.`);
      const flips = r.flips.map((f) => el('tr', {}, el('td', {}, f.action),
        el('td', { class: 'mono' }, JSON.stringify(f.subject)), el('td', { class: 'mono' }, JSON.stringify(f.resource)),
        el('td', {}, `${f.before ? 'ALLOW' : 'DENY'} → ${f.after ? 'ALLOW' : 'DENY'}`)));
      const table = flips.length ? el('table', { class: 'table table-sm' },
        el('thead', {}, el('tr', {}, el('th', {}, 'Action'), el('th', {}, 'Subject'), el('th', {}, 'Resource'), el('th', {}, 'Change'))),
        el('tbody', {}, ...flips)) : '';
      $('sim-result').replaceChildren(summary, table, r.flips_truncated ? el('div', { class: 'small text-muted' }, 'Only the first 50 changes are listed.') : '');
    } catch (err) { notify(err.message); }
  });

  // ---------- approvals (two-person rule) --------------------------------------------------------------
  async function refreshPendingBadge() {
    if (!isAdmin()) return;
    try {
      const pending = await api('GET', '/api/v1/change-requests?status=PENDING');
      $('pending-badge').textContent = pending.length;
      show('pending-badge', pending.length > 0);
    } catch (err) { /* badge is best-effort */ }
  }

  async function decide(cr, verb) {
    const comment = verb === 'cancel' ? null : prompt(`Optional comment for ${verb}:`);
    if (comment === null && verb !== 'cancel') return;
    try {
      await api('POST', `/api/v1/change-requests/${cr.id}/${verb}`, comment ? { comment } : {});
      notify(`Change request ${verb}${verb === 'cancel' ? 'led' : 'd'}`.replace('rejectd', 'rejected').replace('approved', 'approved and applied'), 'success');
      loadChanges(); refreshPendingBadge();
    } catch (err) { notify(err.message); }
  }

  async function loadChanges() {
    try {
      const status = $('cr-filter').value;
      const list = await api('GET', `/api/v1/change-requests${status ? `?status=${status}` : ''}`);
      const rows = list.map((cr) => {
        const mine = cr.requested_by === state.user;
        const actions = cr.status !== 'PENDING' ? [] : [
          el('button', { class: 'btn btn-sm btn-outline-secondary me-1', onclick: async () => {
            try { const d = await api('GET', `/api/v1/change-requests/${cr.id}/diff`); $('cr-diff').textContent = diffText(d); show('cr-diff', true); }
            catch (err) { notify(err.message); } } }, 'Diff'),
          ...(mine ? [el('button', { class: 'btn btn-sm btn-outline-secondary', onclick: () => decide(cr, 'cancel') }, 'Cancel')]
                   : [el('button', { class: 'btn btn-sm btn-success me-1', onclick: () => decide(cr, 'approve') }, 'Approve'),
                      el('button', { class: 'btn btn-sm btn-outline-danger', onclick: () => decide(cr, 'reject') }, 'Reject')])];
        return el('tr', {}, el('td', {}, cr.type), el('td', {}, cr.name || cr.policy_id || ''),
          el('td', {}, cr.requested_by), el('td', {}, el('span', { class: `badge ${{ PENDING: 'text-bg-warning', APPROVED: 'text-bg-success', REJECTED: 'text-bg-danger', CANCELLED: 'text-bg-secondary' }[cr.status]}` }, cr.status)),
          el('td', {}, cr.decided_by || ''), el('td', { class: 'text-end text-nowrap' }, ...actions));
      });
      $('cr-rows').replaceChildren(...(rows.length ? rows : [el('tr', {}, el('td', { colspan: 6, class: 'text-muted' }, 'Nothing here')) ]));
      show('cr-diff', false);
    } catch (err) { notify(err.message); }
  }
  $('cr-filter').addEventListener('change', loadChanges);
  $('cr-refresh').addEventListener('click', loadChanges);

  // ---------- relationships ----------------------------------------------------------------------------------
  $('rebac-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearNotice();
    try {
      const r = await api('POST', '/api/v1/rebac/check', { object: $('rb-object').value, relation: $('rb-relation').value, subject: $('rb-subject').value });
      $('rebac-result').replaceChildren(
        el('div', { class: `alert ${r.allowed ? 'alert-success' : 'alert-danger'} mb-2` }, el('strong', {}, r.allowed ? 'HAS ACCESS' : 'NO ACCESS')),
        ...(r.proof.length ? [el('div', { class: 'small' }, 'Why:'), el('ul', { class: 'small mono' }, ...r.proof.map((p) => el('li', {}, p)))] : []),
        el('div', { class: 'small text-muted' }, 'Decision ID: ', el('span', { class: 'mono' }, r.decision_id)));
    } catch (err) { notify(err.message); }
  });

  // ---------- audit chain verification ---------------------------------------------------------------------------
  $('audit-verify').addEventListener('click', async () => {
    const badge = $('chain-status');
    badge.className = 'badge text-bg-secondary ms-2 fs-6 fw-normal'; badge.textContent = 'verifying…';
    try {
      const r = await api('GET', '/api/v1/audit/verify');
      if (r.valid) {
        badge.className = 'badge text-bg-success ms-2 fs-6 fw-normal';
        badge.textContent = `chain intact (${r.entries_checked} entries)`;
      } else {
        badge.className = 'badge text-bg-danger ms-2 fs-6 fw-normal';
        badge.textContent = `TAMPERING at #${r.failed_seq ?? '?'}: ${r.reason}`;
      }
    } catch (err) { badge.className = 'badge text-bg-secondary ms-2 fs-6 fw-normal'; badge.textContent = 'verification failed'; notify(err.message); }
  });

  render();
})();
