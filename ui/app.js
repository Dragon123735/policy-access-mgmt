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
  // Keycloak is reached directly by the browser (its public URL must equal the token issuer).
  // INTERIM (phase 1): resource-owner password grant via the dev client "pac-ui". Phase 6 replaces
  // this with Authorization Code + PKCE and turns direct grants off.
  const OIDC = 'http://localhost:8180/realms/pac/protocol/openid-connect/token';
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
    if (res.status === 403) throw new Error('Forbidden: ADMIN role required');
    if (res.status === 429) throw new Error('Rate limit exceeded, slow down');
    const text = await res.text();
    const data = text ? JSON.parse(text) : null;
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
  }

  function logout() {
    sessionStorage.clear();
    Object.assign(state, { token: null, refresh: null, roles: [], user: null });
    render();
  }

  function switchTab(name) {
    clearNotice();
    ['test', 'policies', 'audit'].forEach((t) => show(`tab-${t}`, t === name));
    document.querySelectorAll('#tabs .nav-link').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
    if (name === 'policies') loadPolicies();
    if (name === 'audit') loadAudit();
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
      if (state.editingId) await api('PUT', `/api/v1/policies/${state.editingId}`, body);
      else await api('POST', '/api/v1/policies', body);
      show('policy-editor', false);
      notify('Policy saved and pushed to OPA', 'success');
      loadPolicies();
    } catch (err) { notify(err.message); } // includes OPA's Rego compile errors
  });

  async function removePolicy(p) {
    if (!confirm(`Delete policy "${p.name}"? This also removes it from OPA.`)) return;
    try { await api('DELETE', `/api/v1/policies/${p.id}`); notify('Policy deleted', 'success'); loadPolicies(); }
    catch (err) { notify(err.message); }
  }

  // ---------- audit ---------------------------------------------------------------------------------
  async function loadAudit() {
    try {
      const page = await api('GET', `/api/v1/audit?limit=${AUDIT_PAGE}&offset=${state.auditOffset}`);
      state.auditTotal = page.total;
      const rows = page.items.map((a) => el('tr', {},
        el('td', { class: 'mono text-nowrap' }, new Date(a.timestamp).toLocaleString()),
        el('td', {}, el('span', { class: `badge ${a.allowed ? 'text-bg-success' : 'text-bg-danger'}` }, a.allowed ? 'ALLOW' : 'DENY')),
        el('td', {}, a.action),
        el('td', { class: 'mono' }, JSON.stringify(a.subject)),
        el('td', { class: 'mono' }, JSON.stringify(a.resource)),
        el('td', {}, a.reason || ''),
        el('td', { class: 'mono' }, a.decision_id)));
      $('audit-rows').replaceChildren(...(rows.length ? rows : [el('tr', {}, el('td', { colspan: 7, class: 'text-muted' }, 'No decisions recorded yet'))]));
      const from = page.total === 0 ? 0 : state.auditOffset + 1;
      $('audit-range').textContent = `${from}–${Math.min(state.auditOffset + AUDIT_PAGE, page.total)} of ${page.total}`;
      $('audit-prev').disabled = state.auditOffset === 0;
      $('audit-next').disabled = state.auditOffset + AUDIT_PAGE >= page.total;
    } catch (err) { notify(err.message); }
  }
  $('audit-prev').addEventListener('click', () => { state.auditOffset = Math.max(0, state.auditOffset - AUDIT_PAGE); loadAudit(); });
  $('audit-next').addEventListener('click', () => { state.auditOffset += AUDIT_PAGE; loadAudit(); });
  $('audit-refresh').addEventListener('click', () => { state.auditOffset = 0; loadAudit(); });

  render();
})();
