// Drives the real UI in Chromium against a running stack and saves screenshots.
// Run via scripts/screenshots.sh (Playwright container). Exits non-zero if any step fails; every step is
// reported as OK/FAILED so partial results are visible.
const { chromium } = require('playwright');
const fs = require('fs');

const BASE = process.env.BASE_URL || 'http://host.docker.internal:8081';
const OUT = process.env.OUT_DIR || '/out';
const RUN = Date.now().toString(36);
const results = [];

async function token(user) {
  const r = await fetch(`${BASE}/auth/token`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'password', client_id: 'pac-ui', username: user, password: user }) });
  return (await r.json()).access_token;
}
async function api(tok, method, path, body) {
  const r = await fetch(BASE + path, { method, headers: { Authorization: `Bearer ${tok}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  const t = await r.text();
  if (!r.ok) throw new Error(`${method} ${path} -> ${r.status} ${t}`);
  return t ? JSON.parse(t) : null;
}

async function step(name, file, fn) {
  try {
    await fn();
    results.push([name, 'OK', file]);
    console.log(`OK      ${name}`);
  } catch (e) {
    results.push([name, 'FAILED', e.message.split('\n')[0]]);
    console.log(`FAILED  ${name}: ${e.message.split('\n')[0]}`);
  }
}

async function login(page, user) {
  await page.goto(BASE + '/');
  await page.fill('#username', user);
  await page.fill('#password', user);
  await page.click('#login-form button[type=submit]');
  await page.waitForSelector('#dashboard-view:not(.d-none)');
}
const tab = (page, name) => page.click(`#tabs [data-tab="${name}"]`);
const shot = (page, file, opts = {}) => page.screenshot({ path: `${OUT}/${file}`, fullPage: true, animations: 'disabled', ...opts });

(async () => {
  // ---- seed through the API (two admins so the two-person rule is really exercised) ----
  const admin = await token('admin'), admin2 = await token('admin2');
  const name = `payments-${RUN}`;
  const v1 = 'package authz\nimport rego.v1\n\n# v1: engineers may read\nallow if {\n\tinput.action == "read"\n\tinput.subject.department == "engineering"\n}\n';
  const v2 = 'package authz\nimport rego.v1\n\n# v2: finance may also read, and nobody may delete\nallow if {\n\tinput.action == "read"\n\tinput.subject.department in {"engineering", "finance"}\n}\n';
  let cr = await api(admin, 'POST', '/api/v1/policies', { name, description: 'Who may read payment documents', rego_code: v1 });
  cr = await api(admin2, 'POST', `/api/v1/change-requests/${cr.id}/approve`, { comment: 'initial version' });
  const pid = cr.policy_id;
  let cr2 = await api(admin, 'PUT', `/api/v1/policies/${pid}`, { name, description: 'Who may read payment documents', rego_code: v2 });
  await api(admin2, 'POST', `/api/v1/change-requests/${cr2.id}/approve`, { comment: 'add finance' });
  // a third change left PENDING so the Approvals screen has something to show
  await api(admin2, 'POST', '/api/v1/policies', { name: `audit-readers-${RUN}`, description: 'Proposed by admin2, awaiting admin', rego_code: 'package authz\nimport rego.v1\n\nallow if "AUDITOR" in input.subject.roles\n' });
  // ReBAC data
  await api(admin, 'PUT', '/api/v1/rebac/namespaces/doc', { config: { relations: { parent: {}, owner: {}, editor: { union: [{ this: {} }, { computed_userset: { relation: 'owner' } }] },
    viewer: { union: [{ this: {} }, { computed_userset: { relation: 'editor' } }, { tuple_to_userset: { tupleset: 'parent', computed_userset: 'viewer' } }] } } } });
  await api(admin, 'PUT', '/api/v1/rebac/namespaces/folder', { config: { relations: { viewer: {} } } });
  await api(admin, 'POST', '/api/v1/rebac/tuples', { object: `doc:budget-${RUN}`, relation: 'parent', subject: `folder:finance-${RUN}` });
  await api(admin, 'POST', '/api/v1/rebac/tuples', { object: `folder:finance-${RUN}`, relation: 'viewer', subject: 'user:user' });
  // some audited decisions so the audit log is not empty
  for (const [a, dept] of [['read', 'engineering'], ['write', 'engineering'], ['delete', 'finance']]) {
    await api(admin, 'POST', '/api/v1/authorize', { subject: { id: 'seed', roles: ['USER'], department: dept }, resource: { type: 'document', department: 'engineering' }, action: a });
  }

  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const consoleErrors = [];
  page.on('pageerror', (e) => consoleErrors.push(String(e)));
  page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });
  const crossOrigin = [];
  page.on('request', (r) => { if (!r.url().startsWith(BASE) && !r.url().includes('cdn.jsdelivr.net')) crossOrigin.push(r.url()); });

  await step('01 login screen', '01-login.png', async () => {
    await page.goto(BASE + '/');
    await page.waitForSelector('#login-view:not(.d-none)');
    await shot(page, '01-login.png');
  });

  await step('02 admin login (same-origin /auth/token)', null, async () => { await login(page, 'admin'); });

  await step('03 policy list', '02-policy-list.png', async () => {
    await tab(page, 'policies');
    await page.waitForSelector(`#policy-rows >> text=${name}`);
    await shot(page, '02-policy-list.png');
  });

  await step('04 policy history with version diff', '03-policy-version-diff.png', async () => {
    const row = page.locator('#policy-rows tr', { hasText: name });
    await row.getByRole('button', { name: 'History' }).click();
    await page.waitForSelector('#history-rows tr');
    await page.locator('#history-rows tr', { hasText: 'v2' }).getByRole('button', { name: 'Diff vs previous' }).click();
    await page.waitForFunction(() => document.getElementById('diff-view').textContent.includes('+'));
    const txt = await page.textContent('#diff-view');
    if (!txt.includes('finance')) throw new Error('diff does not show the v2 change');
    await shot(page, '03-policy-version-diff.png');
  });

  await step('05 policy editor + simulation', '04-policy-editor-simulation.png', async () => {
    const row = page.locator('#policy-rows tr', { hasText: name });
    await row.getByRole('button', { name: 'Edit' }).click();
    await page.waitForSelector('#policy-editor:not(.d-none)');
    // candidate: allow everything to read, to make the simulation show flips
    await page.fill('#p-rego', 'package authz\nimport rego.v1\n\nallow if input.action == "write"\n');
    await page.click('#simulate');
    await page.waitForSelector('#sim-result .alert');
    await shot(page, '04-policy-editor-simulation.png');
  });

  await step('06 authorization test: ALLOW', '05-authz-allow.png', async () => {
    await tab(page, 'test');
    await page.fill('#az-subject', '{"id":"alice","roles":["USER"],"department":"engineering"}');
    await page.fill('#az-resource', '{"type":"document","department":"engineering"}');
    await page.fill('#az-action', 'read');
    await page.click('#authz-form button[type=submit]');
    await page.waitForSelector('#az-result .alert-success');
    await shot(page, '05-authz-allow.png');
  });

  await step('07 authorization test: DENY', '06-authz-deny.png', async () => {
    await page.fill('#az-subject', '{"id":"alice","roles":["USER"],"department":"engineering"}');
    await page.fill('#az-action', 'delete');
    await page.click('#authz-form button[type=submit]');
    await page.waitForSelector('#az-result .alert-danger');
    await shot(page, '06-authz-deny.png');
  });

  await step('08 approvals (two-person rule)', '07-approvals.png', async () => {
    await tab(page, 'approvals');
    await page.waitForSelector(`#cr-rows >> text=audit-readers-${RUN}`);
    // admin may approve admin2's request (not their own)
    await page.locator('#cr-rows tr', { hasText: `audit-readers-${RUN}` }).getByRole('button', { name: 'Diff' }).click();
    await page.waitForSelector('#cr-diff:not(.d-none)');
    await shot(page, '07-approvals.png');
  });

  await step('09 ReBAC check with proof path', '08-rebac.png', async () => {
    await tab(page, 'rebac');
    await page.fill('#rb-object', `doc:budget-${RUN}`);
    await page.fill('#rb-relation', 'viewer');
    await page.fill('#rb-subject', 'user:user');
    await page.click('#rebac-form button[type=submit]');
    await page.waitForSelector('#rebac-result .alert-success');
    const txt = await page.textContent('#rebac-result');
    if (!txt.includes(`folder:finance-${RUN}`)) throw new Error('proof path missing the parent folder');
    await shot(page, '08-rebac.png');
  });

  await step('10 audit log + chain verification', '09-audit-chain.png', async () => {
    await tab(page, 'audit');
    await page.waitForSelector('#audit-rows tr td.mono');
    await page.click('#audit-verify');
    await page.waitForFunction(() => document.getElementById('chain-status').textContent.includes('intact'));
    await shot(page, '09-audit-chain.png');
  });

  // ---- ordinary user ----
  await page.click('#logout');
  await step('11 user login hides admin tabs', null, async () => {
    await login(page, 'user');
    const visible = await page.locator('#tabs .admin-only:visible').count();
    if (visible !== 0) throw new Error(`${visible} admin tabs visible to a normal user`);
  });

  await step('12 user: 403 when asking about another subject', '10-user-403-other-subject.png', async () => {
    await page.fill('#az-subject', '{"id":"admin","roles":["ADMIN"]}');
    await page.click('#authz-form button[type=submit]');
    await page.waitForSelector('#alert.alert-danger');
    const txt = await page.textContent('#alert');
    if (!txt.includes('403')) throw new Error('no 403 shown: ' + txt);
    console.log('        alert text: ' + txt);
    await shot(page, '10-user-403-other-subject.png');
  });

  await step('13 user: 403 on an admin action (admin tab forced visible)', '11-user-403-admin-action.png', async () => {
    // The UI hides admin tabs for non-admins. To show that the SERVER (not the UI) enforces this, reveal the
    // tab with the dev tools equivalent and click it: the API call must be rejected with 403.
    await page.evaluate(() => document.querySelectorAll('#tabs .admin-only').forEach((n) => n.classList.remove('d-none')));
    await tab(page, 'policies');
    await page.waitForSelector('#alert.alert-danger');
    const txt = await page.textContent('#alert');
    if (!txt.includes('403')) throw new Error('expected 403, got: ' + txt);
    console.log('        alert text: ' + txt);
    await shot(page, '11-user-403-admin-action.png');
  });

  console.log('\nconsole/page errors:', consoleErrors.length ? consoleErrors : 'none');
  console.log('requests outside the UI origin (excluding CDN CSS):', crossOrigin.length ? crossOrigin : 'none');
  fs.writeFileSync(`${OUT}/.results.json`, JSON.stringify({ results, consoleErrors, crossOrigin }, null, 2));
  await browser.close();
  process.exit(results.some((r) => r[1] !== 'OK') ? 1 : 0);
})().catch((e) => { console.error('FATAL', e); process.exit(2); });
