const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const nodes = new Map(), requests = [], messages = [];
const node = id => {
  if (!nodes.has(id)) nodes.set(id, {innerHTML: '', textContent: '', value: '', hidden: false, disabled: false, style: {},
    classList: {toggle() {}}, listeners: {}, addEventListener(name, listener) {this.listeners[name] = listener;},
    querySelectorAll: () => [], querySelector: () => ({focus() {}}), focus() {},
    showModal() {this.open = true;}, close() {this.open = false; this.listeners.close?.();}});
  return nodes.get(id);
};
const escape = value => String(value).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
let rejectRequest = false;
const context = {$: node, esc: escape, onPhone: () => false, badge: risk => `<span>${escape(risk)}</span>`, tabFilter() {}, tabCounts() {}, paginate() {},
  S: {}, loaders: {}, CSS: {escape: value => value}, loadPage() {}, setTimeout: callback => callback(),
  toast: (message, kind) => messages.push({message, kind}),
  post: async (url, data) => {requests.push({url, data}); if (rejectRequest) throw Error('Request failed');}};
vm.createContext(context);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../src/respond/ip_manager/page.js'), 'utf8'), context);
const rows = ['blocked', 'whitelisted', 'honeypot', 'watching'].map((status, i) => ({
  ip: `192.0.2.${i + 1}`, status, risk_level: 'high', reason: '<test>', added: '', expires_in: '',
}));
const choose = action => node('ip-manage-actions').onclick({target: {closest: () => ({dataset: {ipAction: action}, disabled: false})}});
const submit = async () => { node('ip-manage-form').onsubmit({preventDefault() {}}); await new Promise(resolve => setImmediate(resolve)); };   // the handler does not return its promise: let the save finish

(async () => {
  context.renderIpMgr({ips: rows});
  assert.equal(node('ip-body').innerHTML.match(/data-manage-ip=/g).length, 4);
  assert.ok(!node('ip-body').innerHTML.includes('data-act='));
  assert.match(node('ip-body').innerHTML, /badge info">Monitoring/);
  assert.match(node('ip-body').innerHTML, /&lt;test&gt;/);
  const expected = [['unblock'], ['unwhitelist'], ['release', 'block'], ['block', 'whitelist']];
  rows.forEach((row, i) => {
    context.openIpManage(row.ip);
    assert.equal(node('ip-manage-dialog').open, true);
    const actions = [...node('ip-manage-actions').innerHTML.matchAll(/data-ip-action="([^"]+)"/g)].map(m => m[1]);
    assert.deepEqual(actions, expected[i]);
    assert.equal(node('ip-manage-submit').hidden, true);
    context.closeIpManage();
  });
  assert.equal(requests.length, 0); // Merely opening, selecting an IP or closing never changes anything.

  context.renderIpMgr({ips: [{...rows[0], reason: '<Blocked for scanning>', added: '2026-10-28 12:00', expires_in: '1 hour'}, {...rows[2], reason: ''}]});
  context.openIpManage(rows[0].ip);
  assert.equal(node('ip-manage-details').hidden, false);
  assert.match(node('ip-manage-details').innerHTML, /&lt;Blocked for scanning&gt;/);
  assert.match(node('ip-manage-details').innerHTML, /2026-10-28 12:00/);
  assert.match(node('ip-manage-details').innerHTML, /1 hour/);
  context.openIpManage(rows[2].ip);
  assert.equal(node('ip-manage-details').hidden, true);
  context.closeIpManage();
  context.renderIpMgr({ips: rows});

  context.openIpManage(rows[3].ip);
  choose('block');
  assert.equal(requests.length, 0);
  assert.equal(node('ip-manage-form').hidden, false);
  assert.equal(node('ip-manage-submit').hidden, false);
  assert.equal(node('ip-manage-hours-field').hidden, false);
  node('ip-manage-reason').value = 'Repeated attacks';
  node('ip-manage-hours').value = '168';
  await submit();
  assert.equal(requests[0].url, '/api/ip-manager/block');
  assert.equal(requests[0].data.ip, rows[3].ip);
  assert.equal(requests[0].data.hours, 168);
  assert.equal(requests[0].data.reason, 'Repeated attacks');
  assert.equal(node('ip-manage-dialog').open, false);

  context.openIpManage(rows[3].ip);
  choose('whitelist');
  assert.equal(node('ip-manage-hours-field').hidden, true);
  await submit();
  assert.equal(requests.at(-1).url, '/api/ip-manager/whitelist');
  assert.ok(!('hours' in requests.at(-1).data));
  context.openIpManage(rows[2].ip);
  choose('release');   // picking a card only selects it; Confirm sends the request
  await submit();
  assert.equal(requests.at(-1).url, `/api/unblock/${rows[2].ip}`);

  context.openIpManage(rows[0].ip);
  const before = requests.length;
  await context.applyIpManageAction('release');
  assert.equal(requests.length, before); // Disallowed actions never call the API.
  rejectRequest = true;
  choose('unblock');
  await submit();
  assert.equal(node('ip-manage-dialog').open, true);
  assert.equal(node('ip-manage-submit').disabled, false);
  assert.equal(messages.at(-1).kind, 'high');
  rejectRequest = false;

  context.openIpManage(rows[3].ip);
  choose('block');
  context.renderIpMgr({ips: rows.map(row => row.ip === rows[3].ip ? {...row, status: 'whitelisted'} : row)});
  assert.equal(node('ip-manage-form').hidden, true);
  assert.match(node('ip-manage-actions').innerHTML, /data-ip-action="unwhitelist"/);
  const prior = requests.length;
  await context.applyIpManageAction('block');
  assert.equal(requests.length, prior);
  context.renderIpMgr({ips: rows.slice(0, 3)});
  assert.equal(node('ip-manage-dialog').open, false);
  assert.equal(context.S.ipManageOpen, false);

  node('btn-add-ip').onclick();
  assert.equal(node('ip-modal').open, true);
  assert.equal(context.S.ipModal, true);
  assert.equal(context.S.ipAct, 'whitelist');
  assert.equal(node('in-hours-row').style.display, 'none');
  node('in-ip').value = '192.0.2.8';
  node('in-reason').value = 'Monitoring service';
  await node('ip-modal-save').onclick();
  assert.equal(requests.at(-1).url, '/api/ip-manager/whitelist');
  assert.equal(requests.at(-1).data.ip, '192.0.2.8');
  assert.equal(node('ip-modal').open, false);
  assert.equal(context.S.ipModal, false);

  node('btn-add-ip').onclick();
  context.ipModalAct('block');
  assert.equal(node('in-hours-row').style.display, '');
  node('in-ip').value = '192.0.2.9';
  node('in-hours').value = '720';
  await node('ip-modal-save').onclick();
  assert.equal(requests.at(-1).url, '/api/ip-manager/block');
  assert.equal(requests.at(-1).data.hours, 720);
  node('btn-add-ip').onclick();
  node('ip-modal-back').onclick();
  assert.equal(node('ip-modal').open, false);

  const html = fs.readFileSync(path.join(__dirname, '../src/respond/ip_manager/page.html'), 'utf8');
  assert.match(html, /<dialog class="mt-technique-dialog[^"]* ip-editor-dialog" id="ip-modal"/);
  assert.match(html, /<button type="button"[^>]* id="ip-manage-submit"/);   // Confirm works for formless actions too (release, unblock)
  assert.equal(typeof node('ip-manage-submit').onclick, 'function');
  assert.ok(!html.includes('ip-modal-bg'));
  console.log('PASS: four status badges, one Manage button per row, allowed actions, explicit form submission, correct endpoints/payloads, failure recovery and status-refresh handling.');
})().catch(error => {console.error(error); process.exitCode = 1;});
