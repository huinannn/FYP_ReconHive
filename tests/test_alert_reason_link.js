const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync('src/respond/alerts/page.js', 'utf8');
const nodes = new Map();
const node = id => {
  if (!nodes.has(id)) nodes.set(id, {});
  return nodes.get(id);
};
let resolveRequest, opened;
const ctx = {
  S: {alOpen: true, alReasonToken: 1}, $: node,
  bindFlowPcap(){},
  api: () => new Promise(resolve => { resolveRequest = resolve; }),
  AL_FEATURE_LABELS: {}, esc: String, featVal: (name, value) => value.toFixed(2),
  alDrawer: () => { ctx.S.alOpen = false; },
  openXai: (ip, id) => { opened = [ip, id]; },
};
vm.createContext(ctx);
vm.runInContext(source.slice(source.indexOf('async function loadAlertReasons'), source.indexOf('function renderAlerts')), ctx);
(async () => {
  const a = {id: 1, src_ip: '192.0.2.1', risk_level: 'high'};
  let pending = ctx.loadAlertReasons(a, 1);
  resolveRequest({flow_id: 42, features: [{name: 'rate', value: 2.7, high: .12}]});
  await pending;
  assert.match(node('al-feature-values').innerHTML, /2.70/);
  assert.match(node('al-feature-values').innerHTML, /12.0 pts/);
  node('al-xai').onclick();
  assert.deepEqual(opened, ['192.0.2.1', 42]);
  ctx.S.alOpen = true;
  pending = ctx.loadAlertReasons(a, 1);
  ctx.S.alReasonToken = 2;
  resolveRequest({flow_id: 99, features: []});
  await pending;
  assert.match(node('al-feature-values').innerHTML, /2.70/); // stale response cannot replace a newly opened alert
  pending = ctx.loadAlertReasons(a, 2);
  resolveRequest({flow_id: null, features: []});
  await pending;
  assert.equal(node('al-xai').disabled, true);
  assert.match(node('al-feature-values').innerHTML, /unavailable/);
  console.log('PASS: exact flow navigation, decimal values, unavailable data and stale-response protection.');
})().catch(e => { console.error(e); process.exitCode = 1; });
