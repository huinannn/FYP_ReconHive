const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const nodes = new Map();
function node(id) {
  if (!nodes.has(id)) nodes.set(id, {innerHTML:'', textContent:'', listeners:{}, dataset:{},
    addEventListener(name, fn){this.listeners[name]=fn;},
    showModal(){this.open=true;}, close(){this.open=false; this.listeners.close?.();}});
  return nodes.get(id);
}
const esc = value => String(value).replace(/[&<>"']/g, c => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[c]));
const alert = {id:1, src_ip:'192.0.2.1', risk_level:'high', ts:1, message:'HIGH RISK — 192.0.2.1 redirected to honeypot <test>',
  mitre:[], explanation:['High (80% confidence)', 'Packets = 2 (model weight 1)']};
let profileIp, xaiIp;
const ctx = {$:node, esc, FEATURE_LABELS:{}, S:{alerts:[alert], readKeys:[], readUntil:0}, loaders:{},
  bindFlowPcap(){},
  badge:level=>`<span>${esc(level)}</span>`, isRead:a => ctx.S.readKeys.includes(String(a.ts)) || a.ts <= ctx.S.readUntil,
  alKey:a=>String(a.ts), store:{set(){}}, tabCounts(){}, paginate(){}, tabFilter(){}, renderBadges(){},
  api:async()=>({flow_id:42,features:[]}),
  mitreTag:t=>esc(t.id), openProfile:ip=>{profileIp=ip;}, openXai:ip=>{xaiIp=ip;}};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../src/respond/alerts/page.js'), 'utf8'),ctx);
(async () => {
ctx.renderAlerts();
assert.match(node('alerts-list').innerHTML, /detector:ML detector\|risk:High\|type:Unclassified/);
assert.ok(!node('alerts-list').innerHTML.includes('al-open'));
assert.match(node('alerts-list').innerHTML, /al-dot/);
assert.match(node('alerts-list').innerHTML, /&lt;test&gt;/);
assert.ok(!node('alerts-list').innerHTML.includes('<tr'));
node('alerts-list').listeners.click({target:{closest:()=>({dataset:{i:'0'}})}});
assert.equal(node('al-dialog').open,true);
assert.equal(node('al-title').textContent,'192.0.2.1');
assert.match(node('al-detail').innerHTML,/80%/);
assert.ok(!node('alerts-list').innerHTML.includes('al-read-state'));
node('al-profile').onclick();
assert.equal(profileIp,'192.0.2.1');
assert.equal(node('al-dialog').open,false);
ctx.alDrawer(alert); await new Promise(setImmediate); node('al-xai').onclick();
assert.equal(xaiIp,'192.0.2.1');
ctx.alDrawer({...alert,explanation:[
  'Model predicts HIGH risk (100% confidence)',
  'Bwd Packets/s = 2.7 (model weight 10%)',
  'Total Fwd Packets = 21 (model weight 9%)',
  'Bwd Packet Length Min = 0 (model weight 8%)',
  'Total Length of Fwd Packets = 2008 (model weight 7%)'
]});
const detail=node('al-detail').innerHTML;
assert.match(detail,/Traffic redirected to honeypot/);
assert.match(detail,/What influenced this prediction/);
assert.match(detail,/Loading flow explanation/);
assert.equal(node('al-xai').disabled, true);
assert.ok(!detail.includes('Flow values the model looked at'));
assert.ok(!detail.includes('al-meter'));
assert.match(detail,/flow that triggered this alert/);
assert.match(detail,/&lt;test&gt;/); // Full original message remains available and escaped.
ctx.alDrawer({...alert,risk_level:'medium',message:'MEDIUM RISK — 192.0.2.1 under monitoring',explanation:[]});
assert.match(node('al-detail').innerHTML,/IP under monitoring/);
assert.match(node('al-detail').innerHTML,/does not report a honeypot redirect/);
assert.match(node('al-detail').innerHTML,/Not recorded/);
assert.match(node('al-detail').innerHTML,/Loading flow explanation/);
node('btn-dismiss').onclick();
assert.equal(ctx.S.readUntil,1);
ctx.S.alerts=[]; ctx.renderAlerts();
assert.match(node('alerts-list').innerHTML,/No alerts yet/);
console.log('PASS: notification summaries, explicit details action, escaping, read state, popup and profile/explanation links.');
})().catch(e=>{console.error(e);process.exitCode=1;});
