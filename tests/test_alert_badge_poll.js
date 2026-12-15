const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const shared = fs.readFileSync('src/shared/shared.js', 'utf8');
const badge = {textContent:''};
let failHttp = false;
const requests = [];
const context = {
  S:{page:'monitor', alerts:[], httpFindings:[], readKeys:[], readUntil:0,
    httpReadUntil:0, slowTick:1, refresh:3000},
  $:() => badge,
  api:async path => {
    requests.push(path);
    if (path === '/api/alerts?limit=100') return [{ts:10, src_ip:'192.0.2.1'}];
    if (path === '/api/http-findings?limit=200') {
      if (failHttp) throw new Error('HTTP findings unavailable');
      return {rows:[{id:1,ts:11}, {id:2,ts:12}]};
    }
    return [];
  },
  setOnline(){}, ingest(){}, loadSystem(){}, loadPage(){}, setTimeout(){},
};
vm.createContext(context);
vm.runInContext(shared.slice(shared.indexOf('async function poll()'), shared.indexOf('function setOnline(')), context);
vm.runInContext(shared.slice(shared.indexOf('const alKey ='), shared.indexOf('// ─── page loaders')), context);

(async () => {
  await context.poll();
  assert.equal(badge.textContent,3,'The sidebar includes ML and HTTP alerts before visiting Alerts');
  assert.ok(requests.includes('/api/http-findings?limit=200'));
  context.S.page = 'alerts';
  await context.poll();
  assert.equal(badge.textContent,3,'Opening Alerts does not add previously missing HTTP alerts');
  context.S.readKeys = ['http:1', '10|192.0.2.1'];
  context.renderBadges();
  assert.equal(badge.textContent,1,'Read alerts from both detectors are excluded');
  failHttp = true;
  await context.poll();
  assert.equal(badge.textContent,1,'A failed HTTP refresh preserves the previous count');
  context.S.httpReadUntil = 12;
  context.renderBadges();
  assert.equal(badge.textContent,'','The badge hides when all alerts are read');
  console.log('PASS: combined sidebar count on every page, read state and HTTP refresh fallback.');
})().catch(error => { console.error(error); process.exitCode = 1; });
