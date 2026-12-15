const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../src/detect/live_monitor/page.js'), 'utf8');
const loader = source.slice(source.indexOf('loaders.monitor ='), source.indexOf('// \u2500\u2500\u2500 Live log'));
async function run(remembered, explicit) {
  const requests = [];
  const ctx = {
    S: {monRange: explicit, slowTick: 0}, loaders: {},
    RANGE_TXT: {'24h': 'day', '30d': 'month', all: 'all'},
    store: {get: () => remembered}, loadMap() {}, renderMonitor() {},
    api: async url => {
      const range = url.split('=')[1]; requests.push(range);
      return {range, start: range === 'all' ? 0 : 100,
        data_span: {first: 1, last: 10},
        flows_by_risk: {low: range === 'all' ? 296 : 0, medium: 0, high: 0}};
    }
  };
  vm.createContext(ctx); vm.runInContext(loader, ctx);
  await ctx.loaders.monitor(false);
  return {ctx, requests};
}
(async () => {
  const saved = await run('30d');
  assert.equal(saved.ctx.S.monRange, 'all', 'old remembered range widens on first load');
  assert.equal(saved.ctx.S.mon.flows_by_risk.low, 296);
  const fresh = await run(null);
  assert.deepEqual(fresh.requests, ['24h', '7d', '30d', 'all']);
  const chosen = await run('30d', '24h');
  assert.deepEqual(chosen.requests, ['24h'], 'explicit recent period is preserved');
  assert.equal(chosen.ctx.S.monRange, '24h');
  console.log('PASS: dashboard finds archived history and respects explicit period selections');
})().catch(error => {console.error(error); process.exitCode = 1;});
