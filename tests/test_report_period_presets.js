const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
process.env.TZ = 'Asia/Kuala_Lumpur';
const fixedNow = Date.parse('2026-11-15T00:30:12.345+08:00');
const nodes = new Map();
const node = id => {
  if (!nodes.has(id)) nodes.set(id, {value: '', hidden: false});
  return nodes.get(id);
};
const ctx = {$: node, document: {querySelectorAll: () => []},
  Date: class extends Date {
    constructor(...args) {super(...(args.length ? args : [fixedNow]));}
    static now() {return fixedNow;}
  }};
const reports = fs.readFileSync(path.join(__dirname, '../src/review/reports/page.js'), 'utf8');
vm.createContext(ctx);
vm.runInContext(reports.slice(0, reports.indexOf('const RQ =')), ctx);
const end = Math.floor(fixedNow / 1000) + 1;
for (const [range, seconds] of [['24h', 86400], ['7d', 7 * 86400], ['30d', 30 * 86400]]) {
  ctx.setRange(range);
  const period = ctx.repPeriod();
  assert.equal(period.end, end);
  assert.equal(period.start, end - seconds, `${range} uses the same rolling duration as the dashboard`);
}
ctx.setRange('today');
assert.equal(ctx.repPeriod().start, Date.parse('2026-11-15T00:00:00+08:00') / 1000);
assert.equal(ctx.repPeriod().end, end);
ctx.setRange('all');
assert.equal(ctx.repPeriod().start, 0);
assert.equal(ctx.repPeriod().end, end);
ctx.setRange('custom');
node('rep-from').value = '2026-11-01'; node('rep-to').value = '2026-11-02';
assert.equal(ctx.repPeriod().end - ctx.repPeriod().start, 2 * 86400, 'custom dates include the complete To day');
const options = (file, id) => {
  const html = fs.readFileSync(path.join(__dirname, file), 'utf8');
  const select = html.match(new RegExp(`<select[^>]*id="${id}"[^>]*>([\\s\\S]*?)</select>`))[1];
  return [...select.matchAll(/<option value="([^"]+)">([^<]+)<\/option>/g)].map(m => [m[1], m[2]]);
};
const monitorOptions = options('../src/detect/live_monitor/page.html', 'mon-range');
const reportOptions = options('../src/review/reports/page.html', 'rep-range');
assert.deepEqual(monitorOptions, reportOptions.slice(0, 5));
assert.deepEqual(reportOptions.at(-1), ['custom', 'Custom dates']);
console.log('PASS: common period labels match; rolling ranges, Malaysia Today and custom end dates are correct');
