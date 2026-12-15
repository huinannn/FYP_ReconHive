const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../src/detect/live_monitor/page.js'), 'utf8');
const ctx = {S: {}};   // the org helpers between logTime and renderLiveLog read the shared state S
vm.createContext(ctx);
vm.runInContext(source.slice(source.indexOf('const logTime ='), source.indexOf('async function renderLiveLog(')), ctx);
const format = value => vm.runInContext(`logTime(${JSON.stringify(value)})`, ctx);
assert.equal(format('2026-11-15T08:13:12Z'), '15 Nov 16:13:12.000');
assert.equal(format(Date.parse('2026-11-15T08:13:12Z') / 1000), '15 Nov 16:13:12.000');
assert.equal(format('2026-11-15T16:13:12+08:00'), '15 Nov 16:13:12.000');
assert.equal(format('2026-11-15T08:06:30.258187Z'), '15 Nov 16:06:30.258');
assert.equal(format('2026-11-14T19:22:44Z'), '15 Nov 03:22:44.000');
assert.equal(format('2026-11-15T16:06:30Z'), '16 Nov 00:06:30.000', 'legitimate UTC dates still roll over at Malaysia midnight');
assert.equal(format('bad timestamp'), '');
console.log('PASS: live log always labels dates, shows milliseconds, converts UTC once and preserves real midnight rollover');
