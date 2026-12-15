// UI regression: the replay header shows a compact two-column "Session Duration" + "Recording Length".
// Recording Length appears ONLY when a valid TTY recording exists; otherwise only Session Duration shows.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

const nodes = new Map();
const node = id => {
  if (!nodes.has(id)) nodes.set(id, {innerHTML: '', textContent: '', hidden: false, listeners: {},
    addEventListener(n, f){this.listeners[n] = f;}, setAttribute(n, v){this[n] = v;},
    classList: {add(){}, remove(){}, toggle(){}}, querySelectorAll: () => [], querySelector: () => ({focus(){}})});
  return nodes.get(id);
};
const esc = v => String(v).replace(/[&<>"']/g, c => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[c]));
const ctx = {$: node, esc, fmt: String, S: {}, loaders: {}, paginate(){}, mitreTag: t => esc(t.id),
  document: {querySelectorAll: () => [], createElement: () => ({}), addEventListener(){}}, addEventListener(){}, removeEventListener(){}};
ctx.setTimeout = () => 1; ctx.clearTimeout = () => {};
vm.createContext(ctx);
const shared = fs.readFileSync(path.join(__dirname, '../src/shared/shared.js'), 'utf8');
vm.runInContext(shared.slice(shared.indexOf('const copyStatusTimers ='), shared.indexOf('function toast(')), ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../src/respond/honeypot/page.js'), 'utf8'), ctx);

const session = {closed: true, duration: 16};   // 16 s session

// Valid recording (9 s): both stats, using the session's real value, not hardcoded.
ctx.rpStats(session, 9);
let html = node('hp-replay-stats').innerHTML;
assert.ok(html.includes('Session Duration') && html.includes('16s'), 'shows Session Duration 16s');
assert.ok(html.includes('Recording Length') && html.includes('9s'), 'shows Recording Length 9s');

// No valid recording (null): Session Duration only, no Recording Length.
ctx.rpStats(session, null);
html = node('hp-replay-stats').innerHTML;
assert.ok(html.includes('Session Duration') && html.includes('16s'), 'still shows Session Duration');
assert.ok(!html.includes('Recording Length'), 'hides Recording Length when no valid recording');

// Different session value is reflected (not hardcoded).
ctx.rpStats({closed: true, duration: 42}, 7);
html = node('hp-replay-stats').innerHTML;
assert.ok(html.includes('42s') && html.includes('7s'), 'uses the selected session values');

console.log('PASS: replay stats show Session Duration always, Recording Length only for a valid recording');
