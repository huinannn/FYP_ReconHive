// Frontend regression: the honeypot UI must never render a plaintext password.
// The raw password stays in the DB as evidence; the Session Activity panel, the event
// Replay and the Replay Timeline show the username with a fixed mask instead.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

const MASK = '••••••';   // ••••••

function makeEl() {
  return {
    innerHTML: '', _tc: '', className: '', hidden: false, open: false, disabled: false, children: [], listeners: {},
    set textContent(v) { this._tc = v; this.children = []; },
    get textContent() { return this._tc + this.children.map(c => c.textContent).join(''); },
    append(...xs) { this.children.push(...xs); },
    replaceChildren(...xs) { this.children = xs; },
    addEventListener(n, f) { this.listeners[n] = f; }, setAttribute(n, v) { this[n] = v; },
    classList: {add(){}, remove(){}, toggle(){}}, querySelectorAll: () => [], querySelector: () => ({focus(){}}),
  };
}
const nodes = new Map();
const node = id => { if (!nodes.has(id)) nodes.set(id, makeEl()); return nodes.get(id); };
const esc = v => String(v).replace(/[&<>"']/g, c => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[c]));
const ctx = {$: node, esc, fmt: String, S: {}, loaders: {}, paginate(){}, mitreTag: t => esc(t.id),
  document: {querySelectorAll: () => [], createElement: () => makeEl(), addEventListener(){}},
  addEventListener(){}, removeEventListener(){}, requestAnimationFrame(){}};
ctx.setTimeout = () => 1; ctx.clearTimeout = () => {};
vm.createContext(ctx);
const shared = fs.readFileSync(path.join(__dirname, '../src/shared/shared.js'), 'utf8');
vm.runInContext(shared.slice(shared.indexOf('const copyStatusTimers ='), shared.indexOf('function toast(')), ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../src/respond/honeypot/page.js'), 'utf8'), ctx);

const SECRET = 'raspberry';
const session = {
  session_id: 'sess-1', src_ip: '192.0.2.1', start_time: '00:20:50', started: '2026-10-15T00:20:50Z',
  ended: '2026-10-15T00:21:10Z', closed: true, duration: 20, mitre: [],
  credentials_tried: [{username: 'pi', password: SECRET, success: true, timestamp: '2026-10-15T00:20:55Z'}],
  commands: [{time: '00:21:04', timestamp: '2026-10-15T00:21:04Z', cmd: 'whoami', mitre: []}],
};

// 1. Session Activity panel
ctx.S.hpList = [session];
ctx.hpOpen('sess-1');
const activity = node('hp-terminal').innerHTML;
assert.ok(!activity.includes(SECRET), 'Activity panel must NOT contain the plaintext password');
assert.ok(activity.includes('pi'), 'Activity panel should still show the username');
assert.ok(activity.includes(MASK), 'Activity panel should show the masked password');

// 2. Event-reconstruction steps (rpSteps) — used for demo sessions; must never carry the password
const replay = JSON.stringify(ctx.rpSteps(session));
assert.ok(!replay.includes(SECRET), 'Reconstruction must NOT contain the plaintext password');
assert.ok(replay.includes('pi'), 'Reconstruction should still show the username');
assert.ok(replay.includes(MASK), 'Reconstruction should show the masked password');

// 3. Most Targeted Usernames panel (renderHoneypot): usernames only, never passwords
ctx.renderHoneypot([session], []);
const panel = node('hp-creds').innerHTML;
assert.ok(!panel.includes(SECRET), 'Username panel must NOT contain a password');
assert.ok(panel.includes('pi'), 'Username panel should show the username');
assert.ok(panel.includes('×'), 'Username panel should show the attempt count');

console.log('PASS: no plaintext password in Activity panel, Reconstruction, or Username panel');
