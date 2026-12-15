// Exercise the real replay loop with deferred xterm writes, scrollback and resize.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const nodes = new Map();
function node(id) {
  if (!nodes.has(id)) nodes.set(id, {
    textContent: '', innerHTML: '', value: '0', hidden: false, listeners: {},
    scrollTop: 0, scrollHeight: 1000, clientHeight: 200,
    classList: {add() {}, remove() {}},
    addEventListener(event, callback) { this.listeners[event] = callback; },
    replaceChildren() {}, appendChild() {}
  });
  return nodes.get(id);
}
const terminals = [], observers = [], delayed = [];
let fits = 0;
class Terminal {
  constructor() {
    terminals.push(this); this.queue = []; this.scrolls = 0;
    this.buffer = {active: {viewportY: 0, baseY: 0}};
  }
  loadAddon() {} open() {} dispose() { this.disposed = true; }
  onScroll(callback) { this.onScrollCallback = callback; }
  scrollToBottom() {
    assert.ok(!this.disposed, 'never scroll a disposed terminal');
    this.scrolls++; this.buffer.active.viewportY = this.buffer.active.baseY;
    this.onScrollCallback();
  }
  write(data, callback) { this.queue.push({data, callback}); }
  flush() {
    for (const {data, callback} of this.queue.splice(0)) {
      if (data.length) {
        this.buffer.active.baseY += 10;
        // xterm preserves the viewport when the reader has scrolled up.
        if (this.buffer.active.viewportY === this.buffer.active.baseY - 10) {
          this.buffer.active.viewportY = this.buffer.active.baseY;
        }
        this.onScrollCallback();
      }
      callback();
    }
  }
}
const ctx = {
  $: node, S: {hpSel: 'test', hpList: [{session_id: 'test', src_ip: '192.0.2.1'}]},
  Terminal, FitAddon: {FitAddon: class {fit() {fits++;}}},
  ResizeObserver: class {
    constructor(callback) {this.callback = callback; observers.push(this);}
    observe() {} disconnect() {this.disconnected = true;}
  },
  document: {addEventListener() {}, querySelectorAll: () => []},
  getComputedStyle: () => ({backgroundColor: '#fff', color: '#000'}),
  Option: function() {}, atob: s => Buffer.from(s, 'base64').toString('binary'),
  setInterval: () => 1, clearInterval() {},
  setTimeout: callback => {delayed.push(callback);}, requestAnimationFrame: callback => {delayed.push(callback);},
  addEventListener() {}, removeEventListener() {},
  fetch: async () => ({ok: true, json: async () => ({available: true, recordings: [{frames: [
    {delay: 0, data: Buffer.from('output\r\nadmin@svr04:~$ ').toString('base64')}
  ]}]})})
};
vm.createContext(ctx);
const source = fs.readFileSync(path.join(__dirname, '../src/respond/honeypot/page.js'), 'utf8');
vm.runInContext(source.slice(source.indexOf('const RP =')), ctx);
vm.runInContext('rpGap = async () => true; rpStats = () => {};', ctx);
const tick = () => new Promise(resolve => setImmediate(resolve));
async function start() {
  const done = ctx.rpPlay(); await tick();
  return {done, terminal: terminals.at(-1)};
}
(async () => {
  let {done, terminal} = await start();
  const before = terminal.scrolls;
  assert.equal(terminal.queue.length, 2, 'frame and final flush are queued asynchronously');
  terminal.flush(); await done;
  assert.ok(terminal.scrolls > before, 'follow runs after bytes enter the buffer');
  assert.equal(terminal.buffer.active.viewportY, terminal.buffer.active.baseY, 'final prompt is visible');
  assert.equal(node('hp-replay-pause').textContent, 'Replay');

  // Scrolling works even after the last command, with no new output to trigger a jump.
  terminal.buffer.active.viewportY = 0; terminal.onScrollCallback();
  ctx.rpFollowOutput();
  assert.equal(terminal.buffer.active.viewportY, 0, 'reading scrollback is respected');
  terminal.buffer.active.viewportY = terminal.buffer.active.baseY; terminal.onScrollCallback();
  assert.equal(vm.runInContext('RP.follow', ctx), true, 'scrolling to the bottom restores follow');

  ({done, terminal} = await start());
  node('hp-replay-screen').listeners.wheel({deltaY: -100});
  // Simulate a reader above the bottom while more recorded output is pending.
  terminal.buffer.active.baseY = 20;
  terminal.buffer.active.viewportY = 0;
  terminal.flush(); await done;
  assert.equal(terminal.buffer.active.viewportY, 0, 'pending writes do not force a reader back down');
  const count = fits;
  observers.at(-1).callback();
  assert.ok(fits > count, 'container resize refits the terminal');
  assert.equal(terminal.buffer.active.viewportY, 0, 'resize preserves scrollback');
  terminal.buffer.active.viewportY = terminal.buffer.active.baseY; terminal.onScrollCallback();
  observers.at(-1).callback();
  assert.equal(terminal.buffer.active.viewportY, terminal.buffer.active.baseY, 'resize follows the bottom when enabled');
  node('hp-replay').listeners.close();
  assert.ok(terminal.disposed && observers.at(-1).disconnected, 'close releases terminal and resize observer');
  const afterClose = fits;
  delayed.forEach(callback => callback());
  assert.equal(fits, afterClose, 'late layout callbacks ignore disposed terminals');
  console.log('PASS: async replay follow, idle scrollback, resize and cleanup');
})().catch(error => { console.error(error); process.exitCode = 1; });
