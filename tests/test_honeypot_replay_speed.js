// Run the actual TTY playback loop against a deterministic clock.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../src/respond/honeypot/page.js'), 'utf8');
function fixture(delays = [0, 8, 4]) {
  let now = 0, nextId = 0;
  const timers = new Map(), nodes = new Map(), output = [], events = {};
  const node = id => {
    if (!nodes.has(id)) nodes.set(id, {
      value: '0', textContent: '', classList: {add() {}, remove() {}, toggle() {}},
      addEventListener() {}, replaceChildren() {}
    });
    return nodes.get(id);
  };
  const speeds = [1, 2, 4].map(v => ({dataset: {v}, classList: {toggle() {}}}));
  const schedule = (fn, ms, repeat) => {
    const id = ++nextId; timers.set(id, {fn, at: now + ms, repeat}); return id;
  };
  class Terminal {
    constructor() {this.buffer = {active: {baseY: 0, viewportY: 0}};}
    open() {} dispose() {} onScroll() {} scrollToBottom() {}
    write(bytes, done) {if (bytes.length) output.push(now); if (done) done();}
  }
  const ctx = {
    $: node, S: {hpSel: 'test', hpList: [{session_id: 'test', src_ip: '192.0.2.1'}]},
    Date: class extends Date {static now() {return now;}}, Terminal,
    document: {hidden: false, addEventListener: (name, fn) => {events[name] = fn;}, querySelectorAll: () => speeds},
    setTimeout: (fn, ms) => schedule(fn, ms),
    setInterval: (fn, ms) => schedule(fn, ms, ms), clearInterval: id => timers.delete(id),
    requestAnimationFrame: fn => schedule(fn, 0), addEventListener() {}, removeEventListener() {},
    getComputedStyle: () => ({}), Option: function() {}, atob: s => s,
    fetch: async () => ({ok: true, json: async () => ({available: true,
      recordings: [{frames: delays.map(delay => ({delay, data: 'x'}))}]})})
  };
  vm.createContext(ctx);
  vm.runInContext(source.slice(source.indexOf('const RP =')), ctx);
  vm.runInContext('rpStats = () => {};', ctx);
  const settle = () => new Promise(resolve => setImmediate(resolve));
  async function advance(ms) {
    const until = now + ms;
    await settle();
    for (;;) {
      const next = [...timers].filter(([, t]) => t.at <= until).sort((a, b) => a[1].at - b[1].at)[0];
      if (!next) break;
      const [id, t] = next; now = t.at;
      if (t.repeat) t.at += t.repeat; else timers.delete(id);
      t.fn(); await settle();
    }
    now = until; await settle();
  }
  return {ctx, node, output, advance, start: () => ctx.rpPlay(), speed: v => speeds.find(b => b.dataset.v === v).onclick(),
    position: () => vm.runInContext('RP.clockAcc', ctx),
    hidden: value => {ctx.document.hidden = value; events.visibilitychange();}};
}
(async () => {
  for (const speed of [1, 2, 4]) {
    const f = fixture(); f.speed(speed); const done = f.start();
    await f.advance(12000 / speed + 50); await done;
    assert.equal(f.output.length, 3);
    assert.ok(Math.abs(f.output[1] - 8000 / speed) <= 16, `${speed}x releases the command on time`);
    assert.ok(Math.abs(f.output[2] - 12000 / speed) <= 32, `${speed}x releases the final prompt on time`);
    assert.equal(f.node('hp-replay-prog').textContent, '00:12 / 00:12');
  }
  const changed = fixture(); const done = changed.start();
  await changed.advance(2000); changed.speed(4);
  await changed.advance(1000);
  assert.ok(Math.abs(changed.position() - 6) < 0.08, 'clock immediately advances at 4x during the current gap');
  assert.equal(changed.output.length, 1, 'command waits for the correct recorded position');
  await changed.advance(1550); await done;
  assert.ok(Math.abs(changed.output[1] - 3500) <= 16, 'speed change shortens the in-progress gap');
  assert.ok(Math.abs(changed.output[2] - 4500) <= 32, 'TTY and clock finish together');

  const slower = fixture(); slower.speed(4); const slowerDone = slower.start();
  await slower.advance(1000); slower.speed(1);
  await slower.advance(8050); await slowerDone;
  assert.ok(Math.abs(slower.output[2] - 9000) <= 32, 'switching back to 1x lengthens the current gap');

  const paused = fixture(); const pausedDone = paused.start();
  await paused.advance(2000); paused.node('hp-replay-pause').onclick(); paused.speed(4);
  await paused.advance(3000);
  assert.equal(paused.position(), 2, 'clock freezes while paused');
  assert.equal(paused.output.length, 1, 'TTY freezes while paused');
  paused.node('hp-replay-pause').onclick();
  await paused.advance(2550); await pausedDone;
  assert.ok(Math.abs(paused.output[2] - 7500) <= 50, 'resume uses the newly selected speed');

  const hidden = fixture(); const hiddenDone = hidden.start();
  await hidden.advance(2000); hidden.hidden(true); await hidden.advance(3000);
  assert.equal(hidden.position(), 2, 'hidden tabs freeze the shared clock');
  hidden.hidden(false); hidden.speed(4); await hidden.advance(2550); await hiddenDone;
  assert.ok(Math.abs(hidden.output[2] - 7500) <= 50, 'returning to the tab excludes hidden time');

  const short = fixture(Array(100).fill(0.001)); const shortDone = short.start();
  await short.advance(150); await shortDone;
  assert.equal(short.output.length, 100, 'short TTY frames avoid the former 50ms minimum delay');
  assert.ok(short.output.at(-1) <= 110);
  console.log('PASS: 1x/2x/4x TTY timing, mid-gap speed changes, clock sync, pause, hidden tabs and short frames');
})().catch(error => {console.error(error); process.exitCode = 1;});
