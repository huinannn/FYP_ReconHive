// Honeypot page - fills page.html with data from routes.py (shared helpers are in src/shared/shared.js)
// ─── HONEYPOT ──────────────────────────────────────────────────
// One duration label for the sessions table, activity panel and replay timeline.
// "Open" = still active (no close event); "Unknown" = closed but duration not recorded; "Ns" = measured length.
function hpDuration(s) {
  if (!s.closed) return 'Open';
  return (s.duration === null || s.duration === undefined) ? 'Unknown' : Math.round(s.duration) + 's';
}
// Never render a plaintext password in the UI. The raw value stays in the DB as honeypot evidence;
// a fixed-length mask also avoids leaking the password length.
const maskPwd = p => (p === undefined || p === null || p === '') ? '—' : '••••••';
function renderHoneypot(sessions, redir) {
  const logins = sessions.reduce((a, s) => a + s.credentials_tried.length, 0);
  $('hp-sessions').textContent = fmt(sessions.length);
  $('hp-logins').textContent = fmt(logins);
  $('hp-cmds').textContent = fmt(sessions.reduce((a, s) => a + s.commands.length, 0));
  $('hp-redir').textContent = fmt(redir.length);
  $('hp-mode').textContent = 'from Cowrie log';

  const list = S.hpList = [...sessions].reverse();
  if (!list.some(s => s.session_id === S.hpSel)) S.hpSel = list[0]?.session_id || null;
  $('hp-body').innerHTML = list.map(s => {
    const ok = s.credentials_tried.some(c => c.success);
    return `<tr class="click ${s.session_id === S.hpSel ? 'sel' : ''}" data-sid="${esc(s.session_id)}" data-f="${ok ? 'in' : s.credentials_tried.length ? 'brute' : 'conn'}">
      <td><button type="button" class="profile-entry" aria-label="View activity for session ${esc(s.session_id)}"><span class="mono">${esc(s.src_ip)}</span></button></td>
      <td>${s.credentials_tried.length}</td><td>${s.commands.length}</td>
      <td>${esc(hpDuration(s))}</td>
      <td>${ok ? '<span class="badge ml">Accepted</span>' : s.credentials_tried.length ? '<span class="badge medium">Failed</span>' : '<span class="muted">No attempt</span>'}</td></tr>`;
  }).join('') || '<tr><td colspan="5" class="empty">No sessions captured yet</td></tr>'; paginate('hp-body', 10);
  hpOpen(S.hpSel);
  // Most Targeted Usernames: count login attempts per username (passwords are never surfaced here).
  const users = new Map();
  sessions.forEach(x => x.credentials_tried.forEach(c => {
    const name = c.username || '(none)';
    users.set(name, (users.get(name) || 0) + 1);
  }));
  S.hpUsernames = [...users.entries()].map(([name, attempts]) => ({name, attempts}))
    .sort((a, b) => b.attempts - a.attempts || a.name.localeCompare(b.name));
  renderHpUsernames();

}

function renderHpUsernames() {
  const ranked = S.hpUsernames || [], all = !!S.hpAllCredentials;
  const shown = all ? ranked : ranked.slice(0, 5);
  $('hp-creds').innerHTML = shown.map(u =>
    `<li><span class="hp-credential-pair">${esc(u.name)}</span><strong title="${u.attempts} login attempts">×${fmt(u.attempts)}</strong></li>`).join('')
    || '<li class="muted">No login attempts recorded</li>';
  $('hp-creds-scope').textContent = `Most frequently attempted SSH usernames · ${all ? 'All' : 'Top 5'}`;
  $('hp-creds-toggle').hidden = ranked.length === 0;
  $('hp-creds-toggle').innerHTML = all ? 'Show top 5' : `View all usernames <span class="hp-creds-count">${fmt(ranked.length)}</span>`;
  $('hp-creds-toggle').setAttribute('aria-expanded', String(all));
}
$('hp-creds-toggle').onclick = () => { S.hpAllCredentials = !S.hpAllCredentials; renderHpUsernames(); };

const hpWhen = t => { const d = new Date(t); return isNaN(d) ? t : d.toLocaleString('en-GB', {day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit'}); };
const hpClock = t => { if (!t) return '–'; const d = new Date(t); return isNaN(d) ? t : d.toLocaleTimeString('en-GB', {hour:'2-digit',minute:'2-digit',second:'2-digit'}); };

// Session details stay visible alongside the list; selecting a different session updates them.
function hpOpen(sid) {
  const s = (S.hpList || []).find(x => x.session_id === sid);
  if (!s) {
    $('hp-session-id').textContent = 'Session activity'; $('hp-term-ip').textContent = 'No session selected';
    $('hp-started').textContent = '';
    $('hp-copy-session').disabled = true;
    $('hp-copy-ip').disabled = true;
    $('hp-replay-btn').disabled = true;
    $('hp-copy-status').textContent = '';
    $('hp-mitre').innerHTML = ''; $('hp-techniques').hidden = true;
    $('hp-terminal').innerHTML = '<div class="empty">No sessions captured yet</div>'; return;
  }
  if (S.hpRenderedSid !== sid) $('hp-techniques').open = false;
  if (S.hpRenderedSid !== sid) $('hp-copy-status').textContent = '';
  S.hpRenderedSid = sid;
  S.hpSel = sid;
  $('hp-body').querySelectorAll('tr[data-sid]').forEach(row => row.classList.toggle('sel', row.dataset.sid === sid));
  $('hp-session-id').textContent = `Honeypot session · ${s.session_id}`;
  $('hp-copy-session').disabled = false;
  $('hp-copy-ip').disabled = false;
  $('hp-replay-btn').disabled = false;
  $('hp-term-ip').textContent = s.src_ip;
  $('hp-started').textContent = hpWhen(s.started || s.start_time);
  $('hp-timezone').textContent = 'Cowrie';
  $('hp-timezone').title = `Times displayed in your browser's local time zone: ${Intl.DateTimeFormat().resolvedOptions().timeZone}`;
  const events = [{timestamp:s.started, fallback:s.start_time, kind:'connection', label:'Connected to honeypot', detail:''}];
  s.credentials_tried.forEach(c => events.push({timestamp:c.timestamp, kind:c.success ? 'accepted' : 'failed', label:c.success ? 'Login accepted' : 'Login failed', detail:c.username + ' / ' + maskPwd(c.password)}));
  s.commands.forEach((c,i) => events.push({timestamp:c.timestamp, fallback:c.time, kind:'command', commandIndex:i, label:'$ ' + c.cmd, mitre:c.mitre || []}));
  if (s.closed) events.push({timestamp:s.ended, kind:'closed', label:'Session closed', detail:`Duration ${s.duration == null ? 'unknown' : Math.round(s.duration) + 's'}`});
  events.forEach((e,i) => {e.index=i;});
  events.sort((a,b) => a.timestamp && b.timestamp ? new Date(a.timestamp)-new Date(b.timestamp) || a.index-b.index : a.index-b.index);
  $('hp-terminal').innerHTML = events.map(e => `<div class="hp-record ${e.kind}"><time title="${esc(e.timestamp ? hpWhen(e.timestamp) : 'Event time not available')}">${esc(hpClock(e.timestamp || e.fallback))}</time><div class="hp-record-content"><span class="hp-command-pair"><span class="hp-record-label">${esc(e.label)}</span>${e.kind === 'command' ? `<button type="button" class="ap-copy" data-hp-command="${e.commandIndex}" aria-label="Copy command" title="Copy command">${hpCopyIcon}</button>` : ''}</span>${e.detail ? `<span class="hp-record-detail">${esc(e.detail)}</span>` : ''}${(e.mitre || []).map(id => mitreTag((s.mitre || []).find(t => t.id === id) || {id,name:id,tactic:'',source:'Honeypot',url:'https://attack.mitre.org/techniques/' + id.replace('.', '/') + '/'}, false)).join('')}</div></div>`).join('');
  $('hp-mitre').innerHTML = (s.mitre || []).map(t => mitreTag(t)).join('');
  $('hp-techniques').hidden = !(s.mitre || []).length;
}
$('hp-body').addEventListener('click', e => { const tr = e.target.closest('tr[data-sid]'); if (tr) hpOpen(tr.dataset.sid); });
$('hp-body').addEventListener('keydown', e => { if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('tr[data-sid]')) { e.preventDefault(); hpOpen(e.target.dataset.sid); } });
const hpCopyIcon = '<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"/></svg>';
function hpCopyText(value, label, button) { return copyNear(button, value); }   // message next to the clicked button
$('hp-copy-session').onclick = () => {
  if ((S.hpList || []).some(s => s.session_id === S.hpSel)) return hpCopyText(S.hpSel, 'session ID', $('hp-copy-session'));
};
$('hp-copy-ip').onclick = () => {
  const s = (S.hpList || []).find(s => s.session_id === S.hpSel);
  if (s) return hpCopyText(s.src_ip, 'IP address', $('hp-copy-ip'));
};
$('hp-terminal').addEventListener('click', event => {
  const button = event.target.closest('button[data-hp-command]');
  if (!button) return;
  const s = (S.hpList || []).find(s => s.session_id === S.hpSel), command = s?.commands[Number(button.dataset.hpCommand)];
  if (command) return hpCopyText(command.cmd, 'command', button);
});

loaders.honeypot = async () => {
    const [sessions, redir] = await Promise.all([api('/api/honeypot'), api('/api/redirected')]);
    renderHoneypot(sessions, redir);
  };


// ─── Session replay: the session typed out again like a recording (read-only) ───
// Both replay modes use recorded time gaps; 1x/2x/4x scales those gaps equally.
const RP = {run: 0, paused: false, speed: 1, terminal: null, recording: null, onResize: null, observer: null, clock: null, hidden: false, follow: true, ended: false};
function rpReleaseTerminal() {
  if (RP.observer) { RP.observer.disconnect(); RP.observer = null; }
  if (RP.onResize) { removeEventListener('resize', RP.onResize); RP.onResize = null; }
  if (RP.terminal) { RP.terminal.dispose(); RP.terminal = null; }
}
function rpFollowOutput(force = false) {
  if (force) RP.follow = true;
  if (!RP.follow) return;
  if (RP.terminal) RP.terminal.scrollToBottom();
  else { const screen = $('hp-replay-screen'); screen.scrollTop = screen.scrollHeight; }
}
// Switching browser tabs throttles timers while wall-clock keeps running: pause the replay (clock + content)
// while this tab is hidden so the clock can't race ahead of the playback.
document.addEventListener('visibilitychange', () => {
  rpAdvanceWait();
  RP.hidden = document.hidden;
});
const rpSleep = ms => new Promise(r => setTimeout(r, ms));
// Consume recorded milliseconds at the CURRENT speed. Clock and frame scheduling share
// this position, so changing speed halfway through a long gap affects both immediately.
function rpAdvanceWait() {
  const wait = RP.wait;
  if (!wait || wait.run !== RP.run) return;
  const now = Date.now();
  if (!RP.paused && !RP.hidden) wait.elapsed = Math.min(wait.duration, wait.elapsed + Math.max(0, now - wait.last) * RP.speed);
  wait.last = now;
  if (wait.progress != null) {
    const fraction = wait.duration > 0 ? wait.elapsed / wait.duration : 1;
    RP.clockAcc = Math.min(RP.clockTotal, wait.from + wait.progress * fraction);
  }
}
async function rpWait(ms, run, progress) {
  const wait = {run, duration: Math.max(0, ms), elapsed: 0, last: Date.now(), from: RP.clockAcc, progress};
  RP.wait = wait;
  while (RP.run === run) {
    rpAdvanceWait();
    if (!RP.paused && !RP.hidden && wait.elapsed >= wait.duration) {
      if (RP.wait === wait) RP.wait = null;
      return true;
    }
    await rpSleep(RP.paused || RP.hidden ? 50 : Math.min(16, Math.max(1, (wait.duration - wait.elapsed) / RP.speed)));
  }
  if (RP.wait === wait) RP.wait = null;
  return false;
}
const HP_HOSTNAME = 'svr04';   // Cowrie's default fake hostname; what the attacker saw (reconstruction only)
const rpClock = secs => { const n = Math.max(0, Math.round(secs || 0)); return `${String(Math.floor(n / 60)).padStart(2, '0')}:${String(n % 60).padStart(2, '0')}`; };
// Real-time replay progress: mm:ss / mm:ss ticking by wall-clock time scaled by 1×/2×/4×, frozen while Paused.
// The clock reads the same recorded position that releases each TTY frame.
function rpClockStart(total, run) {
  clearInterval(RP.clock);
  RP.clockTotal = total; RP.clockAcc = 0;
  RP.wait = null;
  const show = () => { $('hp-replay-prog').textContent = `${rpClock(RP.clockAcc)} / ${rpClock(total)}`; };
  RP.clock = setInterval(() => {
    if (RP.run !== run) { clearInterval(RP.clock); return; }
    rpAdvanceWait(); show();
  }, 100);
  show();
}
async function rpGap(delaySec, run, waitMs) {
  return rpWait(waitMs != null ? waitMs : (delaySec || 0) * 1000, run, delaySec || 0);
}
function rpClockDone() {
  clearInterval(RP.clock); RP.ended = true;
  $('hp-replay-pause').textContent = 'Replay';
  $('hp-replay-prog').textContent = `${rpClock(RP.clockTotal || 0)} / ${rpClock(RP.clockTotal || 0)}`;
}
// Compact two-column header stats. Session Duration always; Recording Length only for a valid TTY recording (recLenSec given).
function rpStats(s, recLenSec) {
  const col = (k, v) => `<div class="rs-item"><span class="rs-k">${k}</span><span class="rs-v">${esc(v)}</span></div>`;
  $('hp-replay-stats').innerHTML = col('Session Duration', hpDuration(s))
    + (recLenSec != null ? col('Recording Length', Math.round(recLenSec) + 's') : '');
}
// Event-based reconstruction (used only when a session was never TTY-recorded, e.g. demo data).
function rpSteps(s) {
  const ev = [{t: s.started, kind: 'connect'}];
  s.credentials_tried.forEach(c => ev.push({t: c.timestamp, kind: c.success ? 'ok' : 'fail', c}));
  s.commands.forEach(c => ev.push({t: c.timestamp || c.time, kind: 'cmd', cmd: c.cmd}));
  if (s.closed) ev.push({t: s.ended, kind: 'close'});
  ev.forEach((e, i) => { e.i = i; });
  ev.sort((a, b) => a.t && b.t ? new Date(a.t) - new Date(b.t) || a.i - b.i : a.i - b.i);
  let prev = null, user = 'root';
  return ev.map(e => {
    const elapsed = prev && e.t ? new Date(e.t) - new Date(prev) : 0;
    const gap = Number.isFinite(elapsed) ? Math.max(0, elapsed) : 0; prev = e.t || prev;
    if (e.kind === 'connect') return {gap: 0, lines: [['muted', `Connecting to honeypot (SSH: 2222) from ${s.src_ip} · ${hpWhen(s.started || s.start_time)}`]]};
    if (e.kind === 'ok') user = e.c.username || user;   // the shell prompt uses the account that got in
    const prompt = `${user}@${HP_HOSTNAME}:~${user === 'root' ? '#' : '$'} `;
    if (e.kind === 'fail' || e.kind === 'ok') return {gap, type: [['', 'login as: ', e.c.username], ['', 'password: ', maskPwd(e.c.password)]],
      lines: [e.kind === 'ok' ? ['ok', 'Login accepted'] : ['fail', 'Access denied']],
      promptAfter: e.kind === 'ok' ? prompt : undefined};   // prompt appears as soon as login succeeds
    if (e.kind === 'cmd') return {gap, prompt, cmd: e.cmd};
    return {gap, lines: [['muted', `Connection closed · ${s.duration == null ? 'duration unknown' : 'session lasted ' + Math.round(s.duration) + ' s'}`]]};
  });
}
function rpLine(cls, text) {
  const div = document.createElement('div'); div.className = 'rp-line ' + cls; div.textContent = text;
  $('hp-replay-screen').appendChild(div); rpFollowOutput(); return div;
}
function rpPromptLine(prefix, typed) {   // a shell prompt line: coloured prompt + (optional) typed command
  const line = rpLine('cmd', '');
  const p = document.createElement('span'); p.className = 'rp-prompt'; p.textContent = prefix;
  const t = document.createElement('span'); t.className = 'rp-typed'; t.textContent = typed || '';
  line.append(p, t); return line;
}
const RP_TYPE_MS = 45;   // per-character typing time at 1× (also counted into the replay total)
async function rpType(el, text, run) {   // type a character at a time, ~RP_TYPE_MS/char scaled by speed, honours Pause/Restart
  el.textContent = '';
  for (const ch of String(text)) {
    if (!await rpWait(RP_TYPE_MS, run)) return false;
    el.textContent += ch; rpFollowOutput();
  }
  return true;
}
async function rpPlay() {
  const s = (S.hpList || []).find(x => x.session_id === S.hpSel); if (!s) return;
  const run = ++RP.run;
  rpReleaseTerminal();
  clearInterval(RP.clock);
  $('hp-replay-screen').classList.remove('rp-original');
  RP.paused = false; RP.follow = true; RP.ended = false; $('hp-replay-pause').textContent = 'Pause';
  $('hp-replay-title').textContent = s.src_ip; $('hp-replay-screen').textContent = '';
  $('hp-replay-stats').innerHTML = '';
  $('hp-replay-mode').textContent = 'Loading recording';
  $('hp-replay-note').textContent = '';
  $('hp-replay-prog').textContent = '';
  const channel = $('hp-replay-channel'); channel.hidden = true;
  let recording;
  try {
    const response = await fetch(`/api/honeypot/${encodeURIComponent(s.session_id)}/recording`);
    recording = await response.json();
    if (!response.ok) throw new Error(recording.error || 'Recording unavailable');
  } catch (error) {
    if (RP.run !== run) return;
    $('hp-replay-mode').textContent = 'Recording unavailable';
    rpLine('muted', error.message); return;
  }
  if (RP.run !== run) return;
  if (recording.available) {
    $('hp-replay-mode').textContent = 'Original terminal recording';
    $('hp-replay-note').textContent = 'Cowrie TTY output · Read-only · Recorded timing';
    if (typeof Terminal === 'undefined') { rpLine('muted', 'Terminal viewer could not load. Check your connection and reload.'); return; }
    const selected = RP.recording === s.session_id ? Number(channel.value) || 0 : 0;
    RP.recording = s.session_id;
    channel.replaceChildren(...recording.recordings.map((r, i) => new Option(`Terminal ${i + 1}`, String(i))));
    channel.value = String(Math.min(selected, recording.recordings.length - 1));
    channel.hidden = recording.recordings.length < 2;
    const theme = getComputedStyle($('hp-replay-screen'));
    const terminal = new Terminal({cols: 80, rows: 24, disableStdin: true, cursorBlink: false,
      convertEol: true,   // Cowrie TTY output uses bare LF: render each \n as a new line from column 0; existing \r\n and ANSI are untouched
      fontSize: 13, scrollback: 10000, theme: {background: theme.backgroundColor, foreground: theme.color}});
    RP.terminal = terminal;
    $('hp-replay-screen').classList.add('rp-original');
    const fit = (typeof FitAddon !== 'undefined') ? new FitAddon.FitAddon() : null;
    if (fit) terminal.loadAddon(fit);
    terminal.open($('hp-replay-screen'));
    // Fit to the container so long lines WRAP (not clip): once now, after the next frame, and again
    // once the dialog has fully laid out — otherwise fit runs at the wrong width and lines overflow.
    let fitting = false;
    terminal.onScroll(() => {
      if (!fitting && RP.terminal === terminal) {
        const buffer = terminal.buffer.active;
        RP.follow = buffer.viewportY >= buffer.baseY;
      }
    });
    const refit = () => {
      if (RP.run !== run || RP.terminal !== terminal) return;
      fitting = true;
      try { if (fit) fit.fit(); rpFollowOutput(); } finally { fitting = false; }
    };
    refit(); requestAnimationFrame(refit); setTimeout(refit, 120); setTimeout(refit, 300);
    RP.onResize = refit; addEventListener('resize', refit);   // keep it fitting when the window width changes
    if (typeof ResizeObserver !== 'undefined') {
      RP.observer = new ResizeObserver(refit);
      RP.observer.observe($('hp-replay-screen'));
    }
    const frames = recording.recordings[Number(channel.value)].frames;
    const recLen = frames.reduce((a, f) => a + (f.delay || 0), 0);   // original recording length (first→last output)
    rpStats(s, recLen);   // Session Duration + Recording Length (valid recording)
    rpClockStart(recLen, run);   // clock stays on the original recording progress
    for (let i = 0; i < frames.length; i++) {
      if (!await rpGap(frames[i].delay || 0, run)) return;   // timer tracks the content, not raw wall-clock
      const bytes = Uint8Array.from(atob(frames[i].data), c => c.charCodeAt(0));
      // xterm parses writes asynchronously. Follow only after the new prompt is in its buffer.
      terminal.write(bytes, () => { if (RP.run === run && RP.terminal === terminal) rpFollowOutput(); });
      if (RP.run !== run) return;
    }
    await new Promise(r => terminal.write('', r));        // flush the last queued render before marking done
    if (RP.run !== run) return;
    rpFollowOutput();
    rpClockDone(); return;
  }
  RP.recording = null;
  $('hp-replay-screen').classList.remove('rp-original');
  rpStats(s, null);   // Session Duration only — no valid recording, so no Recording Length
  if (!recording.reconstructable) {
    // A real recording existed but failed validation → do NOT reconstruct a substitute for rejected evidence.
    $('hp-replay-mode').textContent = 'No terminal recording';
    $('hp-replay-note').textContent = recording.reason || 'No verified TTY recording for this session';
    rpLine('muted', recording.reason || 'No verified terminal recording for this session.'); return;
  }
  // No valid ORIGINAL TTY (never recorded, or Cowrie de-duplicated it with another session):
  // reconstruct from THIS session's own Cowrie events — clearly labelled, never shown as original.
  $('hp-replay-mode').textContent = 'Reconstructed event replay';
  $('hp-replay-note').textContent = 'Reconstructed from Cowrie events · Read-only · NOT original terminal output'
    + (recording.reason ? ' · ' + recording.reason : '');
  const steps = rpSteps(s);
  // Total = the recorded session span (= the DB session duration); typing is fitted inside each gap below.
  rpClockStart(steps.reduce((a, st) => a + (st.gap || 0), 0) / 1000, run);   // real-time mm:ss / mm:ss
  let promptLine = null;   // the shell prompt left waiting after login; the next command is typed into it
  for (let i = 0; i < steps.length; i++) {
    const st = steps[i];
    const typeMs = st.cmd !== undefined ? String(st.cmd).length * RP_TYPE_MS : 0;
    // wait the recorded gap, but reserve the command's typing time inside it so the clock still ends on the session duration
    if (!await rpGap((st.gap || 0) / 1000, run, Math.max(0, (st.gap || 0) - typeMs))) return;
    for (const [cls, pre, text] of st.type || []) {
      const line = rpLine(cls === 'prompt' ? 'cmd' : '', ''), p = document.createElement('span'), t = document.createElement('span');
      p.className = cls === 'prompt' ? 'rp-prompt' : 'rp-ask'; p.textContent = pre; t.className = 'rp-typed';
      line.append(p, t);
      t.textContent = String(text);
    }
    for (const [cls, text] of st.lines || []) rpLine(cls, text);
    if (st.promptAfter) promptLine = rpPromptLine(st.promptAfter, '');
    if (st.cmd !== undefined) {   // type the command into the waiting prompt
      const target = promptLine || rpPromptLine(st.prompt, ''); promptLine = null;
      if (!await rpType(target.querySelector('.rp-typed'), st.cmd, run)) return;
    }
  }
  rpClockDone();
}
$('hp-replay-btn').onclick = () => { $('hp-replay').showModal(); rpPlay(); };
$('hp-replay-close').onclick = () => $('hp-replay').close();
$('hp-replay').addEventListener('close', () => { RP.run++; clearInterval(RP.clock); rpReleaseTerminal(); });
$('hp-replay-channel').onchange = () => rpPlay();
$('hp-replay-restart').onclick = () => rpPlay();
$('hp-replay-screen').addEventListener('wheel', e => { if (e.deltaY < 0) RP.follow = false; }, {passive: true});
$('hp-replay-screen').addEventListener('scroll', () => {
  if (!RP.terminal) {
    const screen = $('hp-replay-screen');
    RP.follow = screen.scrollTop + screen.clientHeight >= screen.scrollHeight - 2;
  }
});
$('hp-replay-pause').onclick = () => {
  if (RP.ended) { rpPlay(); return; }
  rpAdvanceWait();
  RP.paused = !RP.paused;
  if (!RP.paused) rpFollowOutput(true);
  $('hp-replay-pause').textContent = RP.paused ? 'Play' : 'Pause';
};
document.querySelectorAll('#hp-replay-speed button').forEach(b => b.onclick = () => {
  rpAdvanceWait();
  RP.speed = +b.dataset.v;
  document.querySelectorAll('#hp-replay-speed button').forEach(x => x.classList.toggle('on', x === b));
});
