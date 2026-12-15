// Attacker Profile page - fills page.html with data from routes.py (shared helpers are in src/shared/shared.js)
// ─── ATTACKER PROFILE ──────────────────────────────────────────
function openProfile(ip) { S.apIp = ip; S.apOpen = true; goTo('profile'); }
function apDrawer(open) {
  S.apOpen = open;
  $('ap-drawer').classList.toggle('open', open); $('ap-bg').classList.toggle('open', open);
  $('ap-drawer').setAttribute('aria-hidden', String(!open));
  showDetail('page-profile', open);
}
$('ap-bg').onclick = $('ap-back').onclick = () => apDrawer(false);
document.addEventListener('keydown', e => { if (e.key !== 'Escape') return; if (S.apOpen) apDrawer(false); if (S.ipModal) ipModal(false); });
async function showProfile(ip) {
  S.apIp = ip; apDrawer(true);
  $('ap-profile-heading').textContent = ip;
  $('ap-summary').innerHTML = '<div class="empty">Loading…</div>'; $('ap-timeline').innerHTML = '';
  document.querySelectorAll('#ap-list tr[data-ip]').forEach(tr => tr.classList.toggle('sel', tr.dataset.ip === ip));
  try { renderProfile(await api('/api/attacker/' + encodeURIComponent(ip))); }
  catch (e) { $('ap-summary').innerHTML = `<div class="empty">Nothing recorded for ${esc(ip)}</div>`; }
}
const apWhen = t => t ? new Date(t * 1000).toLocaleString('en-GB', {timeZone:'Asia/Kuala_Lumpur',dateStyle: 'short', timeStyle: 'medium'}) : '–';
const apClock = t => t ? new Date(t * 1000).toLocaleTimeString('en-GB', {timeZone:'Asia/Kuala_Lumpur',hour:'2-digit',minute:'2-digit',second:'2-digit'}) : '–';
const apDateKey = ts => new Date(ts*1000).toLocaleDateString('en-CA',{timeZone:'Asia/Kuala_Lumpur',year:'numeric',month:'2-digit',day:'2-digit'});
const apDateLabel = day => new Date(day+'T12:00:00+08:00').toLocaleDateString('en-GB',{timeZone:'Asia/Kuala_Lumpur',day:'numeric',month:'short',year:'numeric'});
function profileActivityDates(events) {
  const starts = new Map(), days = new Set();
  for (const e of events) {
    if (e.session_id) starts.set(e.session_id, Math.min(starts.get(e.session_id) ?? Infinity,e.ts));
    else days.add(apDateKey(e.ts));
  }
  starts.forEach(ts => days.add(apDateKey(ts)));
  return [...days].sort().reverse();
}
const abuseCell = a => !a ? '<span class="muted">Not checked</span>' : a.error || a.score == null ? '<span class="muted">Unavailable</span>' : a.trusted ? '<span style="color:var(--green)" title="On AbuseIPDB’s allow-list; this does not override the ML risk">Trusted</span>'
  : `<span style="color:${a.score >= (a.threshold ?? 25) ? a.score >= 75 ? 'var(--red)' : 'var(--amber)' : 'var(--green)'}">${a.score}%</span>`;
function renderAttackerList(list) {
  $('ap-n').textContent = fmt(list.length);
  $('ap-high').textContent = fmt(list.filter(a => a.risk_level === 'high').length);
  $('ap-med').textContent = fmt(list.filter(a => a.risk_level === 'medium').length);
  $('ap-redir').textContent = `${fmt(list.filter(a => a.sessions).length)} reached the honeypot`;
  $('ap-list').innerHTML = list.map(a => `<tr class="click ${S.apOpen && a.ip === S.apIp ? 'sel' : ''}" data-ip="${esc(a.ip)}" data-f="${esc(a.risk_level)}"
      data-g="${esc([a.attack_type && 'type:' + a.attack_type, a.country && 'loc:' + a.country, 'hp:' + (a.sessions ? 'Reached honeypot' : 'Not in honeypot')].filter(Boolean).join('|'))}">
      <td><button type="button" class="profile-entry" aria-label="View profile for ${esc(a.ip)}"><span class="mono">${esc(a.ip)}</span></button></td><td style="font-family:var(--font-body);white-space:nowrap">${a.country ? esc(`${a.flag || ''} ${a.country}`) : '<span class="muted">–</span>'}</td>
      <td>${badge(a.risk_level)}</td><td style="font-family:var(--font-body);white-space:nowrap">${esc(a.attack_type || '–')}</td>
      <td>${fmt(a.flows)}</td><td>${fmt(a.sessions || 0)} ${(a.sessions || 0) === 1 ? 'session' : 'sessions'}</td>
      <td>${abuseCell(a.abuse)}</td>
      <td class="log-ts" style="white-space:nowrap">${esc(new Date(a.last_seen * 1000).toLocaleString('en-GB', {day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit'}))}</td></tr>`).join('')
    || '<tr><td colspan="8" class="empty">No network flows recorded yet</td></tr>';
  tabCounts('ap-tabs', list.map(a => a.risk_level));
  paginate('ap-list', 10);
}
tabFilter('ap-tabs', 'ap-list');
$('ap-list').addEventListener('click', e => { const tr = e.target.closest('tr[data-ip]'); if (tr) showProfile(tr.dataset.ip); });
const apCopyButton = (value, label) => `<button type="button" class="ap-copy" data-ap-copy="${esc(value)}" aria-label="Copy ${esc(label)}" title="Copy ${esc(label)}"><svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"/></svg></button>`;
async function apCopy(event) {
  const button = event.target.closest('button[data-ap-copy]');
  if (!button) return;
  event.preventDefault(); event.stopPropagation();
  copyNear(button, button.dataset.apCopy, !!button.closest('.ap-identity'));   // big IP: message underneath; others: beside
}
$('ap-summary').addEventListener('click', apCopy);
$('ap-profile-heading').addEventListener('click', apCopy);
$('ap-timeline').addEventListener('click', apCopy);
function profileCommandLabel(event) {
  const ids = (event.techniques || []).map(t => t.id);
  return ids.includes('T1105') ? 'File download attempt' : ids.includes('T1082') ? 'System discovery' :
    ids.includes('T1033') ? 'User discovery' : ids.includes('T1222.002') ? 'Permission change attempt' : 'Command recorded';
}
function profileEventHtml(event, compact = false) {
  const title = event.kind === 'command' ? `<div class="ap-command-text"><code>${esc(event.title)}</code>${apCopyButton(event.title.replace(/^\$\s?/, ''), 'command')}</div>`
    : esc(event.kind === 'login-ok' ? 'Honeypot login accepted' : event.title);
  const techniques = event.techniques || [];
  const icon = event.kind === 'command' ? (techniques.some(t => t.id === 'T1105') ? 'i-download' : 'i-term')
    : event.kind === 'login-fail' ? 'i-shield-x' : event.kind === 'login-ok' ? 'i-user' : event.kind === 'session' ? 'i-activity' : event.kind === 'redirect' ? 'i-arrow' : 'i-alert';
  const when = apWhen(event.ts);
  const ports = event.ports || [];
  const detail = ports.length > 6 ? (event.detail || '').replace(/^\d+ ports \([^)]*\)/, `${ports.length} ports`) : event.detail;
  return `<div class="ap-activity-event ${compact ? 'compact' : ''} ${esc(event.risk || '')}">
    <span class="ap-event-icon" aria-hidden="true"><svg class="ic"><use href="#${icon}"/></svg></span>
    <div class="ap-event-content"><div class="ap-event-title">${title}</div><div class="ap-event-notes">${detail ? `<div class="ap-event-detail">${esc(detail)}</div>` : ''}
      ${techniques.length ? `<div class="ap-event-techniques">${techniques.map(t => mitreTag(t, false)).join('')}</div>` : ''}</div>
      ${ports.length > 6 ? `<div class="ap-event-port-values">${esc(ports.join(', '))}</div>` : ''}</div>
    <div class="ap-event-side"><time title="${esc(when)}">${esc(apClock(event.ts))}</time></div></div>`;
}

function profileTimelineHtml(events, expanded = new Set(), view = 'all', options = {}) {
  const recordedSessions = new Map();
  for (const event of events) {
    if (!event.session_id) continue;
    if (!recordedSessions.has(event.session_id)) recordedSessions.set(event.session_id, []);
    recordedSessions.get(event.session_id).push(event);
  }
  if (view !== 'all') {
    const matches = e => view === 'commands' ? e.kind === 'command' : ['login-ok', 'login-fail'].includes(e.kind);
    const sessions = new Set(events.filter(matches).map(e => e.session_id).filter(Boolean));
    events = events.filter(e => matches(e) || (e.kind === 'session' && sessions.has(e.session_id)));
    if (!events.length) return `<div class="empty">${view === 'commands' ? 'No commands recorded. Only commands entered inside the honeypot can appear here.' : 'No honeypot login attempts recorded.'}</div>`;
  }
  if (!events.length) return '<div class="empty">No activity recorded.</div>';
  const blocks = [], sessions = new Map();
  for (const event of events) {
    if (!event.session_id) { blocks.push({ts: event.ts, event}); continue; }
    if (!sessions.has(event.session_id)) {
      const block = {ts: event.ts, session: event.session_id, events: []};
      sessions.set(event.session_id, block); blocks.push(block);
    }
    sessions.get(event.session_id).events.push(event);
  }
  for (const block of blocks) if (block.session) block.ts = recordedSessions.get(block.session).reduce((ts,e) => Math.min(ts,e.ts),Infinity);
  blocks.sort((a, b) => apDateKey(b.ts).localeCompare(apDateKey(a.ts)) || a.ts-b.ts);
  const matching = blocks.filter(b => !options.day || options.day === 'all' || apDateKey(b.ts) === options.day);
  const size = options.size || matching.length || 1;
  const pages = Math.max(1,Math.ceil(matching.length/size));
  const page = Math.max(1,Math.min(options.page || 1,pages));
  if (options.onPage) options.onPage({page,pages,total:matching.length});
  if (!matching.length) return '<div class="empty">No matching activity on this date.</div>';
  let previousDay = '';
  return '<div class="ap-timeline-list">' + matching.slice((page-1)*size,page*size).map(block => {
    const day = apDateLabel(apDateKey(block.ts));
    const heading = day !== previousDay ? `<div class="ap-timeline-date">${esc(day)}</div>` : '';
    previousDay = day;
    if (block.event) return heading + profileEventHtml(block.event);
    const entries = [...block.events].sort((a, b) => a.ts - b.ts);
    const recorded = recordedSessions.get(block.session);
    const commands = recorded.filter(e => e.kind === 'command').length;
    const logins = recorded.reduce((count, e) => count + (e.kind === 'login-ok' ? 1 :
      e.kind === 'login-fail' ? Number(e.title.match(/^\d+/)?.[0] || 1) : 0), 0);
    const closed = recorded.find(e => e.kind === 'session' && e.title === 'Session closed');
    return heading + `<details class="ap-session" data-session="${esc(block.session)}"${expanded.has(block.session) ? ' open' : ''}>
      <summary><div class="ap-session-title"><strong>Honeypot session</strong>
        <div class="ap-session-chips"><span>${fmt(logins)} login attempts</span><span>${fmt(commands)} commands</span><span class="ap-session-state">${closed ? `Closed · ${esc((closed.detail || '').replace(/^after\s+/, ''))}` : 'No close event recorded'}</span><span class="ap-session-id"><code>${esc(block.session)}</code>${apCopyButton(block.session, 'session ID')}</span></div></div>
        <div class="ap-session-controls"><time title="${esc(apWhen(block.ts))}">${esc(apClock(block.ts))}</time></div></summary>
      <div class="ap-session-events">${entries.map(event => profileEventHtml(event, true)).join('')}${!commands && view === 'all' ? '<p class="ap-context-note">No commands recorded for this session. A login attempt alone does not provide shell commands.</p>' : ''}</div></details>`;
  }).join('') + '</div>';
}

function renderProfile(p) {
  const sameProfile = S.apRenderedIp === p.ip;
  const techniquesOpen = sameProfile && !!$('ap-summary').querySelector('.ap-technique-section[open]');
  const reputationOpen = sameProfile && !!$('ap-summary').querySelector('.ap-reputation[open]');
  const sessionsOpen = sameProfile ? new Set([...$('ap-timeline').querySelectorAll('details[data-session][open]')].map(d => d.dataset.session)) : new Set();
  S.apRenderedIp = p.ip;
  if (!sameProfile) {
    $('ap-activity-section').open = false;
    S.apActivityPage = 1; S.apActivityDay = null;
  }
  $('ap-activity-count').textContent = `${fmt(p.timeline.length)} events`;
  const g = p.geo || {}, place = [g.city, g.country].filter(v => v && v !== '?').join(', ');
  const status = p.whitelisted ? '<span class="badge low">Whitelisted</span>' : p.blocked ? '<span class="badge high">Blocked</span>'
    : p.in_honeypot ? '<span class="badge ml">In honeypot</span>'                                   // currently redirected
    : (p.risk_level === 'high' || p.risk_level === 'medium') ? '<span class="badge info">Monitoring</span>' : '';   // released or never redirected, but still risky — matches IP Manager
  const metrics = [['Network flows', p.flows], ['Targeted ports', p.ports], ['Honeypot sessions', p.sessions], ['Commands recorded', p.commands]];
  const facts = [['First activity', apWhen(p.first_seen)], ['Last activity', apWhen(p.last_seen)],
    ['Predicted attack', p.attack_type || '–', p.attack_type && p.attack_confidence != null ? `${pct(p.attack_confidence)} mean model confidence` : '', 'Average model confidence across flows assigned this attack type; not the share of all flows.'],
    ['IP geolocation', place || '–', '', 'Approximate location of the IP address, not the identity or location of the attacker.']];
  $('ap-profile-heading').innerHTML = `<header class="ap-profile-header"><div><div class="card-sub">Source IP profile</div><div class="ap-identity"><h2 class="ap-ip">${esc(p.ip)}</h2>${apCopyButton(p.ip, 'IP address')}${badge(p.risk_level)}${status}</div></div>
      <div class="ap-head-acts"><button type="button" class="card-link" id="ap-manage" title="Block, whitelist or release this IP">Manage IP</button>
      <button type="button" class="card-link" id="ap-xai" title="Why did the model flag this IP?">Explain prediction</button></div></header>`;
  $('ap-summary').innerHTML = `<span class="ap-copy-status" id="ap-copy-status" role="status" aria-live="polite"></span>
    <div class="ap-profile-metrics">${metrics.map(([label, value]) => `<div><strong>${fmt(value)}</strong><span>${label}</span></div>`).join('')}</div>
    <section class="ap-detection-details" aria-label="Detection details">
      <dl class="ap-profile-facts">${facts.map(([label, value, note, help]) => `<div${help ? ` title="${esc(help)}"` : ''}><dt>${label}</dt><dd>${esc(value)}${note ? `<small class="ap-fact-note">${esc(note)}</small>` : ''}</dd></div>`).join('')}</dl>
    </section>
    <details class="ap-fold ap-reputation"${reputationOpen ? ' open' : ''}><summary><span>AbuseIPDB reputation</span><span class="ap-section-count">External intelligence</span></summary><div class="ap-fold-body" id="ap-abuse">Checking reputation…</div></details>
    <details class="ap-technique-section"${techniquesOpen ? ' open' : ''}><summary><span>MITRE ATT&amp;CK techniques</span><span class="ap-section-count">${fmt(p.techniques.length)} mapped</span></summary>
      <div class="mitre-tags">${p.techniques.map(t => mitreTag(t)).join('') || '<span class="muted">No techniques mapped.</span>'}</div></details>`;
  $('ap-xai').onclick = () => { apDrawer(false); openXai(p.ip); };
  $('ap-manage').onclick = () => { S.ipManageAfterLoad = p.ip; apDrawer(false); goTo('ipmgr'); };   // opens the Manage pop-up there
  if (S.apAbuseIp !== p.ip || Date.now() - (S.apAbuseFetchedAt || 0) >= 60000) {
    S.apAbuseIp = p.ip; S.apAbuse = null;
    S.apAbuseFetchedAt = Date.now();
    api('/api/abuseipdb/' + encodeURIComponent(p.ip)).then(a => {
      if (S.apAbuseIp === p.ip) S.apAbuse = a;
      if (S.apIp === p.ip) $('ap-abuse').innerHTML = abuseHtml(a);
    }).catch(error => { if (S.apIp === p.ip) $('ap-abuse').textContent = error.message; });
  } else if (S.apAbuse) $('ap-abuse').innerHTML = abuseHtml(S.apAbuse);
  S.apProfileTimeline = p.timeline;
  const days = profileActivityDates(p.timeline);
  if (!S.apActivityDay || (S.apActivityDay !== 'all' && !days.includes(S.apActivityDay))) S.apActivityDay = days[0] || 'all';
  $('ap-activity-date').innerHTML = days.map((day,i) => `<option value="${esc(day)}">${esc(apDateLabel(day))}${i === 0 ? ' · Latest' : ''}</option>`).join('') + '<option value="all">All dates</option>';
  $('ap-activity-date').value = S.apActivityDay;
  renderProfileActivity(sessionsOpen);
}

function renderProfileActivity(expanded = new Set()) {
  $('ap-activity-pager').innerHTML = '';
  $('ap-timeline').innerHTML = profileTimelineHtml(S.apProfileTimeline || [],expanded,'all',{
    day:S.apActivityDay,page:S.apActivityPage || 1,size:10,
    onPage:({page,pages,total}) => {
      S.apActivityPage = page;
      $('ap-activity-pager').innerHTML = `<span>${fmt(total)} activities / sessions · Page ${page} of ${pages}</span><div><button type="button" class="btn btn-sm" data-activity-page="${page-1}"${page === 1 ? ' disabled' : ''}>Previous</button> <button type="button" class="btn btn-sm" data-activity-page="${page+1}"${page === pages ? ' disabled' : ''}>Next</button></div>`;
    }
  });
}
$('ap-activity-date').onchange = () => {
  S.apActivityDay = $('ap-activity-date').value; S.apActivityPage = 1;
  renderProfileActivity(); $('ap-timeline').scrollTop = 0;
};
$('ap-activity-pager').onclick = event => {
  const button = event.target.closest('button[data-activity-page]');
  if (!button || button.disabled) return;
  S.apActivityPage = Number(button.dataset.activityPage);
  renderProfileActivity(); $('ap-timeline').scrollTop = 0;
};

// AbuseIPDB is external reputation, separate from the ML prediction above.
function abuseHtml(a) {
  if (!a || a.error) return `<span class="muted">${esc(a ? a.error : 'No reputation data available.')}</span>` +
    (a && a.needs_refresh ? ' <button type="button" class="link ap-abuse-refresh" onclick="abuseRefresh(this)">Refresh</button>' : '');
  const threshold = a.threshold ?? 25;
  const col = a.trusted ? 'var(--green)' : a.score >= threshold ? a.score >= 75 ? 'var(--red)' : 'var(--amber)' : 'var(--green)';
  if (a.score == null) return '<span class="muted">Abuse confidence unavailable</span>';
  const verdict = a.trusted ? 'Allow-listed by AbuseIPDB' : a.score >= threshold ? `At or above reputation threshold (${threshold}%)` : `Below reputation threshold (${threshold}%)`;
  return `<div class="ap-reputation-main"><strong style="color:${col}" title="AbuseIPDB abuse confidence">${a.score}%</strong><div><span style="color:${col}">${verdict}</span>
      <small>${fmt(a.reports)} reports · ${fmt(a.users)} reporting users · Last ${a.days || 90} days${a.requested_days && a.requested_days !== a.days ? ` · Refresh to apply ${a.requested_days}-day setting` : ''}</small>
      <small>${a.disabled ? `Cached result · checked ${a.checked ? abuseAgo(a.checked) : 'earlier'} · AbuseIPDB is off`
        : `${a.checked ? `Checked ${abuseAgo(a.checked)}` : ''}${a.manual ? `${a.checked ? ' · ' : ''}<button type="button" class="link ap-abuse-refresh" onclick="abuseRefresh(this)" title="Ask AbuseIPDB again">Refresh</button>` : ''}`}</small></div></div>` +
    (a.usage || a.isp || a.tor ? `<p class="ap-reputation-context">${esc([a.usage, a.isp, a.tor ? 'Tor exit network' : ''].filter(Boolean).join(' · '))}</p>` : '') +
    `<a class="pd-wide ap-reputation-record" href="https://www.abuseipdb.com/check/${encodeURIComponent(S.apIp)}" target="_blank" rel="noopener">View AbuseIPDB record<svg class="ic" aria-hidden="true"><use href="#i-ext"/></svg></a>`;
}
function abuseAgo(ts) {
  const m = Math.floor((Date.now() / 1000 - ts) / 60);
  return m < 1 ? 'just now' : m < 60 ? `${m} min ago` : m < 1440 ? `${Math.floor(m / 60)} h ago` : `${Math.floor(m / 1440)} d ago`;
}
// Refresh: skip the saved result and fetch AbuseIPDB again for this IP
async function abuseRefresh(btn) {
  const ip = S.apIp; btn.disabled = true; btn.textContent = 'Refreshing…';
  try {
    const a = await api('/api/abuseipdb/' + encodeURIComponent(ip) + '?force=1');
    if (S.apAbuseIp === ip) S.apAbuse = a;
    if (S.apIp === ip) $('ap-abuse').innerHTML = abuseHtml(a);
  } catch (error) { btn.disabled = false; btn.textContent = 'Refresh'; }
}
function renderAgreement(g) {
  const h = g.high;
  $('ap-agree').textContent = h.checked ? `${h.reported} of ${h.checked}` : '–';
  $('ap-agree-d').textContent = h.ips ? `checked · ≥${g.threshold}% abuse${h.checked < h.ips ? ` · ${h.ips - h.checked} unchecked` : ''}` : 'no high-risk IPs yet';
  $('ap-agree').parentElement.title = ['high', 'medium', 'low'].filter(l => g[l].ips)
    .map(l => `${l.toUpperCase()}: ${g[l].reported} of ${g[l].checked} checked IPs reported (abuse confidence ≥ ${g.threshold}%)`).join('\n');
}
$('ap-check-all').onclick = async () => {
  $('ap-check-all').disabled = true; $('ap-check-all').innerHTML = '<span class="dots"><i></i><i></i><i></i></span>Checking';   // AbuseIPDB lookups take a few seconds — animated dots so it isn't clicked twice and doesn't look frozen
  try { const r = await post('/api/abuseipdb-check-all'); renderAgreement(r.agreement);
        toast(r.error ? r.error : `Checked ${r.checked} IP${r.checked === 1 ? '' : 's'} on AbuseIPDB`, r.error ? 'medium' : 'ok'); loadPage('profile'); }
  catch (e) { toast(e.message, 'high'); }
  $('ap-check-all').disabled = false; $('ap-check-all').textContent = 'Check all IPs';
};
let abuseCfg = null;
async function loadAbuseSettings() {
  abuseCfg = await api('/api/abuseipdb-settings');
  $('ap-check-all').hidden = !abuseCfg.enabled || abuseCfg.refresh_mode !== 'manual';
  $('tg-abuse').checked = !!abuseCfg.enabled;
  $('sel-abuse-refresh').value = ['auto', 'manual'].includes(abuseCfg.refresh_mode) ? abuseCfg.refresh_mode : 'auto';
  $('sel-abuse-days').value = String([30, 60, 90].includes(abuseCfg.report_days) ? abuseCfg.report_days : 60);
  $('in-abuse-threshold').value = String(abuseCfg.threshold ?? 25);
  $('in-abuse-threshold').disabled = !abuseCfg.enabled;
  $('sel-abuse-refresh').disabled = $('sel-abuse-days').disabled = !abuseCfg.enabled;
  const [word, tone, text] = !abuseCfg.configured ? ['Not configured', 'medium', 'No API key on the server (ABUSEIPDB_API_KEY)']
    : abuseCfg.enabled ? ['Connected', 'low', 'API key configured on the server'] : ['Off', 'info', 'API key configured · new checks are off'];
  $('abuse-conn').className = 'badge ' + tone; $('abuse-conn').textContent = word; $('abuse-conn-desc').textContent = text;
  if ($('in-abuse-threshold')) delete $('in-abuse-threshold').dataset.touched;   // fresh load = clean slate (no stale inline error, Save disabled until edited)
  if (typeof checkAbuseForm === 'function') checkAbuseForm();
}
$('tg-abuse').onchange = async e => {
  try { await post('/api/abuseipdb-settings', {enabled: e.target.checked});
        toast('AbuseIPDB integration ' + (e.target.checked ? 'on' : 'off'), 'ok'); S.apAbuseIp = null; loadAbuseSettings(); }
  catch (err) { toast(err.message, 'high'); e.target.checked = !e.target.checked; }
};

// Refresh mode and report period save instantly on change; only the threshold uses Save changes (with inline validation, like Email delivery).
async function abuseSaveOption(control, data, msg) {
  control.disabled = true;
  try {
    await post('/api/abuseipdb-settings', data);
    S.apAbuseIp = null; S.apAbuse = null;
    toast(msg || 'IP reputation settings saved', 'ok');
  } catch (error) { toast(error.message, 'high'); }
  finally { await loadAbuseSettings(); }
}
$('sel-abuse-refresh').onchange = e => abuseSaveOption(e.target, {refresh_mode: e.target.value}, 'Reputation refresh: ' + e.target.selectedOptions[0].text);
$('sel-abuse-days').onchange = e => abuseSaveOption(e.target, {report_days: Number(e.target.value)}, 'Report period: ' + e.target.selectedOptions[0].text);

function abuseThresholdError() {
  const raw = $('in-abuse-threshold').value.trim(), n = Number(raw);
  return raw === '' || !Number.isInteger(n) || n < 0 || n > 100 ? 'Enter a whole number from 0 to 100' : '';
}
function checkAbuseForm(showErrors = false) {
  if (!abuseCfg || !$('btn-save-abuse')) return false;
  const err = abuseThresholdError();
  const changed = Number($('in-abuse-threshold').value) !== abuseCfg.threshold;
  const show = !!err && (showErrors || $('in-abuse-threshold').dataset.touched);
  $('err-abuse-threshold').hidden = !show; $('err-abuse-threshold').textContent = show ? err : '';
  $('in-abuse-threshold').classList.toggle('invalid', show);
  $('btn-save-abuse').disabled = !abuseCfg.enabled || !changed || !!err;
  $('btn-save-abuse').title = !abuseCfg.enabled ? 'Turn the integration on first' : !changed ? 'Nothing to save' : err ? 'Fix the highlighted field first' : '';
  return !err;
}
$('in-abuse-threshold').addEventListener('input', () => checkAbuseForm());
$('in-abuse-threshold').addEventListener('blur', () => { $('in-abuse-threshold').dataset.touched = 1; checkAbuseForm(); });
$('btn-save-abuse').onclick = async () => {
  if (!checkAbuseForm(true)) return;
  $('btn-save-abuse').disabled = true;
  try {
    await post('/api/abuseipdb-settings', {threshold: Number($('in-abuse-threshold').value)});
    S.apAbuseIp = null; S.apAbuse = null;
    toast('Reputation threshold: ' + Number($('in-abuse-threshold').value) + '%', 'ok');
  } catch (error) { toast(error.message, 'high'); }
  finally { await loadAbuseSettings(); }
};

loaders.profile = async (bg) => {
  if (bg && S.slowTick % 3 !== 1) return;
  if (!bg) await loadAbuseSettings();
  const list = await api('/api/attackers');
  renderAttackerList(list);
  if (list.some(a => !a.country) && !S.apGeoWait) {   // locations are being looked up in the background
    S.apGeoWait = true;
    setTimeout(async () => { S.apGeoWait = false; if (S.page === 'profile') renderAttackerList(await api('/api/attackers')); }, 12000);
  }
  api('/api/abuseipdb-agreement').then(renderAgreement).catch(() => {});
  if (!bg && S.apOpen && S.apIp) showProfile(S.apIp);                   // opened from Alerts / Attack Map
  else if (bg && S.apOpen && S.apIp) api('/api/attacker/' + encodeURIComponent(S.apIp)).then(renderProfile).catch(() => {});
};

