// Live Monitor page - fills page.html with data from routes.py (shared helpers are in src/shared/shared.js)
// ─── MONITOR ───────────────────────────────────────────────────
// A summary of one time range (/api/monitor-summary); poll() refreshes it every few seconds.
const LEVELS = [['high', 'High'], ['medium', 'Medium'], ['low', 'Low']];
const RANGE_TXT = {'today': 'today', '24h': 'the last 24 hours', '7d': 'the last 7 days', '30d': 'the last 30 days', 'all': 'all saved history'};
const SLOT_TXT = {'today': 'hour', '24h': 'hour', '7d': '6 h', '30d': 'day', 'all': 'interval'};   // one bar of the traffic chart
const CAT = ['var(--cat1)', 'var(--cat2)', 'var(--cat3)'];   // attack types; the rest fold into "Other"
const kfmt = n => n >= 1e6 ? (n / 1e6).toFixed(1).replace(/\.0$/, '') + 'M' : n >= 1e4 ? Math.round(n / 1e3) + 'K' : fmt(n);
const plural = (n, word) => `${fmt(n)} ${word}${n === 1 ? '' : 's'}`;
function ago(ts) {
  const s = Date.now() / 1000 - ts;
  return s < 60 ? 'just now' : s < 3600 ? `${Math.floor(s / 60)} min ago` : s < 86400 ? `${Math.floor(s / 3600)} h ago` : `${Math.floor(s / 86400)} d ago`;
}

function renderMonitor() { if (S.mon) renderMonSummary(S.mon); }

function renderMonSummary(m) {
  const key = JSON.stringify(m); if (key === S.monKey) return;   // unchanged: keep the charts (and any open tooltip)
  S.monKey = key; $('mon-tip').classList.remove('on');
  const f = m.flows_by_risk, ips = m.ips_by_risk, total = f.low + f.medium + f.high, p = m.previous;
  $('mon-range').value = m.range;

  // 1. Live detection summary, all within the selected period.
  kpiCard('kc-flows', {label: 'Flows analysed', icon: 'i-activity', tone: 'cyan', format: kfmt, prev: p.flows, cur: total, upBad: null, unit: 'flows',
    range: m.range, note: 'network flows checked by ML'});
  kpiCard('kc-high', {label: 'Risky flows', icon: 'i-alert', tone: 'cyan', format: kfmt, prev: p.risky, cur: f.high + f.medium, upBad: true, unit: 'risky flows',
    range: m.range, note: total ? `High + Medium · ${Math.round((f.high + f.medium) / total * 100)}% of flows` : 'High + Medium'});
  kpiCard('kc-med', {label: 'Source IPs', icon: 'i-user', tone: 'cyan', format: fmt, prev: p.ips, cur: ips.high + ips.medium + ips.low, upBad: null, unit: 'IPs',
    range: m.range, note: `${fmt(ips.high + ips.medium)} with risky flows`});
  kpiCard('kc-ips', {label: 'High-risk IPs', icon: 'i-shield-x', tone: 'cyan', format: fmt, prev: p.high_ips, cur: ips.high, upBad: true, unit: 'High-risk IPs',
    range: m.range, note: 'classified High risk'});

  // 2. traffic + security response (legend = totals for the period; subtitle = when the newest flow arrived)
  const last = m.data_span && m.data_span.last;
  $('mon-last').textContent = last ? 'Last flow: ' + new Date(last * 1000).toLocaleString('en-GB', {day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit'}) : 'No flows yet';
  if (!S.zoom.length) renderColsLegend(f);
  if (S.zoom.length) loadZoom(false); else renderColumns(m);   // zoomed in: keep the zoomed view, refresh its numbers
  // (Security response card removed: alerts / honeypot / blocked counts live on their own pages)

  // 3. details
  renderTypes(mergeHttpTypes(m.attack_types || [], m));
  renderPorts(m.top_ports);
  const topIps = m.top_ips.slice(0, 3);
  $('mon-ips').innerHTML = topIps.map(r => `
    <button type="button" class="ip-row" data-ip="${esc(r.src_ip)}" title="Explain prediction · Last flow ${esc(ago(r.last))}">
      <span class="dot ${esc(r.risk_level)}"></span>
      <span class="ip-main"><b>${esc(r.src_ip)}${orgTag(r.src_ip)}</b><span>${esc(r.attack_type || 'Unclassified')}${r.redirected ? ' · <i class="in-hp">in honeypot</i>' : ''}</span></span>
      <span class="ip-n" title="${fmt(r.high)} of ${fmt(r.flows)} flows rated High"><b>${fmt(r.high)}<span>/${fmt(r.flows)}</span></b>high flows</span>
    </button>`).join('') || '<div class="empty">No risky IPs in this period</div>';
  loadOrgs(topIps.map(r => r.src_ip)).then(() => $('mon-ips').querySelectorAll('[data-ip]').forEach(row => {
    const ipEl = row.querySelector('.ip-main b');
    if (ipEl && !ipEl.querySelector('.ip-org')) ipEl.insertAdjacentHTML('beforeend', orgTag(row.dataset.ip, 18));
  }));
}
$('mon-ips').addEventListener('click', e => { const b = e.target.closest('[data-ip]'); if (b) openXai(b.dataset.ip); });
document.querySelectorAll('#page-monitor [data-go]').forEach(b => b.onclick = () => goTo(b.dataset.go));
const repRange = () => RANGE_TXT[S.monRange] ? S.monRange : '24h';   // preserve the selected period when opening Reports
$('mon-report-btn').onclick = () => openReport({type: 'traffic', range: repRange()});
// Expand buttons: the map/log card or the flow chart takes the whole row (only one at a time)
const MON_EXPAND = {'mon-map-expand': 'mon-map-expanded', 'mon-cols-expand': 'mon-cols-expanded'};
function setMonExpand(id, on) {
  $('page-monitor').classList.toggle(MON_EXPAND[id], on);
  const btn = $(id), label = on ? 'Restore layout' : 'Expand';
  btn.title = label; btn.setAttribute('aria-label', label); btn.setAttribute('aria-expanded', String(on));
  btn.querySelector('use').setAttribute('href', on ? '#i-collapse' : '#i-expand');
}
Object.keys(MON_EXPAND).forEach(id => $(id).onclick = () => {
  const on = !$('page-monitor').classList.contains(MON_EXPAND[id]);
  Object.keys(MON_EXPAND).forEach(other => setMonExpand(other, other === id && on));
});
$('mon-ports').addEventListener('click', e => { const r = e.target.closest('.hbar[data-port]'); if (r) openReport({type: 'traffic', range: repRange(), q: 'port:' + r.dataset.port}); });
$('mon-range').onchange = e => { S.zoom = []; S.zoomKey = null; S.zoomData = null; S.monRange = e.target.value; store.set('monRange', S.monRange); loadPage('monitor'); };
$('topbar-tools').append($('mon-period'));

// KPI card: label, big number, one-line note
function kpiCard(id, c) {
  $(id).className = 'kpi-card ' + c.tone;
  $(id).title = c.tip || '';
  $(id).innerHTML = `<div class="kpi-top"><span class="kpi-ic"><svg class="ic"><use href="#${c.icon}"/></svg></span>${esc(c.label)}</div>
    <div class="kpi-row"><span class="kpi-val">–</span></div>
    ${c.note ? `<div class="kpi-sub">${esc(c.note)}</div>` : ''}`;
  if (c.cur != null) countUp($(id).querySelector('.kpi-val'), c.cur, c.format);
}
// a number that counts up from 0 (skipped when the computer asks for less motion)
const calm = () => matchMedia('(prefers-reduced-motion: reduce)').matches;
function countUp(el, to, format = fmt, ms = 700) {
  if (calm() || !to) { el.textContent = format(to); return; }
  const t0 = performance.now(), isInt = Number.isInteger(to);
  const step = t => {
    const k = Math.min(1, (t - t0) / ms), v = to * (1 - (1 - k) ** 3);   // ease-out
    el.textContent = format(k < 1 && isInt ? Math.round(v) : k < 1 ? v : to);
    if (k < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
  setTimeout(() => { el.textContent = format(to); }, ms + 50);   // exact final value even if frames were paused (hidden tab)
}
// status right now (last 15 min, whatever the period): uses the same rule as the honeypot redirect; hidden while capture is off
function renderThreatStatus(now) {
  $('mon-pill').hidden = S.capturing === false;   // capture off: state unknown (the sidebar already says so)
  $('mon-level').className = 'card mon-level ' + now.level;
  $('mon-pill-txt').textContent = {attack: 'Under attack', elevated: 'Elevated risk', normal: 'Normal'}[now.level];
  $('mon-pill').title = `Last ${now.minutes} min: ${fmt(now.high)} high, ${fmt(now.medium)} medium`;
}

// security response: separate actions (Medium → alert, High → honeypot, blocking is done by hand)
function renderResponse(r) {
  const tiles = [['i-bell', 'red', 'Alerts', r.alerts, 'warnings raised', 'alerts',
      'Max 1 per IP per minute'],
    ['i-target', 'purple', 'To honeypot', r.honeypot, 'High-risk IPs', 'honeypot',
      'Burst: 3 High in 60 s · Slow: 5 High in 1 h'],
    ['i-file', 'cyan', 'Honeypot sessions', r.sessions, 'attacker connected', 'honeypot',
      'Recorded by Cowrie'],
    ['i-ban', 'amber', 'Blocked IPs', r.blocked, 'manual', 'ipmgr', 'Set in IP Manager']];
  $('mon-resp').innerHTML = tiles.map(([ic, tone, name, n, what, page, tip]) => `<button type="button" class="resp ${tone}" data-go="${page}" title="${tip}">
      <span class="kpi-ic"><svg class="ic"><use href="#${ic}"/></svg></span>
      <b data-n="${n}">0</b><span class="resp-name">${name}</span><span class="resp-sub">${what}</span></button>`).join('');
  $('mon-resp').querySelectorAll('[data-go]').forEach(b => b.onclick = () => goTo(b.dataset.go));
  $('mon-resp').querySelectorAll('b[data-n]').forEach(b => countUp(b, +b.dataset.n));
}

// stacked columns: one per time bucket, high on top of medium on top of low
function renderColumns(m, animate = true) {
  const box = $('mon-cols'), W = box.clientWidth || 600, H = Math.max(120, box.clientHeight), padL = 34, padB = 22, padT = 8;
  const n = m.labels.length, sums = m.labels.map((_, i) => m.series.low[i] + m.series.medium[i] + m.series.high[i]);
  const raw = Math.max(...sums), step = niceStep(raw / 3 || 1), top = Math.max(step, Math.ceil(raw / step) * step);
  const slot = (W - padL) / n, bw = Math.min(24, Math.max(3, slot * 0.62)), y = v => padT + (H - padT - padB) * (1 - v / top);
  let s = `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="Flows per time slot by risk level" class="${animate ? 'anim' : ''}">`;
  for (let v = 0; v <= top; v += step)   // gridlines + y ticks
    s += `<line x1="${padL}" x2="${W}" y1="${y(v)}" y2="${y(v)}" style="stroke:var(--border)" stroke-width="1"/>
      <text x="${padL - 6}" y="${y(v) + 3.5}" text-anchor="end" class="ax">${kfmt(v)}</text>`;
  const dateOnly = l => l.replace(/\s+\d{1,2}:\d{2}$/, '');   // "19 Nov 17:11" -> "19 Nov"
  const multiDay = m.labels.some(l => dateOnly(l) !== l);     // 7d buckets carry a time → show date only
  const labTxt = i => multiDay ? dateOnly(m.labels[i]) : m.labels[i];
  const labPx = Math.max(...m.labels.map((_, i) => labTxt(i).length), 1) * 7 + 18;   // width of the shown text + gap
  const auto = Math.ceil(n / Math.max(2, Math.floor((W - padL) / labPx)));   // minimum step so labels never overlap
  const STEP = {today: 4, '24h': 4, '7d': 4, '30d': 7, all: 7};   // 24h/today every 4h · 7d per day (6h buckets×4) · 30d/all per 7
  let every = Math.max(STEP[m.range] || auto, auto);   // chosen interval, widened only if the screen is too narrow to fit it
  const perDay = {'7d': 4}[m.range]; if (perDay) every = Math.ceil(every / perDay) * perDay;   // 7d: keep labels on whole-day boundaries (even on narrow screens)
  m.labels.forEach((lab, i) => {
    const x = padL + i * slot + (slot - bw) / 2;
    let base = 0, segs = '';
    const parts = [['low', m.series.low[i]], ['medium', m.series.medium[i]], ['high', m.series.high[i]]].filter(p => p[1]);
    parts.forEach(([k, v], j) => {   // 2px gap between stacked parts, rounded only on the very top
      const y0 = y(base) - (j ? 2 : 0), y1 = Math.min(y(base + v), y0 - 1), rr = j === parts.length - 1 ? Math.min(4, y0 - y1, bw / 2) : 0;
      segs += `<path d="M${x},${y0} V${y1 + rr} Q${x},${y1} ${x + rr},${y1} H${x + bw - rr} Q${x + bw},${y1} ${x + bw},${y1 + rr} V${y0} Z" style="fill:${COLORS[k]}"/>`;
      base += v;
    });
    s += `<g class="col" data-i="${i}"><line class="xh" x1="${x + bw / 2}" x2="${x + bw / 2}" y1="${padT}" y2="${H - padB}"/>
      <g class="bars" style="--i:${i}">${segs}</g><rect x="${padL + i * slot}" y="${padT}" width="${slot}" height="${H - padT - padB}" fill="transparent"/></g>`;
    if (i % every === 0) s += `<text x="${x + bw / 2}" y="${H - 6}" text-anchor="middle" class="ax">${esc(labTxt(i))}</text>`;
  });
  const active = sums.filter(v => v > 0);   // dashed line: mean over slots that have data, so idle/capture-off gaps (0) don't drag the baseline down
  const avg = active.length ? active.reduce((a, v) => a + v, 0) / active.length : 0;
  if (raw) {
    const unit = m.range === 'zoom' ? barTxt(m.bucket) : SLOT_TXT[m.range];
    const avgTxt = `avg ${avg < 10 ? avg.toFixed(1) : Math.round(avg)} / ${unit}`;
    const tw = avgTxt.length * 6 + 8, ty = y(avg) - 5;   // label at the LEFT end of the line (older/sparser side) so the tall recent bars on the right don't crowd it; chip ≈ 6px/char
    s += `<g class="avg"><title>Average flows per ${unit}, counting only ${unit}s that have data (empty gaps excluded)</title>
    <line x1="${padL}" x2="${W}" y1="${y(avg)}" y2="${y(avg)}"/>
    <rect class="avg-bg" x="${padL + 2}" y="${ty - 10}" width="${tw}" height="13" rx="3"/>
    <text x="${padL + 6}" y="${ty}" text-anchor="start">${avgTxt}</text></g>`;
  }
  const d = m.data_span || {}, day = t => new Date(t * 1000).toLocaleDateString('en-GB', {day: 'numeric', month: 'short'});
  box.innerHTML = s + '</svg>' + (raw ? '' : `<div class="chart-empty"><p>No flows in ${m.range === 'zoom' ? 'this period' : RANGE_TXT[m.range]}.<br>
    ${m.range === 'zoom' ? 'Press <b>Back</b> to zoom out.' : d.first ? `Your data runs from <b>${day(d.first)}</b> to <b>${day(d.last)}</b>. Choose <b>All time</b> to see saved history.` : 'No network flows have been recorded yet.'}</p></div>`);
  const barTop = i => m.tops && m.tops[i];
  box.querySelectorAll('.col').forEach(g => {
    const i = +g.dataset.i;
    tipOn(g, () => `<b>${esc(m.labels[i])}</b>${LEVELS.map(([k, l]) => `<div><i class="sw ${k}"></i>${l}<span>${fmt(m.series[k][i])}</span></div>`).join('')}
      <div class="tip-total">Total<span>${fmt(sums[i])}</span></div>${topLine(barTop(i))}${m.bucket > 1 && sums[i] ? '<div class="tip-hint">Click or drag to zoom</div>' : barTop(i) ? '<div class="tip-hint">Click to explain the top source</div>' : ''}`);
    if (m.bucket > 1 && sums[i]) { g.classList.add('zoomable'); g.onclick = () => zoomInto(m, i); }
    else if (barTop(i)) { g.classList.add("explainable"); g.onclick = () => { $("mon-tip").classList.remove("on"); openXai(barTop(i).src_ip); }; }   // finest level (1 s bars): open Explainable ML
  });
  if (m.range === 'zoom') {   // zoomed in: small chip at the chart's top-left - back one level, or ✕ to leave the zoom
    const day = t => new Date(t * 1000).toLocaleDateString('en-GB', {day: 'numeric', month: 'short'});
    const secs = m.start % 60 || m.end % 60;   // seconds only for windows shorter than a minute
    const hm = t => new Date(t * 1000).toLocaleTimeString('en-GB', {hour: '2-digit', minute: '2-digit', second: secs ? '2-digit' : undefined});
    const long = m.end - m.start >= 86400;   // a day or more: show the dates, else just the times (full date on hover)
    const span = long ? (day(m.start) === day(m.end - 1) ? day(m.start) : `${day(m.start)}–${day(m.end - 1)}`) : `${hm(m.start)}–${hm(m.end)}`;
    const full = `${day(m.start)}, ${hm(m.start)} – ${day(m.end)}, ${hm(m.end)} · ${barTxt(m.bucket)} bars`;
    $('mon-zoom-chip').innerHTML = `<div class="seg mz-chip">
      <button type="button" class="mz-back" title="Zoom out one level" aria-label="Zoom out one level">‹</button>
      <span class="on" title="${esc(full)}">${esc(span)}</span>
      <button type="button" class="mz-close" title="Back to the full period" aria-label="Back to the full period">✕</button></div>`;
    $('mon-zoom-chip').querySelector('.mz-back').onclick = () => { S.zoom.pop(); S.zoomKey = null; S.zoom.length ? loadZoom(true) : unzoom(); };
    $('mon-zoom-chip').querySelector('.mz-close').onclick = unzoom;
  } else $('mon-zoom-chip').innerHTML = '';
  S.chartGeo = {m, padL, slot, W, top: padT, bottom: H - padB};   // for drag-select zoom
  const need = (m.tops || []).filter(Boolean).map(t => t.src_ip).filter(ip => !(ip in S.ipOrg));
  if (need.length) loadOrgs(need);   // org names for the tooltips
}
// tooltip line: the worst source IP in one bar
const topLine = t => {
  if (!t) return '';
  const org = S.ipOrg[t.src_ip] ? ` (${esc(orgCut(orgShort(S.ipOrg[t.src_ip]), 22))})` : '';
  const n = t.high ? `<em class="h">${fmt(t.high)} High</em>` : t.medium ? `<em class="m">${fmt(t.medium)} Medium</em>` : `${fmt(t.flows)} flows`;
  return `<p class="tip-top">Top source<br><b>${esc(t.src_ip)}</b>${org} · ${n}</p>`;
};
// Mouse on the chart: drag across bars to zoom into that span
(function chartMouseZoom() {
  const box = $('mon-cols'), MIN_SPAN = 10;
  const timeAt = x => { const g = S.chartGeo; return g.m.start + Math.max(0, x - g.padL) / g.slot * g.m.bucket; };
  const localX = e => e.clientX - box.getBoundingClientRect().left;
  const push = (start, end) => {
    const m = S.chartGeo.m;
    [start, end] = snapWin(Math.max(m.start, start), Math.min(m.end, end));
    if (end - start < MIN_SPAN || (start <= m.start && end >= m.end)) return;
    $('mon-tip').classList.remove('on'); S.zoom.push({start, end}); loadZoom(true);
  };
  let drag = null;
  box.addEventListener('mousedown', e => {
    if (e.button !== 0 || !S.chartGeo || e.target.closest('.mz-chip')) return;
    drag = {x0: localX(e), moved: false}; e.preventDefault();
  });
  window.addEventListener('mousemove', e => {
    if (!drag) return;
    const g = S.chartGeo, x = Math.min(g.W, Math.max(g.padL, localX(e)));
    if (!drag.moved && Math.abs(x - drag.x0) < 6) return;
    drag.moved = true; drag.x1 = x;
    let el = box.querySelector('.mz-brush');
    if (!el) { el = document.createElement('div'); el.className = 'mz-brush'; box.append(el); }
    Object.assign(el.style, {left: Math.min(drag.x0, x) + 'px', width: Math.abs(x - drag.x0) + 'px', top: g.top + 'px', height: (g.bottom - g.top) + 'px'});
  });
  window.addEventListener('mouseup', () => {
    if (!drag) return;
    const d = drag; drag = null;
    box.querySelector('.mz-brush')?.remove();
    if (!d.moved) return;   // a plain click: the bar's own click (zoom into one bar / explain) handles it
    S.chartBrushed = true; setTimeout(() => { S.chartBrushed = false; }, 0);
    const b = S.chartGeo.m.bucket, m = S.chartGeo.m;   // snap outwards to whole bars
    const t0 = timeAt(Math.min(d.x0, d.x1)), t1 = timeAt(Math.max(d.x0, d.x1));
    push(m.start + Math.floor((t0 - m.start) / b) * b, m.start + Math.ceil((t1 - m.start) / b) * b);
  });
  box.addEventListener('click', e => { if (S.chartBrushed) e.stopPropagation(); }, true);   // no bar click after a drag
})();
function unzoom() { S.zoom = []; S.zoomKey = null; S.zoomData = null; if (S.mon) { renderColsLegend(S.mon.flows_by_risk); renderColumns(S.mon, true); } }

// legend above the chart: totals for what the chart shows (whole period, or the zoomed window)
function renderColsLegend(f) {
  $('mon-cols-legend').innerHTML = LEVELS.map(([k, l]) => `<span><i class="sw ${k}"></i>${l} <b>${fmt(f[k])}</b></span>`).join('');
}
const seriesTotals = d => Object.fromEntries(LEVELS.map(([k]) => [k, d.series[k].reduce((a, v) => a + v, 0)]));

// ── Drill-down: click a bar to zoom into that period (finer bars each time), Back to zoom out ──
S.zoom = [];   // stack of {start, end}; empty = the normal range view
const barTxt = b => b >= 86400 ? 'day' : b >= 3600 ? (b / 3600) + ' h' : b >= 60 ? (b / 60) + ' min' : b + ' s';
// zoom windows start/end on round clock times (e.g. 01:30–02:00, not 01:36:24–02:06:24)
function snapWin(start, end) {
  const u = [3600, 900, 300, 60, 10, 1].find(v => v <= (end - start) / 6) || 1;   // local offset (+8 h) is whole hours
  return [Math.floor(start / u) * u, Math.ceil(end / u) * u];
}
function zoomInto(m, i) {
  const [start, end] = snapWin(m.start + i * m.bucket, Math.min(m.end, m.start + (i + 1) * m.bucket));
  $('mon-tip').classList.remove('on');
  S.zoom.push({start, end}); loadZoom(true);
}
async function loadZoom(animate) {
  const z = S.zoom[S.zoom.length - 1]; if (!z) return;
  const d = await api(`/api/flow-buckets?start=${z.start}&end=${z.end}`).catch(() => null);
  if (!d || z !== S.zoom[S.zoom.length - 1]) return;
  const key = JSON.stringify(d); if (!animate && key === S.zoomKey) return;
  S.zoomKey = key; S.zoomData = d;
  renderColumns(d, animate); renderColsLegend(seriesTotals(d));
}
const niceStep = v => { const p = 10 ** Math.floor(Math.log10(v)), f = v / p; return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p; };

// Web Attack is found by the HTTP detector, not the flow ML model, so fold its findings into the
// attack-type overview — otherwise "types seen" wrongly ignores detected SQLi / XSS / etc.
function mergeHttpTypes(types, m) {   // only findings inside the selected period (m.start .. m.end)
  const webN = (S.httpFindings || []).filter(f => !m || (f.ts >= m.start && f.ts < m.end)).length;
  if (!webN) return types;
  const out = types.filter(t => t.type !== 'Web Attack');
  const ml = types.find(t => t.type === 'Web Attack');
  out.push({type: 'Web Attack', n: (ml ? ml.n : 0) + webN});
  return out.sort((a, b) => b.n - a.n);
}

// donut: attack types (top 3 + Other); slices sweep in, hovering one shows its name and share in the middle
function renderTypes(types) {
  const rows = types.slice(0, 3).map((t, i) => ({name: t.type, n: t.n, col: CAT[i]}));
  const rest = types.slice(3).reduce((a, t) => a + t.n, 0);
  if (rest) rows.push({name: 'Other', n: rest, col: 'var(--txt3)'});
  const total = rows.reduce((a, r) => a + r.n, 0), C = 80, R = 58, circ = 2 * Math.PI * R, gap = rows.length > 1 ? 3 : 0;
  let start = 0, s = `<svg viewBox="0 0 160 160" role="img" aria-label="Predicted attack types">
    <circle cx="${C}" cy="${C}" r="${R}" fill="none" style="stroke:var(--track)" stroke-width="16"/>`;
  rows.forEach((row, i) => {
    const len = row.n / total * circ, dash = Math.max(0.5, len - gap);
    s += `<circle class="arc" data-i="${i}" cx="${C}" cy="${C}" r="${R}" fill="none" stroke-width="16"
      style="stroke:${row.col};--len:${dash};--circ:${circ};--d:${i * 120}ms" stroke-dasharray="${dash} ${circ}" stroke-dashoffset="${-start}"
      transform="rotate(-90 ${C} ${C})"/>`;
    start += len;
  });
  const centre = (big, small) => `<text x="${C}" y="${C + 4}" text-anchor="middle" class="donut-n">${big}</text>
    <text x="${C}" y="${C + 20}" text-anchor="middle" class="ax">${small}</text>`;
  const known = (S.mon.known_types || []).length;   // types the attack-type model can name
  const mid = () => centre(known ? `${types.length}<tspan class="donut-of">/${known}</tspan>` : fmt(types.length), 'types seen');   // the total is already a KPI card
  $('mon-donut').innerHTML = s + `<g id="mon-donut-mid">${mid()}</g></svg>`;
  $('mon-donut-legend').innerHTML = rows.map((row, i) => `<div class="dl-row" data-i="${i}"><i class="sw" style="background:${row.col}"></i><span class="dl-name">${esc(row.name)}</span>
    <b>${fmt(row.n)}</b><span class="dl-pct">${row.n / total < 0.01 ? '<1' : Math.round(row.n / total * 100)}%</span></div>`).join('') || '<div class="empty">No attacks classified in this period</div>';
  const focus = i => {   // highlight one slice (from the chart or its legend row), or none
    $('mon-donut').classList.toggle('focus', i != null);
    $('mon-donut').querySelectorAll('.arc').forEach(a => a.classList.toggle('hl', +a.dataset.i === i));
    $('mon-donut-legend').querySelectorAll('.dl-row').forEach(r => r.classList.toggle('hl', +r.dataset.i === i));
    $('mon-donut-mid').innerHTML = i == null ? mid()
      : centre(`${(rows[i].n / total * 100).toFixed(rows[i].n / total < 0.1 ? 1 : 0)}%`, esc(rows[i].name));
  };
  document.querySelectorAll('#mon-donut .arc, #mon-donut-legend .dl-row').forEach(el => {
    el.addEventListener('mouseenter', () => focus(+el.dataset.i));
    el.addEventListener('mouseleave', () => focus(null));
  });
}

// Port totals use one colour; the tooltip retains the risk breakdown.
function renderPorts(ports) {
  ports = ports.slice(0, 3);
  const max = Math.max(1, ...ports.map(p => p.count));
  ports.forEach(p => { p.low = p.count - p.high - p.medium; });
  $('mon-ports').innerHTML = ports.map((p, i) => `<div class="hbar click" data-i="${i}" data-port="${esc(p.port)}" style="--i:${i}">
      <div class="hbar-top"><span class="hbar-name">${esc(p.port)}${p.port_name !== 'Unknown' ? ` <span class="hbar-sub">${esc(p.port_name)}</span>` : ''}</span><span class="hbar-n">${fmt(p.count)}</span></div>
      <div class="mon-port-rail"><div class="hbar-track" style="width:${p.count / max * 100}%"><i style="flex:1;background:var(--cyan)"></i></div></div>
    </div>`).join('') || '<div class="empty">No network flows in this period</div>';
  $('mon-ports').querySelectorAll('.hbar').forEach(el => {
    const p = ports[+el.dataset.i];
    tipOn(el, () => `<b>Port ${esc(p.port)}${p.port_name !== 'Unknown' ? ' · ' + esc(p.port_name) : ''}</b>${LEVELS.map(([k, l]) =>
      `<div><i class="sw ${k}"></i>${l}<span>${fmt(p[k])}</span></div>`).join('')}<div class="tip-total">Total<span>${fmt(p.count)}</span></div>`);
  });
}

// tooltip that follows the mouse over a chart mark
function tipOn(el, html) {
  const tip = $('mon-tip');
  el.addEventListener('mouseenter', () => { tip.innerHTML = html(); tip.classList.add('on'); el.classList.add('hl'); });
  el.addEventListener('mousemove', e => {
    const w = tip.offsetWidth, h = tip.offsetHeight, x = e.clientX + 14 + w > innerWidth ? e.clientX - w - 14 : e.clientX + 14;
    tip.style.left = x + 'px'; tip.style.top = Math.max(8, e.clientY - h - 10) + 'px';
  });
  el.addEventListener('mouseleave', () => { tip.classList.remove('on'); el.classList.remove('hl'); });
}
new ResizeObserver(() => { if (S.mon && S.page === 'monitor') renderColumns(S.zoom.length && S.zoomData ? S.zoomData : S.mon, false); }).observe($('mon-cols'));

loaders.monitor = async (bg) => {
  if (!bg || S.slowTick % 3 === 1) loadMap();   // the attack map on this page (review/attack_map/page.js)
  const firstLoad = !S.monRange;
  if (!S.monRange) { const r = store.get('monRange', null); S.monRange = RANGE_TXT[r] ? r : null; }   // ignores an old "custom"
  let m = await api('/api/monitor-summary?range=' + (S.monRange || '24h'));
  if (!S.monRange) {   // first visit: widen the range until there is something to show
    for (const r of ['7d', '30d', 'all']) {
      if (m.flows_by_risk.low + m.flows_by_risk.medium + m.flows_by_risk.high) break;
      m = await api('/api/monitor-summary?range=' + r);
    }
    S.monRange = m.range;
  }
  // A remembered recent period may exclude every restored/archived flow.
  // Widen only on initial load; subsequent user selections remain explicit.
  if (firstLoad && m.data_span && m.data_span.last != null && m.data_span.last < m.start) {
    m = await api('/api/monitor-summary?range=all');
    S.monRange = m.range;
  }
  S.mon = m;
  renderMonitor();
};

// ─── Live log: the map card can switch to a terminal-style log of what the system sees and does ───
// Flows (all levels), alerts, honeypot redirects and Cowrie logins / commands, oldest at the top, newest at the bottom.
S.monView = store.get('monView', 'map');
function setMonView(v) {
  S.monView = v; store.set('monView', v);
  document.querySelectorAll('#mon-view button').forEach(b => b.classList.toggle('on', b.dataset.v === v));
  $('mon-log').hidden = v !== 'log';
  $('attack-map').hidden = v === 'log';
  document.querySelector('.mon-map-card').classList.toggle('show-log', v === 'log');
  const head = document.querySelector('.mon-map-card .card-header');
  head.querySelector('.card-title').textContent = v === 'log' ? 'Live log' : 'Source IP locations';
  head.querySelector('.card-sub').textContent = v === 'log' ? 'Flows, alerts, honeypot actions and Cowrie events · newest at the bottom' : 'Select a dot to inspect an IP · scroll to zoom';
  if (v === 'log') { S.logStick = true; renderLiveLog(true); }
}
document.querySelectorAll('#mon-view button').forEach(b => b.onclick = () => setMonView(b.dataset.v));
$('mon-log').addEventListener('scroll', e => { const el = e.currentTarget; S.logStick = el.scrollTop + el.clientHeight >= el.scrollHeight - 8; });

const logTime = t => {
  const d = new Date(typeof t === 'number' ? t * 1000 : t);
  if (isNaN(d)) return '';
  const timeZone = 'Asia/Kuala_Lumpur';
  const date = d.toLocaleDateString('en-GB', {timeZone, day: '2-digit', month: 'short'});
  const time = d.toLocaleTimeString('en-GB', {timeZone, hour: '2-digit', minute: '2-digit', second: '2-digit', fractionalSecondDigits: 3, hour12: false});
  return date + ' ' + time;
};
// Organisation (ISP) beside each IP, e.g. "Google LLC", so known services can be skipped without a manual lookup.
// /api/ip-orgs answers from saved ip-api.com results and looks up the rest in the background (next poll).
S.ipOrg = S.ipOrg || {};
async function loadOrgs(ips) {
  const missing = [...new Set(ips)].filter(ip => ip && !(ip in S.ipOrg)).slice(0, 200);
  if (!missing.length) return;
  Object.assign(S.ipOrg, await api('/api/ip-orgs?ips=' + encodeURIComponent(missing.join(','))).catch(() => ({})));
}
// Short name for the log ("DiGi Telecommunications Sdn Bhd., Digi Internet Exchange" → "DiGi Telecommunications"); full name on hover
const orgShort = o => o.split(',')[0].replace(/\s+(sdn\.?\s*bhd\.?|berhad|bhd\.?|pte\.?\s*ltd\.?|co\.?\s*ltd\.?|limited|ltd\.?|corporation|corp\.?)\s*$/i, '').trim() || o;
const orgCut = (o, n = 26) => o.length > n ? o.slice(0, n - 1).trimEnd() + '…' : o;
const orgTag = (ip, n) => S.ipOrg[ip] ? `<span class="ip-org" title="${esc(S.ipOrg[ip])}">${esc(orgCut(orgShort(S.ipOrg[ip]), n))}</span>` : '';
async function renderLiveLog(fetchHoneypot) {
  if (S.monView !== 'log') return;
  if (fetchHoneypot || !S.logHp || S.slowTick % 3 === 1) S.logHp = await api('/api/honeypot').catch(() => S.logHp || []);
  const rows = [];
  // PortScan probes are grouped into scan sessions by the backend (120 s gap-split, full-period counts;
  // separate scans stay separate). We show one summary line per session and suppress the per-probe lines
  // it covers — the individual flows remain in the flows table / Explainable AI / Reports.
  const scans = (S.mon && S.mon.scans) || [];
  const inScan = f => scans.some(s => s.src_ip === f.src_ip && f.ts >= s.first_ts - 1 && f.ts <= s.last_ts + 1);
  // A connection with a High HTTP Web Attack finding is shown as that finding (High), not twice: the HTTP
  // detector sees the payload the flow-based ML cannot, so its verdict is the one that counts here.
  const httpFlowIds = new Set((S.httpFindings || []).map(f => f.flow_id).filter(id => id != null));
  (S.traffic || []).forEach(f => {
    if (f.risk_level === 'medium' && f.attack_type === 'PortScan' && inScan(f)) return;   // part of a scan session
    if (httpFlowIds.has(f.id)) return;   // covered by its High HTTP Web Attack finding row (no duplicate Low line)
    const label = {high: 'High-risk flow', medium: 'Medium-risk flow', low: 'Low-risk flow'}[f.risk_level] || 'Flow';
    rows.push({t: f.ts, label, cls: 'flow-' + f.risk_level, ip: f.src_ip, text: ` → :${f.dst_port}${f.port_name && f.port_name !== 'Unknown' ? ' ' + f.port_name : ''}`
      + `${f.attack_type ? ' · ' + f.attack_type : ''} · ${Math.round((f.confidence || 0) * 100)}%`});
  });
  scans.forEach(s => rows.push({t: s.last_ts, label: 'Port scan', cls: 'flow-medium', ip: s.src_ip,
    text: ` · ${plural(s.probes, 'probe')} across ${plural(s.ports, 'port')}${s.seconds ? ' in ' + Math.round(s.seconds) + 's' : ''}`}));
  (S.alerts || []).forEach(a => {
    const why = (a.message.match(/\(([^)]*)\)\s*$/) || [])[1];
    rows.push(/redirected to honeypot/i.test(a.message)
      ? {t: a.ts, after: 1, label: 'Sent to honeypot', cls: 'action', ip: a.src_ip, text: why ? ' · ' + why : ''}
      : {t: a.ts, after: 1, label: 'Monitoring', cls: 'alert', ip: a.src_ip, text: a.attack_type ? ' · ' + a.attack_type : ''});
  });
  (S.httpFindings || []).forEach(f => {
    const sev = (f.severity || 'high'), subtype = f.subtype || 'Web Attack';
    rows.push({t: f.ts, label: `HTTP ${subtype}`, cls: 'flow-high', ip: f.src_ip,
      text: ` → :${f.dst_port} · ${f.method} ${f.endpoint} · ${sev.charAt(0).toUpperCase() + sev.slice(1)} severity`});
  });
  (S.logHp || []).forEach(sess => {
    rows.push({t: Date.parse(sess.started) / 1000, label: 'Connected to honeypot', cls: 'connection', ip: sess.src_ip, text: ''});
    sess.credentials_tried.forEach(c => rows.push({t: Date.parse(c.timestamp) / 1000, label: c.success ? 'Login accepted' : 'Login failed',
      cls: c.success ? 'accepted' : 'failed', ip: sess.src_ip, text: ` · ${c.username}/••••••`}));   // password masked, as on the Honeypot page
    sess.commands.forEach(c => rows.push({t: Date.parse(c.timestamp || c.time) / 1000, label: '$ ' + c.cmd, cls: 'command', ip: sess.src_ip, text: ''}));
  });
  const list = rows.filter(r => r.t).sort((a, b) => a.t - b.t || (a.after || 0) - (b.after || 0)).slice(-200);   // newest 200 lines; an alert after its flow
  await loadOrgs(list.map(r => r.ip));
  if (S.monView !== 'log') return;
  const box = $('mon-log');
  box.innerHTML = list.map(r => `<div class="hp-record ml-rec ${r.cls}"><time>${esc(logTime(r.t))}</time>`
      + `<div class="hp-record-content"><span class="hp-record-label">${esc(r.label)}</span><span class="hp-record-detail">${esc(r.ip || '')}${orgTag(r.ip)}${esc(r.text)}</span></div></div>`).join('')
    || '<div class="hp-record"><time></time><div class="hp-record-content">Waiting for traffic…</div></div>';
  if (S.logStick !== false) box.scrollTop = box.scrollHeight;   // follow the newest line unless you scrolled up
}
async function loadHttpFindings() {   // HTTP-inspector findings for the live log + "fold Web Attacks into types"
  const r = await api('/api/http-findings').catch(() => null);
  S.httpFindings = (r && r.rows) || S.httpFindings || [];
}
const monLoader = loaders.monitor;
loaders.monitor = async (bg) => { await monLoader(bg); await loadHttpFindings();
  if (S.mon) renderTypes(mergeHttpTypes(S.mon.attack_types || [], S.mon));   // fold HTTP Web Attacks in once findings are loaded
  renderLiveLog(!bg); };   // refreshed with the page
setMonView(S.monView);
