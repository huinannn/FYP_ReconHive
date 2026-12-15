// Explainable AI page - fills page.html with data from routes.py (shared helpers are in src/shared/shared.js)
// ─── XAI ───────────────────────────────────────────────────────
// Explains ONE flow at a time: how much each feature pushed the forest toward the level it chose.
const XAI_UP = {low: 'Low', medium: 'Medium', high: 'High'};
function openXai(ip, flowId = null) { S.xaiIp = ip; S.xaiFlow = flowId; goTo('xai'); }
function renderXaiSelect() {
  const sel = $('xai-ip'), ips = [...new Set([...S.ipTable.map(r => r.src_ip), ...(S.xaiSavedIps || [])])];
  if (S.xaiIp && !ips.includes(S.xaiIp)) ips.unshift(S.xaiIp);
  if (!S.xaiIp && ips.length) S.xaiIp = ips[0];
  const key = ips.join(',');
  if (sel.dataset.key !== key) {   // worst level first in each label, the same level the page explains by default
    sel.innerHTML = ips.map(ip => { const r = S.ipTable.find(x => x.src_ip === ip);
      const lvl = (r && r.risk_level) || (S.xaiSavedRisk || {})[ip];   // recent ip-table level, else the IP's all-time worst
      return `<option value="${esc(ip)}">${esc(ip)}${lvl ? ' · ' + XAI_UP[lvl] : ''}</option>`; }).join('');
    sel.dataset.key = key;
  }
  sel.value = S.xaiIp || '';
}
$('xai-ip').onchange = e => { S.xaiIp = e.target.value; S.xaiFlow = null; loadXai(); };
// "+N more" next to the ports: show the whole list
$('xai-chips').addEventListener('click', e => {
  const b = e.target.closest('.xai-more'); if (!b) return;
  const span = b.previousElementSibling;   // the hidden "rest of the ports" list — show all / collapse back
  span.hidden = !span.hidden;
  b.textContent = span.hidden ? `+${b.dataset.more} more` : 'Show less';
});
$('xai-all').onclick = () => { S.xaiAll = !S.xaiAll; loadXai(); };
$('xai-flows').addEventListener('click', e => { const r = e.target.closest('[data-id]'); if (r) { S.xaiFlow = +r.dataset.id; loadXai(); } });

const xaiNum = v => typeof v !== 'number' ? esc(v) : v.toLocaleString('en-US', {
  minimumFractionDigits: Number.isInteger(v) ? 0 : 2, maximumFractionDigits: 2,
});
const xaiWhen = ts => new Date(ts * 1000).toLocaleString('en-GB', {day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit'});

async function loadXai() {
  bindFlowPcap($('xai-pcap'), null);
  const ip = S.xaiIp; if (!ip) return;
  const token = S.xaiRequest = (S.xaiRequest || 0) + 1;
  const needTable = ip !== S.xaiLoadedIp;   // IP changed (or first open) → load the full flow list too
  // IP change / first open: ONE request with the full flow list, so the explanation AND the table appear together.
  // Clicking a flow of the same IP: a light explain-only request (the table doesn't change).
  if (needTable) { $('xai-chart').innerHTML = '<div class="empty">Loading…</div>'; $('xai-reasons').innerHTML = ''; $('xai-flows-sub').textContent = 'Loading…'; $('xai-flows').innerHTML = '<div class="empty">Loading flows…</div>'; }
  let d;
  try { d = await api('/api/analysis/' + encodeURIComponent(ip) + (needTable ? (S.xaiFlow ? '?flow=' + S.xaiFlow : '') : '?explain=1' + (S.xaiFlow ? '&flow=' + S.xaiFlow : ''))); }
  catch (e) { if (token !== S.xaiRequest) return; $('xai-chart').innerHTML = `<div class="empty">No network flows from ${esc(ip)}</div>`; if (needTable) $('xai-flows').innerHTML = ''; return; }
  if (ip !== S.xaiIp || token !== S.xaiRequest) return;
  const f = d.flow, lvl = f.risk_level, w = d.why;
  bindFlowPcap($('xai-pcap'), f.id);
  S.xaiFlow = f.id;

  // IP summary — only when the summary is present (phase 1, no specific flow); stays put while clicking flows
  if (d.worst !== undefined) $('xai-chips').innerHTML = [badge(d.worst), `${plural(d.flow_count, 'flow')}`, `<span title="${esc(d.ports.join(', '))}">port${d.ports.length > 1 ? 's' : ''} ${esc(d.ports.slice(0, 4).join(', '))}</span>`
      + (d.ports.length > 4 ? `<span class="xai-more-ports" hidden>, ${esc(d.ports.slice(4).join(', '))}</span><button type="button" class="xai-more" data-more="${d.ports.length - 4}">+${d.ports.length - 4} more</button>` : ''),
    d.attack_type, d.redirected ? '<span class="in-hp">in honeypot</span>' : ''].filter(Boolean).map(c => `<span>${c}</span>`).join('');

  // the flow being explained
  $('xai-title').textContent = `Why was this connection rated ${XAI_UP[lvl]}?`;
  const p = f.probabilities;
  // one line under the question: when · port · attack type · how sure (no separate tiles: no repeats)
  $('xai-sub').textContent = xaiWhen(f.ts);
  // the "vote" story lives in the How it works hint
  // plain-words version of the tree-path-contribution method
  const trees = (S.system || {}).n_estimators;   // the deployed model's real tree count (100 now)
  $('xai-how-text').textContent = `The Random Forest uses ${trees ? trees + ' ' : ''}decision trees to predict Low, Medium or High risk. `
    + (w ? `The ${XAI_UP[lvl]} risk probability starts at ${pct(w.start[lvl], 0)}. ` : '')
    + `Each feature increases or decreases this probability, resulting in a final prediction of ${pct(p[lvl], 0)} ${XAI_UP[lvl]} risk.`;
  $('xai-eff').textContent = `Effect on ${XAI_UP[lvl]}`;
  $('xai-sw-for').style.background = COLORS[lvl];

  // 1. the answer in one sentence
  const port = `${f.port_name !== 'Unknown' ? f.port_name + ', ' : ''}port ${f.dst_port}`;
  $('xai-verdict').innerHTML = `This connection is ${badge(lvl)} risk (<b title="${pct(p[lvl], 0)} of the model's ${trees || ''} trees voted ${XAI_UP[lvl]}">${pct(p[lvl], 0)} confidence</b>). `
    + (lvl === 'low' ? `It looks like <b>normal traffic</b> on ${esc(port)}.`
      : f.attack_type ? `It is most likely a <b>${esc(f.attack_type)}</b> attack on <b>${esc(port)}</b>.` : `Target: <b>${esc(port)}</b>.`);

  if (!w) {
    $('xai-reasons').innerHTML = '<div class="empty">No saved features for this flow</div>';
    $('xai-chart').innerHTML = ''; $('xai-all').hidden = true;
  } else {
    const ranked = [...w.features].sort((a, b) => Math.abs(b[lvl]) - Math.abs(a[lvl]));
    // 2. main reasons: the 7 values that pushed hardest toward this level, in plain words
    const pushers = ranked.filter(x => x[lvl] > 0).slice(0, 7);
    $('xai-reasons').innerHTML = (pushers.length ? pushers : ranked.slice(0, 7)).map(x => {
      const [nice] = FEATURE_LABELS[x.name] || [x.name], up = x[lvl] >= 0;
      return `<div class="xai-reason">
        <span class="xai-r-ic ${up ? 'up' : 'down'}" style="${up ? `color:${COLORS[lvl]}` : ''}">${up ? '▲' : '▼'}</span>
        <span class="xai-r-txt"><b>${esc(nice)}</b>: ${esc(featVal(x.name, x.value))}<small>${esc(x.name)}</small></span>
        <span class="xai-r-eff" style="${up ? `color:${COLORS[lvl]}` : ''}">${xaiPts(x[lvl])} ${up ? 'toward' : 'away from'} ${XAI_UP[lvl]}</span></div>`;
    }).join('');
    // 3. every feature (technical chart), only when asked for
    $('xai-all').hidden = false;
    $('xai-all').textContent = S.xaiAll ? 'Hide the full list' : `See all ${ranked.length} features`;
    $('xai-detail').hidden = !S.xaiAll;
    $('xai-reasons').hidden = !!S.xaiAll;   // the full list includes the main reasons
    $('xai-sec-title').textContent = S.xaiAll ? 'Every feature the model looked at' : 'Main reasons';
    $('page-xai').classList.toggle('xai-showall', !!S.xaiAll);
    const max = Math.max(...ranked.map(x => Math.abs(x[lvl]))) || 1, half = ranked.some(x => x[lvl] < 0) ? 50 : 100;
    $('xai-legend').hidden = half === 100;   // above the bars, only when some point "against"
    $('xai-chart').classList.toggle('one-side', half === 100);
    $('xai-chart').innerHTML = ranked.map((x, i) => { const v = x[lvl], wpc = Math.abs(v) / max * half;
      return `<div class="xai-b" style="--i:${i}" title="${esc(x.name)} = ${xaiNum(x.value)}&#10;Low ${xaiPts(x.low)} · Medium ${xaiPts(x.medium)} · High ${xaiPts(x.high)}">
        <span class="xai-name">${esc((FEATURE_LABELS[x.name] || [x.name])[0])}</span><em class="xai-v">${esc(featVal(x.name, x.value))}</em>
        <span class="xai-track"><i class="${v >= 0 ? 'for' : 'against'}" style="${v >= 0 ? `left:${100 - half}%` : 'right:50%'};width:${wpc}%;${v >= 0 ? `background:${COLORS[lvl]}` : ''}"></i></span>
        <b class="${v >= 0 ? '' : 'neg'}">${xaiPts(v)}</b></div>`; }).join('');
  }

  // full flow list — rendered from the SAME request as the explanation (IP change only) so both sides appear together
  if (needTable && d.flows) {
    const flows = [...d.flows].sort((a, b) => (b.ts || 0) - (a.ts || 0));   // newest first
    $('xai-flows-sub').textContent = `${plural(d.flows.length, 'saved flow')} · click one to explain it`;
    $('xai-flows').innerHTML = flows.map(r => `<button type="button" class="xai-flow${r.id === f.id ? ' on' : ''}" data-id="${r.id}"
        data-g="${esc(['risk:' + XAI_UP[r.risk_level], `port:${r.dst_port}${r.port_name !== 'Unknown' ? ' ' + r.port_name : ''}`, 'type:' + (r.attack_type || 'Unclassified')].join('|'))}">
        <span class="xai-ft">${esc(xaiWhen(r.ts))}</span>
        <span class="xai-fp">${esc(r.dst_port)} <em>${esc(r.port_name !== 'Unknown' ? r.port_name : '')}</em></span>
        <span class="xai-fc">${r.confidence == null ? '–' : pct(r.confidence, 0)}</span><span>${badge(r.risk_level)}</span>
        <span>${esc(r.attack_type || 'Unclassified')}</span><span class="xai-fc">${r.attack_type && r.attack_confidence != null ? pct(r.attack_confidence, 0) : '–'}</span></button>`).join('');
    paginate('xai-flows', Math.max(1, d.flows.length));   // search + Filter covers every retained flow; the list scrolls
    S.xaiLoadedIp = ip;
  }
  // highlight the explained flow and bring it into view (works for both a full load and a same-IP click)
  const flowList = $('xai-flows');
  flowList.querySelectorAll('.xai-flow.on').forEach(el => el.classList.remove('on'));
  const onRow = flowList.querySelector(`.xai-flow[data-id="${f.id}"]`);
  if (onRow) { onRow.classList.add('on'); requestAnimationFrame(() => onRow.scrollIntoView({block: 'nearest'})); }
}
const xaiPts = v => `${v >= 0 ? '+' : '−'}${Math.abs(v * 100).toFixed(1)}%`;   // percentage points of the vote for that level

// Search + Filter above the flows list (Risk, Port, Attack type).
tableTools('xai-flows', null, 'Search date, port, attack type…', '', [['risk', 'Risk'], ['port', 'Port'], ['type', 'Attack type']]);
$('xai-how').onclick = () => togglePop($('xai-how-wrap'));   // click to open / close; outside click or Esc closes it
$('xai-flows').closest('.xai-flows-card').querySelector('.card-header').after(TT['xai-flows'].bar);

loaders.xai = async (bg) => {
  if (bg) return;   // the explanation only changes when you pick another IP or flow
  const [ips, saved] = await Promise.all([api('/api/ip-table'), api('/api/flow-history/options')]);
  S.ipTable = ips; S.xaiSavedIps = saved.source_ips; S.xaiSavedRisk = saved.source_ip_risk || {};
  renderXaiSelect();
  loadXai();
};
