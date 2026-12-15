// MITRE ATT&CK page - fills page.html with data from routes.py (shared helpers are in src/shared/shared.js)
// ─── MITRE ATT&CK ──────────────────────────────────────────────
let mtMatrixData = null;
let mtMatrixView = store.get('mtMatrixView', 'all') === 'observed' ? 'observed' : 'all';   // All covered / Observed only
// Filter button = which tactics (columns) to show; tick any number
const MT_GROUPS = [['tactic', 'Tactic']];
let mtF = {tactic: []};
const mtVal = (k, t, c) => c.tactic;
const mtKeep = (t, c) => (mtMatrixView === 'all' || t.events > 0) && MT_GROUPS.every(([k]) => !mtF[k].length || mtF[k].includes(mtVal(k, t, c)));

function updateMitreScroll() {
  const wrap = $('mt-matrix-wrap');
  const maximum = Math.max(0, wrap.scrollWidth - wrap.clientWidth);
  $('mt-scroll-controls').hidden = maximum <= 1;
  $('mt-scroll-hint').hidden = maximum <= 1;
  $('mt-scroll-left').disabled = wrap.scrollLeft <= 1;
  $('mt-scroll-right').disabled = wrap.scrollLeft >= maximum - 1;
}

function renderMitreFilter() {
  const all = mtMatrixData ? mtMatrixData.columns.flatMap(c => c.techniques.filter(t => mtMatrixView === 'all' || t.events > 0).map(t => [t, c])) : [];
  $('mt-flt-menu').innerHTML = MT_GROUPS.map(([k, title]) => {
    const n = {}; all.forEach(([t, c]) => { const v = mtVal(k, t, c); n[v] = (n[v] || 0) + 1; });
    const vals = k === 'tactic' ? mtMatrixData.columns.map(c => c.tactic) : Object.keys(n).sort();
    return `<div class="pop-h">${title}</div>` + vals.map(v => `<button type="button" class="pop-opt gopt ${mtF[k].includes(v) ? 'on' : ''}" role="menuitemcheckbox"
      aria-checked="${mtF[k].includes(v)}" data-k="${k}" data-v="${esc(v)}"><span class="box"><svg class="ic"><use href="#i-check"/></svg></span>${esc(v)}<span class="cnt">${n[v] || 0}</span></button>`).join('');
  }).join('');
  const ticks = MT_GROUPS.flatMap(([k]) => mtF[k].map(v => [k, v]));
  $('mt-flt').querySelector('.flt-n').hidden = $('mt-flt-chips').hidden = !ticks.length;
  $('mt-flt').querySelector('.flt-n').textContent = ticks.length;
  // no chip per tactic (the matrix itself shows which ones): the number on Filter + one "Clear"
  $('mt-flt-chips').innerHTML = ticks.length ? '<button type="button" class="link" data-k="*">Clear</button>' : '';
}
function mtFlip(k, v) { mtF[k] = mtF[k].includes(v) ? mtF[k].filter(x => x !== v) : [...mtF[k], v]; }
$('mt-flt').querySelector('.flt-btn').onclick = () => togglePop($('mt-flt'));
$('mt-flt-menu').onclick = e => {
  e.stopPropagation();   // stays open: tick several
  const o = e.target.closest('.pop-opt'); if (!o) return;
  mtFlip(o.dataset.k, o.dataset.v); $('mt-matrix-wrap').scrollLeft = 0; renderMitreMatrix();
};
$('mt-flt-chips').onclick = e => {
  const b = e.target.closest('[data-k]'); if (!b) return;
  if (b.dataset.k === '*') mtF = {tactic: []}; else mtFlip(b.dataset.k, b.dataset.v);
  renderMitreMatrix();
};

function setMitreView(view) {
  mtMatrixView = view; store.set('mtMatrixView', view);
  $('mt-matrix-wrap').scrollLeft = 0; $('mt-matrix-wrap').scrollTop = 0;
  renderMitreMatrix();
}
$('mt-view-all').onclick = () => setMitreView('all');
$('mt-view-observed').onclick = () => setMitreView('observed');

function renderMitreMatrix() {
  for (const view of ['all', 'observed']) {
    $(`mt-view-${view}`).classList.toggle('active', mtMatrixView === view);
    $(`mt-view-${view}`).setAttribute('aria-pressed', String(mtMatrixView === view));
  }
  if (!mtMatrixData) return;
  renderMitreFilter();
  const filtered = mtF.tactic.length > 0, observedOnly = mtMatrixView === 'observed';
  const columns = mtMatrixData.columns.map(c => ({...c, shown: c.techniques.filter(t => mtKeep(t, c))})).filter(c => c.shown.length);
  const matrix = $('mt-matrix');
  matrix.style.gridTemplateColumns = columns.length ? `repeat(${columns.length}, minmax(184px, 1fr))` : '1fr';
  matrix.style.minWidth = columns.length ? `${columns.length * 184 + (columns.length - 1) * 12}px` : '0';
  matrix.innerHTML = columns.map(c => {
    const hits = c.techniques.filter(t => t.events > 0).length;
    const techniques = c.shown;
    return `<div class="mx-column"><div class="mx-head">${esc(c.tactic)}<span class="muted">${hits} / ${c.techniques.length} observed</span></div>` +
      techniques.map(t => {
        const events = `${fmt(t.events)} ${t.events === 1 ? 'event' : 'events'}`;
        const description = `${t.id}: ${t.name} · ${t.events ? `${events} from ${t.ip_count} IP(s) · detected by ${t.source === 'ML model' ? 'the ML model' : 'the honeypot'}` : `Not observed yet · would be detected by ${t.source === 'ML model' ? 'the ML model' : 'the honeypot'}`}`;
        return `<a class="mx-cell ${t.events ? 'on' : ''} ${t.source === 'ML model' ? 'ml' : 'hp'}" href="${esc(t.url)}" target="_blank" rel="noopener"
          title="${esc(description)}" aria-label="${esc(description)}">
          <div class="id"><b>${esc(t.id)}</b>${t.events ? `<span class="mx-events">${events}</span>` : ''}</div>${esc(t.name)}</a>`;
      }).join('') + '</div>';
  }).join('') || `<div class="empty">${filtered ? 'Nothing in these tactics for this view' : observedOnly ? 'No techniques observed yet. Select All mapped to explore mapping rules.' : 'No technique mappings available.'}</div>`;
  const shown = columns.reduce((n, c) => n + c.shown.length, 0);
  $('mt-matrix-summary').textContent = `${fmt(shown)} ${observedOnly ? 'observed techniques' : 'technique mapping rules'} · ${columns.length} ${columns.length === 1 ? 'tactic' : 'tactics'}`;
  requestAnimationFrame(updateMitreScroll);
}


let mtSelectedTechnique = null;

function renderMitreTechnique(t) {
  const ml = t.source === 'ML model', evidence = t.evidence || [];
  $('mt-technique-id').textContent = `MITRE ATT&CK · ${t.id}`;
  $('mt-technique-title').textContent = t.name;
  $('mt-technique-description').textContent = t.description || '';
  $('mt-technique-description').hidden = !t.description;
  $('mt-copy-status').textContent = '';
  $('mt-technique-basis').textContent = t.id === 'T1078'
    ? 'Based on successful logins recorded in the Cowrie honeypot. Real account validity is not verified.'
    : t.estimated ? `${fmt(t.estimated)} events estimated based on risk level and destination port.`
    : ml ? 'Technique mapped based on ML attack classification.'
    : 'Technique mapped based on recorded honeypot activity.';
  // tactic = neutral; source = same colours as the table's "Detected by" (ML blue, honeypot purple)
  $('mt-technique-pills').innerHTML = `<span class="pill">${esc(t.tactic)}</span>${t.estimated ? '<span class="pill">Inferred</span>' : ''}<span class="pill mt-source-label ${ml ? 'ml' : 'hp'}">${ml ? 'ML model' : 'Honeypot'}</span>`;
  const when = t.last_seen ? new Date(t.last_seen * 1000).toLocaleString('en-GB', {day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit'}) : '–';
  $('mt-technique-facts').innerHTML = [['Events', fmt(t.events)], ['Source IPs', fmt(t.ip_count)]]
    .map(([k, v]) => `<div class="pd-stat"><div class="k">${k}</div><div class="v">${v}</div></div>`).join('')
    + `<div class="pd-stat" title="Time of the latest record mapped to this technique, across its source IPs"><div class="k">Last seen</div><div class="v sm">${esc(when)}</div></div>`;
  $('mt-technique-ipn').textContent = `${fmt(t.ips.length)} ${t.ips.length === 1 ? 'address' : 'addresses'}`;
  $('mt-technique-ips').innerHTML = t.ips.map(ip => `<div class="mt-ip-address"><span>${esc(ip)}</span><button type="button" class="mt-copy-ip" data-copy-ip="${esc(ip)}" aria-label="Copy ${esc(ip)}" title="Copy IP"><svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"/></svg></button></div>`).join('') || '<span class="muted">No IPs recorded</span>';
  $('mt-technique-evidence-count').textContent = `${fmt(evidence.length)} ${evidence.length === 1 ? 'item' : 'items'}`;
  // each piece of evidence in its own card: a honeypot command (terminal icon) or what the ML model saw
  $('mt-technique-evidence').innerHTML = evidence.map(v => `<div class="pd-ev ${v.startsWith('$ ') ? 'cmd' : ''}">
      <svg class="ic"><use href="#${ml ? 'i-cpu' : 'i-term'}"/></svg><span>${esc(t.id === 'T1078' && v.startsWith('Cowrie accepted a login') ? 'Cowrie login accepted' : v.replace(/^ML attack type:/, 'ML classification:'))}</span></div>`).join('') || '<span class="muted">No evidence recorded</span>';
  $('mt-technique-reference').href = t.url;
}

$('mt-technique-ips').addEventListener('click', event => {
  const button = event.target.closest('button[data-copy-ip]');
  if (button) copyNear(button, button.dataset.copyIp);
});

function openMitreTechnique(id) {
  const technique = mtMatrixData?.observed.find(t => t.id === id);
  if (!technique) return;
  if (mtSelectedTechnique !== id) $('mt-source-section').open = false;
  mtSelectedTechnique = id;
  renderMitreTechnique(technique);
  $('mt-body').querySelectorAll('tr[data-technique]').forEach(row => row.classList.toggle('sel', row.dataset.technique === id));
  if (!$('mt-technique-detail').open) $('mt-technique-detail').showModal();
}

function closeMitreTechnique() {
  if ($('mt-technique-detail').open) $('mt-technique-detail').close();
}

function renderMitre(m) {
  $('mt-seen').textContent = m.seen;
  $('mt-seen-d').textContent = `of ${m.covered} technique mapping rules`;
  $('mt-tactics').textContent = `${m.tactics_seen} / ${m.columns.length}`;
  $('mt-ips').textContent = fmt(m.ips);
  const top = [...m.observed].sort((a, b) => b.events - a.events)[0];
  $('mt-top').textContent = top ? top.id : '–';
  $('mt-top-d').textContent = top ? `${top.name} · ${fmt(top.events)} events` : 'nothing observed yet';

  mtMatrixData = m;
  renderMitreMatrix();

  $('mt-n-obs').textContent = m.observed.length;
  $('mt-body').innerHTML = m.observed.map(t => `<tr class="click ${t.id === mtSelectedTechnique ? 'sel' : ''}" tabindex="0" aria-label="${esc(`${t.id}: ${t.name}. Press Enter to view details.`)}" data-technique="${esc(t.id)}" data-f="${t.source === 'ML model' ? 'ml' : 'hp'}" data-g="${esc(`source:${t.source}|tactic:${t.tactic}|technique:${t.id} ${t.name}`)}" data-search="${esc([...(t.evidence || []), ...t.ips].join(' '))}">
      <td><a class="mitre-tag mt-technique-link ${t.source === 'ML model' ? 'ml' : ''}" href="${esc(t.url)}" target="_blank" rel="noopener" title="${esc(`Open ${t.id} in MITRE ATT&CK`)}"><span class="mitre-id">${esc(t.id)}</span> <span class="nm">${esc(t.name)}${t.estimated ? ' · Inferred' : ''}</span></a></td><td style="font-family:var(--font-body)">${esc(t.tactic)}</td>
      <td><span class="badge" style="${t.source === 'ML model' ? 'background:var(--cyan-dim);color:var(--cyan)' : 'background:var(--purple-dim);color:var(--purple)'}">${esc(t.source)}</span></td>
      <td title="${esc(t.ips.join(', '))}">${fmt(t.ip_count)}</td><td>${fmt(t.events)}</td>
      <td class="log-ts">${t.last_seen ? esc(new Date(t.last_seen * 1000).toLocaleString('en-GB', {dateStyle:'short', timeStyle:'medium'})) : '–'}</td></tr>`).join('')
    || '<tr><td colspan="6" class="empty">No techniques observed yet</td></tr>'; paginate('mt-body');
  if ($('mt-technique-detail').open && mtSelectedTechnique) {
    const current = m.observed.find(t => t.id === mtSelectedTechnique);
    if (current) renderMitreTechnique(current); else { mtSelectedTechnique = null; closeMitreTechnique(); }
  }
}
function renderMitreExtra(m) {
  const c = m.coverage || {flows: {total: 0, estimated: 0}, commands: {total: 0, mapped: 0}};
  const f = c.flows, k = c.commands;
  const coverageDescription = `ML flows: ${fmt(f.total - f.estimated)} of ${fmt(f.total)} mapped from the attack-type model` +
    (f.estimated ? ` (${fmt(f.estimated)} inferred from risk level + port)` : '') +
    ` · Honeypot commands: ${fmt(k.mapped)} of ${fmt(k.total)} mapped` + (k.total ? ` (${Math.round(k.mapped / k.total * 100)}%)` : '');
  const share = (n, total) => total ? `${Math.round(n / total * 100)}%` : 'n/a';
  $('mt-coverage').textContent = `Mapping coverage: ML attack-type flows ${fmt(f.total - f.estimated)}/${fmt(f.total)} (${share(f.total - f.estimated, f.total)})` +
    ` · Honeypot commands ${fmt(k.mapped)}/${fmt(k.total)} (${share(k.mapped, k.total)})` + (f.estimated ? ` · ${fmt(f.estimated)} flows inferred from risk and port` : '') + ' · Not ML accuracy';
  $('mt-coverage').title = coverageDescription;
  $('mt-coverage').setAttribute('aria-label', coverageDescription);
  const when = t => t ? esc(new Date(t * 1000).toLocaleString('en-GB', {dateStyle: 'short', timeStyle: 'medium'})) : '–';
  $('mt-n-unm').textContent = (m.unmapped || []).length;
  $('mt-unmapped').innerHTML = (m.unmapped || []).map(u => `<tr><td class="clip" title="${esc(u.cmd)}">$ ${esc(u.cmd)}</td>
    <td>${fmt(u.count)}</td><td title="${esc(u.ips.join(', '))}">${fmt(u.ip_count)}</td><td class="log-ts">${when(u.last_seen)}</td></tr>`).join('')
    || '<tr><td colspan="4" class="empty">Every honeypot command matched a technique</td></tr>'; paginate('mt-unmapped');
}
// technique list: a panel from the right with two tabs (observed / unmapped)
function mtDrawer(open) {
  if (!open) closeMitreTechnique();
  S.mtOpen = open;
  $('mt-drawer').classList.toggle('open', open); $('mt-bg').classList.toggle('open', open);
  $('mt-drawer').setAttribute('aria-hidden', String(!open));
  showDetail('page-mitre', open);
}
$('mt-list-btn').onclick = () => mtDrawer(true);
$('mt-body').onclick = event => {
  if (event.target.closest('a')) return;
  const row = event.target.closest('tr[data-technique]');
  if (row && !window.getSelection?.()?.toString()) openMitreTechnique(row.dataset.technique);
};
$('mt-body').addEventListener('keydown', event => {
  if (event.target.matches('tr[data-technique]') && ['Enter', ' '].includes(event.key)) {
    event.preventDefault();
    openMitreTechnique(event.target.dataset.technique);
  }
});
$('mt-technique-close').onclick = closeMitreTechnique;
$('mt-technique-detail').onclick = event => {
  if (event.target === $('mt-technique-detail')) closeMitreTechnique();
};
$('mt-technique-detail').addEventListener('close', () => {
  if (S.mtOpen && mtSelectedTechnique) {
    $('mt-body').querySelector(`tr[data-technique="${CSS.escape(mtSelectedTechnique)}"]`)?.focus({preventScroll: true});
  }
});
for (const [id, direction] of [['mt-scroll-left', -1], ['mt-scroll-right', 1]]) {
  $(id).onclick = () => $('mt-matrix-wrap').scrollBy({
    left: direction * Math.max(196, $('mt-matrix-wrap').clientWidth * .75),
    behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth',
  });
}
$('mt-matrix-wrap').addEventListener('scroll', updateMitreScroll, {passive: true});
const mtMatrixResize = new ResizeObserver(updateMitreScroll);
mtMatrixResize.observe($('mt-matrix-wrap'));
renderMitreMatrix();
$('mt-close').onclick = $('mt-bg').onclick = () => mtDrawer(false);
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && S.mtOpen && !$('mt-technique-detail').open) mtDrawer(false);
});
document.querySelectorAll('#mt-tabs .tab').forEach(b => b.onclick = () => {   // same tab classes as Settings
  document.querySelectorAll('#mt-tabs .tab').forEach(x => x.classList.toggle('active', x === b));
  document.querySelectorAll('#mt-drawer .tab-panel').forEach(p => p.classList.toggle('active', p.dataset.tab === b.dataset.tab));
});
loaders.mitre = async (bg) => { if (!bg || S.slowTick % 3 === 1) { const m = await api('/api/mitre'); renderMitre(m); renderMitreExtra(m); } };
