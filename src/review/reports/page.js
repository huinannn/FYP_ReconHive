// Reports page - fills page.html with data from routes.py (shared helpers are in src/shared/shared.js)
// ─── REPORTS ───────────────────────────────────────────────────
const ymd = d => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
const nice = d => d.toLocaleDateString('en-GB', {day: 'numeric', month: 'short', year: 'numeric'});

function setRange(r) {
  if (!r) { $('rep-range').value = ''; document.querySelectorAll('.rep-date').forEach(el => el.hidden = true); return; }   // not chosen yet
  const today = new Date(); today.setHours(0, 0, 0, 0);
  const from = new Date(today);
  if (r === '7d') from.setDate(from.getDate() - 7);
  if (r === '30d') from.setDate(from.getDate() - 30);
  const custom = r === 'custom';
  if (custom || r === 'all') { $('rep-from').value = ''; $('rep-to').value = ''; }   // custom starts empty; all time has no date limits
  else { $('rep-from').value = ymd(from); $('rep-to').value = ymd(today); }
  for (const id of ['rep-from', 'rep-to']) $(id).max = ymd(today);
  $('rep-to').min = $('rep-from').value;
  document.querySelectorAll('.rep-date').forEach(el => el.hidden = !custom);   // dates only for "Custom dates"
  $('rep-range').value = r;
}
// custom: one date is enough (only From or only To = just that day)
const repDatesMissing = () => $('rep-range').value === 'custom' && !$('rep-from').value && !$('rep-to').value;
function repPeriod() {
  // Shared presets use the same rolling durations as Live Monitor.
  const range = $('rep-range').value, now = new Date(), endNow = Math.floor(now.getTime() / 1000) + 1;
  const duration = {'24h': 86400, '7d': 7 * 86400, '30d': 30 * 86400};
  if (range === 'all') return {start: 0, end: endNow, label: 'All time'};
  if (range === 'today') {
    now.setHours(0, 0, 0, 0);
    return {start: now.getTime() / 1000, end: endNow, label: 'Today'};
  }
  if (duration[range]) return {start: endNow - duration[range], end: endNow,
    label: {'24h': 'Last 24 hours', '7d': 'Last 7 days', '30d': 'Last 30 days'}[range]};
  // Custom dates include the complete "To" day.
  let f = $('rep-from').value, t = $('rep-to').value;
  if (!f && !t) return {start: 0, end: Math.ceil(Date.now() / 1000) + 60, label: 'All time'};
  f = f || t; t = t || f;         // only one date chosen → just that day
  const start = new Date(f + 'T00:00:00'), endDay = new Date(t + 'T00:00:00');
  const end = new Date(endDay); end.setDate(end.getDate() + 1);
  return {start: start.getTime() / 1000, end: end.getTime() / 1000, label: f === t ? nice(start) : `${nice(start)} – ${nice(endDay)}`};
}
const RQ = {q: '', risk: '', page: 1};
const repSections = () => [...document.querySelectorAll('#rep-sections input:checked')].map(c => c.value);
function syncSections() {      // label on the picker + remember the choice
  const all = document.querySelectorAll('#rep-sections input').length, on = repSections();
  $('rep-sections-txt').textContent = on.length === all ? 'All sections' : on.length ? `${on.length} of ${all} sections` : 'No sections';
  store.set('repSections', on);
}   // table reports: search + risk filter (also used by Export)
function repParams() {
  const p = repPeriod(), type = $('rep-type').value;
  return {type, start: p.start, end: p.end, label: p.label, range: $('rep-range').value, format: $('rep-format').value,
          ...(type === 'summary' ? {sections: repSections().join(',')} : {q: RQ.q, risk: RQ.risk})};
}
function repQuery(extra = {}) { return new URLSearchParams({...repParams(), ...extra}).toString(); }
function syncRepForm() {
  const type = $('rep-type').value;
  $('rep-format').querySelector('option[value=xlsx]').disabled = type === 'summary';
  $('rep-incl-field').hidden = type !== 'summary';     // the summary has charts and text: PDF or HTML only
  $('rep-q-field').hidden = !type || type === 'summary' || !RQ.q;
  $('rep-q-chip').innerHTML = `${esc(RQ.q.replace(/^port:/i, 'Port '))}<span class="x">×</span>`;
  $('rep-risk-field').hidden = !type || type === 'summary' || type === 'honeypot' || type === 'http';
  $('rep-risk').querySelector('option[value=low]').hidden = type === 'alerts';   // alerts are Medium / High only
  if (type === 'summary' && $('rep-format').value === 'xlsx') $('rep-format').value = 'pdf';
  const ready = repReady();
  $('rep-email').disabled = !ready || !$('rep-format').value;
  $('rep-download').disabled = !ready || !$('rep-format').value;
}
const repReady = () => !!$('rep-type').value && !!$('rep-range').value && !repDatesMissing();

// preview: the real exported file (HTML) on a sheet of paper, so what you see is what you export
// Fit the entire sheet so the main page scrolls instead of cutting it into a small frame.
let reportSizeObserver;
$('rep-frame').addEventListener('load', () => {
  reportSizeObserver?.disconnect();
  const frame = $('rep-frame'), doc = frame.contentDocument;
  if (!doc?.body) return;
  frame.classList.toggle('is-empty', !doc.querySelector('.report'));   // just a message: no paper border / shadow
  if (!doc.querySelector('.report')) {   // "pick a period" message: the box fills the rest of the screen, no more
    const c = document.querySelector('.content');
    frame.style.height = `${Math.max(200, c.clientHeight - (frame.getBoundingClientRect().top - c.getBoundingClientRect().top) - 62)}px`;   // 62 = card padding + page gap
    return;
  }
  const sheet = doc.querySelector('.report');
  const fit = () => {
    const style = frame.contentWindow.getComputedStyle(sheet);
    const height = Math.ceil(sheet.getBoundingClientRect().height
      + (parseFloat(style.marginTop) || 0) + (parseFloat(style.marginBottom) || 0));
    frame.style.height = `${Math.max(320, height + 2)}px`;   // exactly the sheet (scrolling inside is off): no empty space below
  };
  reportSizeObserver = new ResizeObserver(fit);
  reportSizeObserver.observe(sheet);
  fit();
});

async function viewReport() {
  const type = $('rep-type').value;
  if (!repReady()) {   // nothing to show yet
    $('rep-frame').srcdoc = `<body style="margin:0;height:100vh;display:flex;align-items:center;justify-content:center;font:14px Arial,sans-serif;color:#94a3b8">${type ? 'Now pick a period' : 'Pick a report and a period'}</body>`;
    return;
  }
  $('rep-risk').value = RQ.risk;
  if ($('rep-from').value && $('rep-to').value && $('rep-from').value > $('rep-to').value) { toast('"From" must be before "To"', 'medium'); return; }
  $('rep-frame').removeAttribute('srcdoc');
  $('rep-frame').src = '/api/report/download?' + repQuery({format: 'html', inline: 1});
}

async function downloadReport() {
  if (repDatesMissing()) { toast('Choose a date first', 'medium'); return; }
  if ($('rep-type').value === 'summary' && !repSections().length) { toast('Tick at least one section under Include', 'medium'); return; }
  const f = $('rep-format').value, url = '/api/report/download?' + repQuery({format: f});
  if (f === 'pdf') { window.open(url, '_blank'); toast('Report opened: choose "Save as PDF" in the print dialog', 'info'); return; }
  $('rep-download').disabled = true;
  try {
    const response = await fetch(url);
    const contentType = response.headers.get('Content-Type') || '';
    if (!response.ok || contentType.includes('application/json')) {
      let message = `Report download failed (HTTP ${response.status}).`;
      if (contentType.includes('application/json')) {
        const error = await response.json();
        message = error.error || message;
      }
      throw new Error(message);
    }
    const blob = await response.blob();
    const objectUrl = URL.createObjectURL(blob);
    const filename = (response.headers.get('Content-Disposition') || '').match(/filename="?([^";]+)/)?.[1];
    const a = document.createElement('a');
    a.href = objectUrl; a.download = filename || `reconhive_${$('rep-type').value}.${f}`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  } catch (error) {
    toast(error.message, 'high');
  } finally {
    syncRepForm();
  }
}

$('rep-type').value = 'summary'; $('rep-format').value = 'pdf'; setRange('30d'); syncRepForm();   // opens on a full report, never empty
const showReport = () => viewReport().catch(e => toast(e.message, 'high'));
$('rep-type').onchange = () => { RQ.q = ''; RQ.risk = ''; syncRepForm(); showReport(); };
$('rep-format').onchange = syncRepForm;
$('rep-range').onchange = e => { setRange(e.target.value); syncRepForm(); showReport(); };
$('rep-from').onchange = () => {
  $('rep-to').min = $('rep-from').value;
  if ($('rep-to').value && $('rep-to').value < $('rep-from').value) $('rep-to').value = '';
  syncRepForm(); showReport();
};
$('rep-to').onchange = () => { syncRepForm(); showReport(); };
$('rep-q-chip').onclick = () => { RQ.q = ''; syncRepForm(); showReport(); };
$('rep-risk').onchange = e => { RQ.risk = e.target.value; showReport(); };
$('rep-download').onclick = downloadReport;
const savedSecs = store.get('repSections', null);
if (Array.isArray(savedSecs)) document.querySelectorAll('#rep-sections input').forEach(c => {
  c.checked = savedSecs.includes(c.value) || (c.value === 'daily' && savedSecs.includes('daily_details'));
});
document.querySelectorAll('#rep-sections input').forEach(c => c.onchange = () => { syncSections(); showReport(); });
$('rep-sec-all').onclick = () => { document.querySelectorAll('#rep-sections input').forEach(c => c.checked = true); syncSections(); showReport(); };
$('rep-sec-none').onclick = () => { document.querySelectorAll('#rep-sections input').forEach(c => c.checked = false); syncSections(); showReport(); };
document.addEventListener('click', e => { if (!e.target.closest('#rep-sections')) $('rep-sections').open = false; });
syncSections();
$('rep-email').onclick = async () => {
  if (repDatesMissing()) { toast('Choose a date first', 'medium'); return; }
  if ($('rep-type').value === 'summary' && !repSections().length) { toast('Tick at least one section under Include', 'medium'); return; }
  const btn = $('rep-email'), label = btn.textContent;
  btn.disabled = true; btn.innerHTML = '<span class="dots"><i></i><i></i><i></i></span>Sending';   // builds + sends over SMTP — animated dots so it isn't clicked twice and doesn't look frozen
  try {
    const r = await post('/api/report/email', repParams());
    toast(r.status === 'sent' ? `Report emailed (${r.format || $('rep-format').value} attachment)` : (r.message || `Email ${r.status} (HTTP ${r.code})`), r.status === 'sent' ? 'ok' : 'medium');
  } catch (e) { toast(e.message, 'high'); }
  finally { btn.disabled = false; btn.textContent = label; }
};

loaders.reports = async (bg) => { if (!bg) showReport(); };

// open Reports already set up, e.g. from Live Monitor: openReport({type: 'traffic', range: '7d', q: 'port:22'})
function openReport({type = 'summary', range = '7d', q = ''} = {}) {
  $('rep-type').value = type; RQ.q = q; RQ.risk = '';
  setRange(range); syncRepForm();
  goTo('reports');
}
