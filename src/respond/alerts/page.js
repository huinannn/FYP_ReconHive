// Alerts page - fills page.html with data from routes.py (shared helpers are in src/shared/shared.js)
// ─── ALERTS ────────────────────────────────────────────────────
// list: one notification per alert; the details open in a pop-up
const alWhen = ts => new Date(ts * 1000).toLocaleString('en-GB', {timeZone: 'Asia/Kuala_Lumpur', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit'});
const alIsHttp = a => a.detection_source === 'http';
const alEntryKey = a => alIsHttp(a) ? `http:${a.id}` : alKey(a);
const alEntryRead = a => alIsHttp(a)
  ? a.ts <= (S.httpReadUntil || 0) || S.readKeys.includes(alEntryKey(a)) : isRead(a);
function alertListRows() {
  return [...S.alerts, ...(S.httpFindings || []).map(f => ({...f, detection_source:'http'}))]
    .sort((a,b) => b.ts-a.ts || String(alEntryKey(a)).localeCompare(String(alEntryKey(b))));
}
// what happened = same colours as IP Manager's status: honeypot purple, monitoring blue, blocked red
const alTone = w => /honeypot/i.test(w) ? 'purple' : /monitor|watch/i.test(w) ? 'blue' : /block/i.test(w) ? 'red' : '';
const alWhat = a => a.message.replace(/^(HIGH|MEDIUM|LOW)( RISK)?\s*—\s*/, '').replace(a.src_ip, '').trim().replace(/^./, c => c.toUpperCase());
function alAction(a) {
  const what = alWhat(a);
  if (/redirect.*honeypot/i.test(what)) return ['Traffic redirected to honeypot', 'This alert records a redirect of this source IP to the Cowrie honeypot.'];
  if (/monitor|watch/i.test(what)) return ['IP under monitoring', 'This source IP was flagged for monitoring. This alert does not report a honeypot redirect.'];
  if (/block/i.test(what)) return ['IP blocked', 'This alert records a block of this source IP.'];
  return [what, a.message];
}
// The alert's exact triggering flow supplies the same contributions as Explainable AI.
const AL_FEATURE_LABELS = FEATURE_LABELS;
async function loadAlertReasons(a, token) {
  try {
    const d = await api(`/api/alerts/${a.id}/explanation`);
    if (token !== S.alReasonToken || !S.alOpen) return;
    const feats = d.features || [];
    $('al-feature-count').textContent = `${feats.length} reasons`;
    $('al-feature-values').innerHTML = feats.map(f => {
      const [label] = AL_FEATURE_LABELS[f.name] || [f.name];
      const effect = Number(f[a.risk_level]) * 100;
      return `<div title="${esc(f.name)}"><dt>${esc(label)}</dt><dd>${esc(featVal(f.name, f.value))}</dd><small>+${effect.toFixed(1)} pts toward ${esc(a.risk_level)}</small></div>`;
    }).join('') || '<div class="muted">The triggering flow or its explanation is unavailable for this alert.</div>';
    $('al-xai').disabled = !d.flow_id;
    $('al-xai').title = d.flow_id ? 'Explain the flow that triggered this alert' : 'The exact triggering flow is unavailable';
    $('al-xai').onclick = () => { if (d.flow_id) { alDrawer(null); openXai(a.src_ip, d.flow_id); } };
  } catch (e) {
    if (token !== S.alReasonToken || !S.alOpen) return;
    $('al-feature-count').textContent = '';
    $('al-feature-values').innerHTML = '<div class="muted">Unable to load this flow explanation. Reopen the alert to retry.</div>';
  }
}
function renderAlerts() {
  const readOf = a => alEntryRead(a) ? 'read' : 'unread';
  const source = S.alSource || 'ml';
  $('al-source-description').textContent = source === 'http' ? 'HTTP Web Attack findings · newest first' : 'ML risk alerts · newest first';
  $('btn-dismiss').title = source === 'http' ? 'Mark all HTTP findings read' : 'Mark all ML alerts read';
  const allEntries = alertListRows();
  tabCounts('al-source-tabs', allEntries.map(a => alIsHttp(a) ? 'http' : 'ml'));
  const entries = S.alertFeed = allEntries.filter(a => alIsHttp(a) === (source === 'http'));
  if (typeof TT !== 'undefined' && TT['alerts-list']?.grp) {
    TT['alerts-list'].grp.groups = source === 'http'
      ? [['severity', 'HTTP severity'], ['type', 'Finding type']]
      : [['risk', 'ML risk level'], ['type', 'Attack type'], ['act', 'What happened']];
  }
  // one row per alert: "<attack> detected" + level + unread dot / who / what was done + when
  $('alerts-list').innerHTML = entries.map((a, i) => {
    if (alIsHttp(a)) {
      const sub = a.subtype || 'Web Attack';
      return `<button type="button" class="al-note high ${readOf(a)}" data-i="${i}" data-f="${readOf(a)}" data-search="${esc(a.src_ip + ' ' + a.dst_ip + ' ' + sub + ' Web Attack HTTP ' + a.endpoint)}" data-g="detector:HTTP detector|severity:High|type:${esc(sub)}|act:HTTP finding (no automatic action)" aria-haspopup="dialog" aria-controls="al-dialog">
        <span class="al-ic"><svg class="ic"><use href="#i-alert"/></svg></span><span class="al-body">
        <span class="al-l1"><b>${esc(sub)} detected</b><span class="pill high">High severity</span>${readOf(a) === 'unread' ? '<i class="al-dot" title="Unread"></i>' : ''}</span>
        <span class="al-l2"><b class="al-ip">${esc(a.src_ip)}</b> → ${esc(a.dst_ip)}:${esc(a.dst_port)}</span>
        <span class="al-l3 blue">HTTP detector · ${esc(a.method)} ${esc(a.endpoint)}<span class="al-time">· ${esc(alWhen(a.ts))}</span></span>
        </span><svg class="ic al-go"><use href="#i-chev"/></svg></button>`;
    }
    const what = alWhat(a), act = alAction(a)[0].replace(/^Traffic redirected/, 'Redirected').replace(/^IP under/, 'Under').replace(/^IP blocked$/, 'Blocked');
    const scan = /scan/i.test(a.attack_type || '') || (!a.attack_type && a.risk_level === 'medium');
    const title = a.attack_type ? `${a.attack_type} detected` : a.risk_level === 'high' ? 'High-risk activity detected' : 'Suspicious scanning detected';
    return `<button type="button" class="al-note ${esc(a.risk_level)} ${readOf(a)}" data-i="${i}" data-f="${readOf(a)}" data-search="${esc(a.message + ' ' + (a.attack_type || ''))}" aria-haspopup="dialog" aria-controls="al-dialog"
      data-g="${esc(['detector:ML detector', 'risk:' + a.risk_level[0].toUpperCase() + a.risk_level.slice(1), 'type:' + (a.attack_type || 'Unclassified'), 'act:' + what.replace(/\s*\([^)]*\)\s*$/, '')].join('|'))}">
      <span class="al-ic"><svg class="ic"><use href="#${scan ? 'i-search' : 'i-alert'}"/></svg></span>
      <span class="al-body">
        <span class="al-l1"><b>${esc(title)}</b>${badge(a.risk_level)}${readOf(a) === 'unread' ? '<i class="al-dot" title="Unread"></i>' : ''}</span>
        <span class="al-l2">Suspicious activity from <b class="al-ip">${esc(a.src_ip)}</b></span>
        <span class="al-l3 ${alTone(what)}"><svg class="ic"><use href="#${/honeypot/i.test(what) ? 'i-shield' : /block/i.test(what) ? 'i-ban' : 'i-eye'}"/></svg>ML detector · ${esc(act)}<span class="al-time">· ${esc(alWhen(a.ts))}</span></span>
      </span>
      <svg class="ic al-go"><use href="#i-chev"/></svg>
    </button>`;
  }).join('') || '<div class="empty">No alerts yet</div>';
  tabCounts('al-tabs', entries.map(readOf));
  paginate('alerts-list', 10);
}
$('alerts-list').addEventListener('click', e => { const b = e.target.closest('.al-note'); if (b) alDrawer(S.alertFeed[+b.dataset.i]); });
tabFilter('al-tabs', 'alerts-list');   // tabs = read / unread; search and Filter still work inside a tab
$('al-source-tabs').onclick = event => {
  const button = event.target.closest('button[data-v]');
  if (!button || !['ml', 'http'].includes(button.dataset.v)) return;
  S.alSource = button.dataset.v;
  $('al-source-tabs').querySelectorAll('button[data-v]').forEach(b => {
    const selected = b === button;
    b.classList.toggle('active', selected); b.classList.toggle('on', selected); b.setAttribute('aria-selected', String(selected));
  });
  if (typeof TT !== 'undefined' && TT['alerts-list']) TT['alerts-list'].g = {};
  if (typeof PG !== 'undefined') PG['alerts-list'] = 1;
  renderAlerts();
};

// details of one alert (pop-up): what happened, why the model flagged it, MITRE techniques, where to look next
function alDrawer(a) {
  const token = S.alReasonToken = (S.alReasonToken || 0) + 1;
  S.alOpen = !!a;
  if (!a) { if ($('al-dialog').open) $('al-dialog').close(); return; }
  if (!alEntryRead(a)) {   // opening it = read, with separate detector keys
    S.readKeys = [...S.readKeys, alEntryKey(a)].slice(-500); store.set('readKeys', S.readKeys);
    renderAlerts(); renderBadges();
  }
  if (alIsHttp(a)) { renderHttpAlertDetails(a); return; }
  const ex = a.explanation || [], conf = (ex[0] || '').match(/\((\d+(?:\.\d+)?)% confidence\)/);
  const confidence = conf && Number(conf[1]) <= 100 ? conf[1] + '%' : 'Not recorded';
  const [action, summary] = alAction(a);
  $('al-title').textContent = a.src_ip;   // IP · copy button · risk pill, all on one line
  $('al-copy').dataset.copyIp = a.src_ip; $('al-copy-status').textContent = '';
  $('al-pills').innerHTML = `<span class="pill ${esc(a.risk_level)}">${esc(a.risk_level[0].toUpperCase() + a.risk_level.slice(1))}</span>`;
  if (!$('al-dialog').open) $('al-dialog').showModal();
  $('al-when').textContent = 'Alert · ' + new Date(a.ts * 1000).toLocaleString('en-GB', {dateStyle: 'medium', timeStyle: 'medium'});
  $('al-detail').innerHTML = `
    <section class="al-outcome" title="${esc(a.message)}"><h3>${esc(action)}</h3><p>${esc(summary)}</p></section>
    <div class="al-confidence" title="Confidence in the predicted risk label, not the probability that an attack succeeded."><div><span>Model confidence</span><strong>${esc(confidence)}</strong></div></div>
    <details class="al-detail-fold"><summary><span>What influenced this prediction</span><span class="al-saved-count" id="al-feature-count"></span></summary><div class="al-extra">
      <p class="al-explain-note">Top contributions toward ${esc(a.risk_level)} risk for the flow that triggered this alert.</p>
      <dl class="al-measurements" id="al-feature-values"><div class="muted">Loading flow explanation…</div></dl>
      </div></details>`;
  $('al-xai').disabled = true;
  $('al-xai').onclick = null;
  loadAlertReasons(a, token);
  $('al-profile').onclick = () => { alDrawer(null); openProfile(a.src_ip); };
}
$('al-close').onclick = () => alDrawer(null);
$('al-dialog').onclick = e => { if (e.target === $('al-dialog')) alDrawer(null); };   // click outside = close
$('al-dialog').addEventListener('close', () => { S.alOpen = false; });
$('btn-dismiss').onclick = () => {
  if (S.alSource === 'http') {
    S.httpReadUntil = Math.max(S.httpReadUntil || 0, ...(S.httpFindings || []).map(a => a.ts), 0);
    store.set('httpReadUntil', S.httpReadUntil);
  } else {
    S.readUntil = Math.max(S.readUntil, ...S.alerts.map(a => a.ts), 0); store.set('readUntil', S.readUntil);
  }
  renderAlerts(); renderBadges();
};
$('tg-popup').checked = S.popups;
$('tg-popup').onchange = e => {
  S.popups = e.target.checked; store.set('popups', S.popups);
  toast('Dashboard pop-up ' + (S.popups ? 'on' : 'off'), 'ok');
};

let emailCfg = null;
async function loadEmailSettings() {
  emailCfg = await api('/api/email/settings');
  $('tg-email2').checked = !!emailCfg.enabled;
  $('in-threshold2').value = emailCfg.threshold;
  $('in-email').value = emailCfg.recipient_email || '';
  updateEmailServiceStatus();
  checkEmailForm();
}
function updateEmailServiceStatus() {
  // the service status does not depend on the Email alerts switch: reports and test emails are sent either way
  const via = emailCfg && emailCfg.mail_mode === 'smtp' ? 'SMTP email configured on the server' : 'Resend API key configured on the server';
  const [word, tone, text] = emailCfg && emailCfg.configured
    ? ['Connected', 'low', $('tg-email2').checked ? via : 'Alert emails are off. Reports and test emails can still be sent.']
    : ['Not configured', 'medium', 'No email service on the server (SMTP_USER + SMTP_PASSWORD, or RESEND_API_KEY in .env)'];
  $('email-conn').className = 'badge ' + tone;
  $('email-conn').textContent = word;
  $('email-conn-desc').textContent = text;
}
// Validation: a real-looking email address and a whole number 0-100; Save only when something changed
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
function emailErrors() {
  const mail = $('in-email').value.trim(), raw = $('in-threshold2').value.trim(), n = Number(raw);
  return {
    email: !mail ? 'Enter an email address' : !EMAIL_RE.test(mail) ? 'Enter a valid email address, e.g. name@example.com' : '',
    threshold: raw === '' || !Number.isInteger(n) || n < 0 || n > 100 ? 'Enter a whole number from 0 to 100' : '',
  };
}
function checkEmailForm(showErrors = false) {
  if (!emailCfg) return false;
  const err = emailErrors(), f = emailForm();
  const changed = f.recipient_email !== (emailCfg.recipient_email || '') || f.threshold !== emailCfg.threshold || f.enabled !== !!emailCfg.enabled;
  [['email', 'in-email', 'err-email'], ['threshold', 'in-threshold2', 'err-threshold']].forEach(([k, input, box]) => {
    const show = !!err[k] && (showErrors || $(input).dataset.touched);
    $(box).hidden = !show; $(box).textContent = show ? err[k] : '';
    $(input).classList.toggle('invalid', show);
  });
  const ok = !err.email && !err.threshold;
  $('btn-save-email').disabled = !changed || !ok;
  $('btn-save-email').title = !changed ? 'Nothing to save' : ok ? '' : 'Fix the highlighted field first';
  return ok;
}
['in-email', 'in-threshold2'].forEach(id => {
  $(id).addEventListener('input', () => checkEmailForm());
  $(id).addEventListener('blur', () => { $(id).dataset.touched = 1; checkEmailForm(); });
});
$('tg-email2').addEventListener('change', async () => {   // Alert-channel toggle saves on its own (Save changes is only for the Email delivery fields)
  const on = $('tg-email2').checked;
  updateEmailServiceStatus();
  try {
    await post('/api/email/settings', {...emailCfg, enabled: on});
    emailCfg.enabled = on;
    toast('Email alerts ' + (on ? 'on' : 'off'), 'ok');
  } catch (e) { toast(e.message, 'high'); $('tg-email2').checked = !!emailCfg.enabled; updateEmailServiceStatus(); }
  checkEmailForm();
});
async function saveEmail(patch) {
  try {
    await post('/api/email/settings', {...emailCfg, ...patch});
    toast('Email settings saved', 'ok'); loadEmailSettings();
  } catch (e) { toast(e.message, 'high'); }
}
const emailForm = () => ({
  recipient_email:$('in-email').value.trim(), threshold:Number($('in-threshold2').value), enabled:$('tg-email2').checked,
});
$('btn-save-email').onclick = () => { if (checkEmailForm(true)) saveEmail(emailForm()); };
$('btn-test-email').onclick = async () => {
  if (!checkEmailForm(true)) { $(emailErrors().email ? 'in-email' : 'in-threshold2').focus(); return; }
  const btn = $('btn-test-email'), label = btn.textContent;
  btn.disabled = true; btn.innerHTML = '<span class="dots"><i></i><i></i><i></i></span>Sending';   // SMTP send takes a few seconds — animated dots so it isn't clicked twice and doesn't look frozen
  try { await post('/api/email/settings', {...emailCfg, ...emailForm()});   // test what is on screen: save it first
        const r = await post('/api/email/test'); toast(r.status === 'sent' || r.success ? 'Test email sent' : (r.message || r.error || `Email ${r.status} (HTTP ${r.code})`), r.status === 'sent' || r.success ? 'ok' : 'medium'); }
  catch (e) { toast(e.message, 'high'); }
  finally { btn.disabled = false; btn.textContent = label; }
};

function renderHttpAlertDetails(a) {
  $('al-title').textContent = a.src_ip;
  $('al-copy').dataset.copyIp = a.src_ip; $('al-copy-status').textContent = '';
  $('al-pills').innerHTML = '<span class="pill high">High severity · HTTP</span>';
  $('al-when').textContent = 'HTTP Web Attack finding · ' + alWhen(a.ts);
  $('al-detail').innerHTML = `<section class="al-outcome"><h3>Suspected ${esc(a.subtype || 'Web Attack')}</h3>
    <p>HTTP detector finding. It raises a dashboard alert and a rate-limited email (if email is enabled); it does not trigger any honeypot redirect or block.</p></section>
    <dl class="al-measurements"><div><dt>Destination</dt><dd>${esc(a.dst_ip)}:${esc(a.dst_port)}</dd></div>
    <div><dt>Endpoint</dt><dd>${esc(a.method)} ${esc(a.endpoint)}</dd></div>
    <div><dt>Detector</dt><dd>${a.source === 'http_pattern' ? 'Pattern match' : 'libinjection ' + esc(a.parser_version || '')}</dd></div>
    ${a.evidence.map(e => `<div><dt>${esc(e.parameter)}</dt><dd>${esc(e.fingerprint || e.match || '')}</dd></div>`).join('')}</dl>
    <p class="muted">High severity is the HTTP finding level (application layer); it does not change the flow's ML risk or confirm exploit success.</p>`;
  if (!$('al-dialog').open) $('al-dialog').showModal();
  $('al-xai').disabled = !a.flow_id || !a.ml_risk;
  $('al-xai').onclick = () => { if (a.flow_id && a.ml_risk) { alDrawer(null); openXai(a.src_ip,a.flow_id); } };
  $('al-profile').onclick = () => { alDrawer(null); openProfile(a.src_ip); };
}
loaders.alerts = async () => { renderAlerts(); };


$('al-copy').onclick = () => copyNear($('al-copy'), $('al-copy').dataset.copyIp);
