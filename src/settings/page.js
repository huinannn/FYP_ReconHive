// Settings page - fills page.html with data from routes.py (shared helpers are in src/shared/shared.js)
// ─── FEATURES ──────────────────────────────────────────────────
async function renderFeatures(snapshot) {
  const [sys, rt, email, health] = snapshot || await Promise.all([
    api('/api/system'), api('/api/retrain/status'), api('/api/email/settings'), api('/api/health')
  ]);
  const capture = sys.capture || {};
  const modelReady = sys.model_loaded === true;
  const emailConfigured = !!(email.configured && email.recipient_email);   // the key stays on the server; the API only says whether one is set
  const emailReady = email.enabled && emailConfigured;
  const modules = [
    ['Packet capture', capture.running ? `Capturing on interface '${sys.interface}'` : capture.error ? `Interface '${sys.interface}' not found.` : `Off · interface '${sys.interface || 'unknown'}'`,
      capture.running ? 'running' : capture.error ? 'attention' : 'off'],
    ['ML risk classifier', modelReady ? 'Random Forest loaded · Low / Medium / High' : 'No trained risk model loaded', modelReady ? 'loaded' : 'attention'],
    ['Attack-type classifier', sys.attack_model_loaded ? 'ML model loaded for attack-type classification' : 'No trained attack-type model loaded', sys.attack_model_loaded ? 'loaded' : 'attention'],
    ['Explainable ML', 'Per-flow explanations and overall feature importance', modelReady ? 'available' : 'attention'],
    ['Auto-retrain', rt.auto_enabled ? `Configured interval: ${rt.auto_interval_h} hours` : 'Off · manual retraining still available', rt.status === 'running' ? 'running' : rt.auto_enabled ? 'enabled' : 'off'],
    ['Email alerts', !email.enabled ? 'Email alerts are off' : emailConfigured ? `Sending to ${email.recipient_email}` : 'Enabled; email configuration incomplete', !email.enabled ? 'off' : emailReady ? 'enabled' : 'attention'],
    ['Honeypot redirect', sys.firewall_available ? 'Linux iptables available on this host' : 'Linux iptables unavailable on this host', sys.firewall_available ? 'available' : 'unavailable'],
    ['Cowrie honeypot', `SSH port ${sys.honeypot_port || '?'} ${health.cowrie_listening ? 'listening' : 'not listening'} · Log ${health.cowrie_log_available ? 'readable' : 'unavailable'}`,
      health.cowrie_listening === true ? 'listening' : health.cowrie_listening === false ? 'off' : 'unknown'],
    ['IP Manager', sys.firewall_available ? 'IP lists available; firewall enforcement on' : 'IP lists available; firewall enforcement requires Linux', 'available'],
    ['Source IP map', 'IP geolocation provided by ip-api.com', 'available'],
    ['MITRE ATT&CK mapping', 'Rule-based mapping of ML predictions and honeypot evidence', 'available'],
    ['Reports & export', 'Export stored records as PDF, HTML or Excel', 'available'],
  ];
  const states = {
    running:['Running','A runtime operation is currently running'],
    listening:['Running','A listener was detected on the configured SSH port'],
    loaded:['Ready','The trained model is loaded in the backend'],
    enabled:['On','The feature is enabled in saved settings'],
    available:['Ready','The feature is available; this is not a runtime or external-service health check'],
    off:['Off','The feature is disabled or no running listener was detected'],
    unavailable:['Needs setup','A required host capability is unavailable'],
    unknown:['Unknown','The backend could not verify this state'],
    attention:['Needs setup','Configuration or a required model needs attention'],
  };
  const groups = [
    ['Detect', ['Packet capture', 'ML risk classifier', 'Attack-type classifier', 'Explainable ML', 'Auto-retrain']],
    ['Respond', ['Email alerts', 'Honeypot redirect', 'Cowrie honeypot', 'IP Manager']],
    ['Review', ['Source IP map', 'MITRE ATT&CK mapping', 'Reports & export']],
  ];
  const moduleByName = new Map(modules.map(module => [module[0], module]));
  const moduleIcons = {
    'Packet capture':'activity', 'ML risk classifier':'cpu', 'Attack-type classifier':'layers',
    'Explainable ML':'bulb', 'Auto-retrain':'retrain', 'Email alerts':'mail',
    'Honeypot redirect':'arrow', 'Cowrie honeypot':'term', 'IP Manager':'ban',
    'Source IP map':'globe', 'MITRE ATT&CK mapping':'grid', 'Reports & export':'file',
  };
  // one option card per module: name, short detail, status pill
  $('feature-grid').innerHTML = groups.map(([group, names]) => `<div class="set-label">${group}</div><div class="set-group">${names.map(name => {
    const [, description, state] = moduleByName.get(name);
    return `<div class="set-opt"><span class="set-ic"><svg class="ic" aria-hidden="true"><use href="#i-${moduleIcons[name]}"/></svg></span><div class="set-txt"><b>${esc(name)}</b><span>${esc(description)}</span></div><span class="badge set-state-${state}">${states[state][0]}</span></div>`;
  }).join('')}</div>`).join('');
}

// Host resource usage is measured by the backend; unavailable values are not 0%.
async function loadHealth(snapshot) {
  const [sys, h] = snapshot || await Promise.all([api('/api/system'), api('/api/health')]);
  S.system = sys;
  const bar = (label, value) => {
    const measured = typeof value === 'number' && Number.isFinite(value);
    const width = measured ? Math.max(0, Math.min(100, value)) : 0;
    const color = width > 85 ? 'var(--risk-high)' : width >= 70 ? 'var(--risk-medium)' : 'var(--risk-low)';   // same colours as Low / Medium / High: green < 70 · orange 70-85 · red > 85
    return `<div class="prog-wrap"><div class="prog-top"><span class="prog-label">${label}</span><span class="prog-val">${measured ? value + '%' : 'Unavailable'}</span></div><div class="prog-bar"><div class="prog-fill" style="width:${width}%;background:${color}"></div></div></div>`;
  };
  $('health').innerHTML = bar('CPU', h.cpu) + bar('Memory', h.memory) + bar('Disk', h.disk);
  $('sys-kv').innerHTML = [
    ['Host platform', sys.platform], ['Packet capture', sys.capture && sys.capture.running ? 'Running' : 'Off'],
    ['Configured interface', sys.interface], ['Configured AWS region', sys.aws_region],
    ['Flask backend', h.flask], ['App uptime', sys.uptime],
    ['Cowrie SSH port', `${sys.honeypot_port || 'not configured'} · ${h.cowrie || 'Unknown'}`],
    ['Cowrie log', h.cowrie_log_available ? 'Readable' : 'Unavailable'],
    ['Database size', h.db_bytes == null ? 'Unavailable' : `${h.db_bytes >= 1048576 ? (h.db_bytes / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(h.db_bytes / 1024)) + ' KB'}${h.keep_days ? ` · flows kept ${h.keep_days} days` : ''}`],
  ].map(([label, value]) => `<div><dt>${esc(label)}</dt><dd>${esc(String(value ?? 'Unavailable'))}</dd></div>`).join('');
}

// Left box = menu; right box shows the clicked section only, and scrolls if that section is long.
// (Old tab names still open the matching section.)
function showSettingsTab(name) {
  name = {general: 'display', system: 'health', email: 'notifications'}[name] || name;
  if (!document.querySelector(`#page-settings .set-sec[data-sec="${name}"]`)) name = 'display';
  document.querySelectorAll('#page-settings .set-nav-item').forEach(b => b.classList.toggle('on', b.dataset.sec === name));
  document.querySelectorAll('#page-settings .set-sec').forEach(sec => { sec.hidden = sec.dataset.sec !== name; });
  document.querySelector('#page-settings .set-main').scrollTop = 0;
  store.set('settingsTab', name);
}
document.querySelectorAll('#page-settings .set-nav-item').forEach(b => b.addEventListener('click', () => showSettingsTab(b.dataset.sec)));
showSettingsTab(store.get('settingsTab', 'display'));

// Display dropdowns: theme and refresh interval
function setTheme(v) {
  if (v === 'system') { delete document.documentElement.dataset.theme; store.set('theme', null); }
  else { document.documentElement.dataset.theme = v; store.set('theme', v); }
  $('sel-theme').value = v;
  showThemeButton();
}
$('sel-theme').onchange = e => { setTheme(e.target.value); toast('Theme: ' + e.target.selectedOptions[0].text, 'ok'); };
$('sel-theme').value = store.get('theme', null) || 'system';
$('sel-refresh').onchange = e => {
  S.refresh = +e.target.value; store.set('refresh', S.refresh);
  clearTimeout(S.timer); poll();
  toast('Refresh interval: ' + e.target.selectedOptions[0].text, 'ok');
};
$('sel-refresh').value = String(S.refresh);

loaders.settings = async (bg) => {
  if (!bg) {
    loadAbuseSettings().catch(() => {});
    loadEmailSettings();
  }
  if (!bg || S.slowTick % 4 === 1) {
    const snapshot = await Promise.all([api('/api/system'), api('/api/retrain/status'), api('/api/email/settings'), api('/api/health')]);
    await renderFeatures(snapshot);
    await loadHealth([snapshot[0], snapshot[3]]);
  }
};

$('sel-console').value = store.get('consoleStyle', 'mac');
$('sel-console').onchange = e => { scSetStyle(e.target.value); toast('Console window: ' + e.target.selectedOptions[0].text, 'ok'); };
