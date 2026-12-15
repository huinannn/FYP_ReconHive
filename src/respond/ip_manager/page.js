// IP Manager page - fills page.html with data from routes.py (shared helpers are in src/shared/shared.js)
// ─── IP MANAGER ────────────────────────────────────────────────
const IP_PILL = {blocked: ['red', 'Blocked'], whitelisted: ['green', 'Whitelisted'], honeypot: ['purple', 'In honeypot'], watching: ['blue', 'Monitoring'], normal: ['', 'Normal']};
const IP_STATUS = {blocked: '<span class="badge high">Blocked</span>', whitelisted: '<span class="badge low">Whitelisted</span>',
  honeypot: '<span class="badge ml">In honeypot</span>', watching: '<span class="badge info">Monitoring</span>',
  normal: '<span class="badge neutral">Normal</span>'};
let ipManagerRows = new Map();
let ipManageStatus = null;
let ipManageAction = null;
let ipManageBusy = false;
// [card title, card line, icon, confirm button]
const IP_ACTIONS = {
  unblock: ['Unblock IP', 'Allow its traffic again', 'i-shield', 'Confirm unblock'],
  unwhitelist: ['Remove from whitelist', 'Normal detection applies again', 'i-ban', 'Confirm remove'],
  release: ['Release IP', 'Remove from honeypot', 'i-shield', 'Confirm release'],
  block: ['Block IP', 'Deny network access', 'i-shield-x', 'Confirm block'],
  whitelist: ['Whitelist IP', 'Never send to the honeypot', 'i-shield', 'Confirm whitelist'],
};
const ipAllowedActions = status => ({blocked: ['unblock'], whitelisted: ['unwhitelist'],
  honeypot: ['release', 'block'], watching: ['block', 'whitelist'], normal: ['block', 'whitelist']}[status] || []);
const ipWhen = ts => ts ? new Date(ts * 1000).toLocaleString('en-GB', {day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit'}) : '';
// Expires: blocked = the date it ends (or "Never"); other lists don't expire
const ipExpires = r => r.status !== 'blocked' ? '<span class="muted">–</span>'
  : r.expires_ts ? `${esc(ipWhen(r.expires_ts))} <span class="muted">(${esc(r.expires_in)} left)</span>` : 'Never';
function renderIpMgr(d) {
  ipManagerRows = new Map(d.ips.map(row => [row.ip, row]));   // every IP, so Manage works for any of them
  $('ip-body').innerHTML = d.ips.map(r => `<tr data-f="${esc(r.status)}" data-search="${esc([r.reason, r.added, r.expires_in].filter(Boolean).join(' '))}"
    data-g="${esc(['risk:' + (r.risk_level ? r.risk_level[0].toUpperCase() + r.risk_level.slice(1) : 'No risk yet'), 'why:' + (r.reason || 'No reason given').replace(/:\s*\d.*$/, '')].join('|'))}"><td>${esc(r.ip)}</td><td>${r.risk_level ? badge(r.risk_level) : '<span class="muted">–</span>'}</td>
    <td>${IP_STATUS[r.status]}</td>
    <td class="ip-reason">${r.reason ? esc(r.reason) : '<span class="muted">–</span>'}</td>
    <td class="log-ts">${r.added_ts ? esc(ipWhen(r.added_ts)) : r.added ? esc(r.added) : '<span class="muted">–</span>'}</td>
    <td class="log-ts">${ipExpires(r)}</td>
    <td><button type="button" class="card-link ip-manage-trigger" data-manage-ip="${esc(r.ip)}" aria-label="Manage ${esc(r.ip)}" aria-haspopup="dialog" aria-controls="ip-manage-dialog">Manage</button></td></tr>`).join('') || '<tr><td colspan="7" class="empty">No IPs yet</td></tr>';
  tabCounts('ip-tabs', d.ips.map(r => r.status));
  if (S.ipManageAfterLoad) { const ip = S.ipManageAfterLoad; S.ipManageAfterLoad = null; openIpManage(ip); }   // from Attacker Profile → Manage IP
  paginate('ip-body', 10);
  if ($('ip-manage-dialog').open) {
    const current = ipManagerRows.get(S.ipManageIp);
    if (!current) closeIpManage();
    else if (current.status !== ipManageStatus) openIpManage(current.ip);
    else renderIpManageDetails(current);
  }
}
tabFilter('ip-tabs', 'ip-body');
async function ipAction(act, ip, extra={}) {
  try { await post(act === 'release' ? '/api/unblock/' + encodeURIComponent(ip) : '/api/ip-manager/' + act, {ip, ...extra}); toast(`${ip}: ${act} done`, 'ok'); loadPage('ipmgr'); return true; }
  catch (e) { toast(e.message, 'high'); return false; }
}
$('ip-body').addEventListener('click', e => {
  const button = e.target.closest('button[data-manage-ip]');
  if (button) openIpManage(button.dataset.manageIp);
});

function renderIpManageDetails(row) {
  const fields = [['Reason', row.reason], ['Added', row.added], ['Expires in', row.expires_in]].filter(([, value]) => value && value !== '–');
  $('ip-manage-details').hidden = !fields.length;
  $('ip-manage-details').innerHTML = fields.map(([label, value]) => `<div><dt>${label}</dt><dd>${esc(value)}</dd></div>`).join('');
}

function openIpManage(ip) {
  const row = ipManagerRows.get(ip);
  if (!row) return;
  S.ipManageIp = ip;
  ipManageStatus = row.status;
  ipManageAction = null;
  $('ip-manage-title').textContent = ip;
  $('ip-manage-copy').setAttribute('aria-label', 'Copy ' + ip);
  $('ip-manage-copy').onclick = () => copyNear($('ip-manage-copy'), ip);
  renderIpManageDetails(row);
  const [tone, label] = IP_PILL[row.status] || ['', row.status];
  $('ip-manage-status').innerHTML = (row.risk_level ? `<span class="pill ${esc(row.risk_level)}">${esc(row.risk_level[0].toUpperCase() + row.risk_level.slice(1))}</span>` : '')
    + `<span class="pill ${tone}">${label}</span>`;   // risk first, then status
  $('ip-manage-actions').innerHTML = ipAllowedActions(row.status).map(action => {
    const [label, line, icon] = IP_ACTIONS[action];
    return `<button type="button" class="pd-choice ${action === 'block' ? 'danger' : ''}" data-ip-action="${action}">
      <span class="pd-choice-t"><svg class="ic"><use href="#${icon}"/></svg>${label}</span><span class="pd-choice-d">${line}</span></button>`;
  }).join('');
  $('ip-manage-form').hidden = true;
  $('ip-manage-submit').hidden = true;
  $('ip-manage-reason').value = '';
  $('ip-manage-hours').value = '24';
  S.ipManageOpen = true;
  if (!$('ip-manage-dialog').open) $('ip-manage-dialog').showModal();
}

function closeIpManage() {
  if (!$('ip-manage-dialog').open) return;
  $('ip-manage-dialog').close();
}

async function applyIpManageAction(action, extra = {}) {
  if (ipManageBusy) return;
  const ip = S.ipManageIp, row = ipManagerRows.get(ip);
  if (!row || !ipAllowedActions(row.status).includes(action)) return;
  ipManageBusy = true;
  $('ip-manage-submit').disabled = true;
  $('ip-manage-actions').querySelectorAll('button').forEach(button => { button.disabled = true; });
  try {
    if (await ipAction(action, ip, extra)) {
      if (S.ipManageIp === ip) closeIpManage();
    }
  } finally {
    ipManageBusy = false;
    $('ip-manage-submit').disabled = false;
    $('ip-manage-actions').querySelectorAll('button').forEach(button => { button.disabled = false; });
  }
}

$('ip-manage-actions').onclick = event => {
  const button = event.target.closest('button[data-ip-action]');
  if (!button || button.disabled || ipManageBusy) return;
  const action = button.dataset.ipAction;
  if (!ipAllowedActions(ipManagerRows.get(S.ipManageIp)?.status).includes(action)) return;
  // pick a card, then confirm; only block / whitelist ask for a reason (and block for a duration)
  ipManageAction = action;
  const withForm = action === 'block' || action === 'whitelist';
  $('ip-manage-actions').querySelectorAll('button').forEach(option => option.classList.toggle('selected', option.dataset.ipAction === action));
  $('ip-manage-form').hidden = !withForm;
  $('ip-manage-hours-field').hidden = action !== 'block';
  $('ip-manage-submit').hidden = false;
  $('ip-manage-submit').innerHTML = `<svg class="ic"><use href="#${IP_ACTIONS[action][2]}"/></svg>${IP_ACTIONS[action][3]}`;
  $('ip-manage-submit').className = `btn pd-btn ${action === 'block' ? 'danger' : 'primary'}`;
  if (withForm && !onPhone()) $('ip-manage-reason').focus();
};
function submitIpManage() {
  if (!ipManageAction) return;
  const extra = {};
  if (ipManageAction === 'block' || ipManageAction === 'whitelist') extra.reason = $('ip-manage-reason').value.trim();
  if (ipManageAction === 'block') extra.hours = Number($('ip-manage-hours').value);
  return applyIpManageAction(ipManageAction, extra);
}
$('ip-manage-submit').onclick = submitIpManage;
$('ip-manage-form').onsubmit = event => { event.preventDefault(); submitIpManage(); };   // Enter in the reason box
$('ip-manage-close').onclick = $('ip-manage-cancel').onclick = closeIpManage;
$('ip-manage-dialog').onclick = event => { if (event.target === $('ip-manage-dialog')) closeIpManage(); };
$('ip-manage-dialog').addEventListener('close', () => {
  S.ipManageOpen = false;
  if (S.ipManageIp) $('ip-body').querySelector(`button[data-manage-ip="${CSS.escape(S.ipManageIp)}"]`)?.focus({preventScroll: true});
});
// Add IP dialog
function ipModal(open) {
  S.ipModal = open;
  if (open) {
    $('in-ip').value = ''; $('in-reason').value = ''; $('in-hours').value = '24';
    if (!$('ip-modal').open) $('ip-modal').showModal();
    if (!onPhone()) $('in-ip').focus();
    else document.activeElement?.blur();   // showModal() focuses the first field: on a phone that opens the keyboard
  } else if ($('ip-modal').open) $('ip-modal').close();
}
function ipModalAct(v) {
  $('in-act').querySelectorAll('button').forEach(b => { b.classList.toggle('selected', b.dataset.v === v); b.setAttribute('aria-checked', b.dataset.v === v); });
  $('in-hours-row').style.display = v === 'block' ? '' : 'none';
  $('ip-modal-save').innerHTML = `<svg class="ic"><use href="#${IP_ACTIONS[v][2]}"/></svg>${IP_ACTIONS[v][3]}`;
  $('ip-modal-save').className = 'btn pd-btn ' + (v === 'block' ? 'danger' : 'primary');
  S.ipAct = v;
}
$('btn-add-ip').onclick = () => { ipModalAct('whitelist'); ipModal(true); };
$('in-act').onclick = e => { const b = e.target.closest('button[data-v]'); if (b) ipModalAct(b.dataset.v); };
$('ip-modal-back').onclick = $('ip-modal-cancel').onclick = () => ipModal(false);
$('ip-modal').onclick = event => { if (event.target === $('ip-modal')) ipModal(false); };
$('ip-modal').addEventListener('close', () => { S.ipModal = false; });
$('ip-modal-save').onclick = async () => {
  const ip = $('in-ip').value.trim(); if (!ip) { $('in-ip').focus(); return; }
  const ok = await ipAction(S.ipAct, ip, {reason: $('in-reason').value.trim(), hours: +$('in-hours').value});
  if (ok) ipModal(false);
};
$('in-ip').addEventListener('keydown', e => { if (e.key === 'Enter') $('ip-modal-save').click(); });

loaders.ipmgr = async () => { renderIpMgr(await api('/api/ip-manager')); };

