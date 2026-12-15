// shared.js - JavaScript used by every page: helpers ($, api, toast, fmt, badge…), table pager, state,
// light/dark mode, sidebar, clock, polling, page loaders. Each feature folder's page.js runs after this.
// ─── helpers ───────────────────────────────────────────────────
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt = n => (n ?? 0).toLocaleString();

// ─── table pager: "1–10 of 42  « ‹ 1 / 5 › »" under a table ───
const pagerHtml = (from, to, total, page, pages, extra = '') => `<span class="info">${fmt(from)}–${fmt(to)} of ${fmt(total)}${extra}</span>
  <button class="btn btn-ghost btn-sm" data-p="1" title="First page" ${page <= 1 ? 'disabled' : ''}>«</button>
  <button class="btn btn-ghost btn-sm" data-p="${page - 1}" title="Previous page" ${page <= 1 ? 'disabled' : ''}>‹</button>
  <span class="pg">${page} / ${pages}</span>
  <button class="btn btn-ghost btn-sm" data-p="${page + 1}" title="Next page" ${page >= pages ? 'disabled' : ''}>›</button>
  <button class="btn btn-ghost btn-sm" data-p="${pages}" title="Last page" ${page >= pages ? 'disabled' : ''}>»</button>`;
// Shows one page of a table's rows and the pager below it. Call it after filling the tbody;
// the page stays the same when the data refreshes.
const PG = {};
// detail views (Alerts, MITRE, Attacker Profile): the detail replaces the page's content until "← Back"
function showDetail(pageId, on) {
  $(pageId).classList.toggle('detail-open', on);
  document.querySelector('.content').scrollTop = 0;
}
// ─── pop-up menus: custom dropdowns (niceSelect) and the Filter button (filterMenu) ───
// Only one is open at a time; a click outside or Esc closes it, arrow keys move between options.
function togglePop(w, open = !w.classList.contains('open')) {
  if (open) document.querySelectorAll('.has-pop.open').forEach(x => x !== w && togglePop(x, false));
  w.classList.toggle('open', open);
  w.querySelector('[aria-expanded]').setAttribute('aria-expanded', open);
  if (open) {
    const pop = w.querySelector('.pop'), r = w.getBoundingClientRect();
    pop.style.maxHeight = '';   // measure the normal menu height again on every opening
    let top = 8, bottom = innerHeight - 8;
    // Menus inside dialogs must fit their scrolling body, not just the browser viewport.
    for (let parent = w.parentElement; parent; parent = parent.parentElement) {
      if (!/^(auto|scroll|hidden|clip)$/.test(getComputedStyle(parent).overflowY)) continue;
      const bounds = parent.getBoundingClientRect();
      top = Math.max(top, bounds.top + (parent.clientTop || 0) + 6);
      bottom = Math.min(bottom, bounds.bottom - 6);
    }
    const desired = Math.ceil(pop.getBoundingClientRect().height);   // round up: a fraction short shows a needless scrollbar
    const below = Math.max(0, bottom - r.bottom - 6), above = Math.max(0, r.top - top - 6);
    const upwards = !w.closest('dialog') && desired > below && above > below;   // in a pop-up always open downwards
    w.classList.toggle('up', upwards);
    pop.style.maxHeight = `${Math.floor(Math.min(desired, Math.max(upwards ? above : below, 140)))}px`;
  }
  if (open) (w.querySelector('.pop-opt.on:not(:disabled)') || w.querySelector('.pop-opt:not(:disabled)'))?.focus();
}
document.addEventListener('click', e => document.querySelectorAll('.has-pop.open').forEach(w => {
  if (w.contains(e.target)) return;
  // Clicking a wrapping label's caption/padding would otherwise activate its
  // dropdown button again immediately after closing it.
  const label = w.closest('label');
  if (label && label.contains(e.target) && !e.target.closest('button, input, select, textarea, a')) e.preventDefault();
  togglePop(w, false);
}), true);   // capture outside clicks even when another control stops propagation
document.addEventListener('keydown', e => {
  const w = document.querySelector('.has-pop.open'); if (!w) return;
  if (e.key === 'Escape') { togglePop(w, false); w.querySelector('[aria-expanded]').focus(); }
  else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
    e.preventDefault();
    const opts = [...w.querySelectorAll('.pop-opt:not(:disabled):not([hidden])')], i = opts.indexOf(document.activeElement);
    opts[(i + (e.key === 'ArrowDown' ? 1 : -1) + opts.length) % opts.length]?.focus();
  }
});
// Replaces the browser's own option list of a <select> with a styled menu. The <select> stays (hidden),
// so page code still reads .value and gets 'change' events; setting .value or the options updates the button.
const DD_SEARCH_MIN = 8;   // dropdowns with more options than this show a search box
function niceSelect(sel) {
  if (sel.dataset.nice) return; sel.dataset.nice = 1;
  const w = document.createElement('div'); w.className = 'dd has-pop'; w.style.cssText = sel.style.cssText;
  w.innerHTML = `<button type="button" class="settings-input dd-btn" id="${esc(sel.id)}-dd" aria-haspopup="listbox" aria-expanded="false">
    <span class="dd-txt"></span><svg class="ic car"><use href="#i-chev"/></svg></button><div class="pop dd-menu" role="listbox"></div>`;
  sel.before(w); w.append(sel); sel.hidden = true;
  document.querySelectorAll(`label[for="${sel.id}"]`).forEach(l => { l.htmlFor = sel.id + '-dd'; });
  const btn = w.firstElementChild, menu = w.querySelector('.dd-menu');
  const sync = () => { btn.querySelector('.dd-txt').textContent = sel.selectedOptions[0]?.textContent || ''; btn.disabled = sel.disabled; };
  btn.onclick = () => {
    const opts = [...sel.options].filter(o => !o.hidden);
    const search = opts.length > DD_SEARCH_MIN;   // long lists (e.g. many IPs) get a search box on top
    menu.innerHTML = (search ? '<div class="dd-search"><input type="search" class="settings-input dd-q" placeholder="Search…" aria-label="Search options" autocomplete="off"></div>' : '')
      + opts.map(o => `<button type="button" class="pop-opt${o.selected ? ' on' : ''}" role="option" aria-selected="${o.selected}"
      data-v="${esc(o.value)}"${o.disabled ? ' disabled' : ''}><span class="pop-label">${esc(o.textContent)}</span><svg class="ic chk"><use href="#i-check"/></svg></button>`).join('')
      + (search ? '<div class="dd-none" hidden>No matches</div>' : '');
    togglePop(w);
    if (search && w.classList.contains('open')) menu.querySelector('.dd-q').focus();
  };
  menu.oninput = e => {
    if (!e.target.classList.contains('dd-q')) return;
    const q = e.target.value.trim().toLowerCase(); let shown = 0;
    menu.querySelectorAll('.pop-opt').forEach(o => { const hit = !q || o.textContent.toLowerCase().includes(q); o.hidden = !hit; shown += hit; });
    menu.querySelector('.dd-none').hidden = shown > 0;
  };
  menu.onkeydown = e => {   // Enter in the search box picks the first match
    if (e.key !== 'Enter' || !e.target.classList.contains('dd-q')) return;
    e.preventDefault(); menu.querySelector('.pop-opt:not([hidden]):not(:disabled)')?.click();
  };
  menu.onclick = e => {
    const o = e.target.closest('.pop-opt'); if (!o || o.disabled) return;
    togglePop(w, false); btn.focus();
    if (sel.value !== o.dataset.v) { sel.value = o.dataset.v; sel.dispatchEvent(new Event('change', {bubbles: true})); }
  };
  const val = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');
  Object.defineProperty(sel, 'value', {configurable: true, get() { return val.get.call(this); }, set(v) { val.set.call(this, v); sync(); }});
  new MutationObserver(sync).observe(sel, {childList: true, subtree: true, attributes: true, characterData: true});
  sel.addEventListener('change', sync);
  sync();
}
// Date field in the dashboard's style: a button like the dropdowns + a calendar pop-up.
// The real <input type="date"> stays (hidden) and keeps its value / min / max / change event,
// so page code reads and sets it exactly as before.
function niceDate(inp) {
  if (inp.dataset.nice) return; inp.dataset.nice = 1;
  const w = document.createElement('div'); w.className = 'dd dp has-pop';
  w.innerHTML = `<button type="button" class="settings-input dd-btn" id="${esc(inp.id)}-dp" aria-haspopup="dialog" aria-expanded="false">
    <span class="dd-txt"></span><svg class="ic"><use href="#i-cal"/></svg></button><div class="pop dp-pop" role="dialog" aria-label="Choose a date"></div>`;
  inp.before(w); w.append(inp); inp.hidden = true;
  const btn = w.firstElementChild, pop = w.querySelector('.dp-pop');
  const iso = d => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  const parse = s => { const [y, m, d] = s.split('-').map(Number); return new Date(y, m - 1, d); };
  let view, months = false;   // first day of the month on screen; months = the "pick a month" grid is showing
  const sync = () => {
    const t = btn.querySelector('.dd-txt');
    t.textContent = inp.value ? parse(inp.value).toLocaleDateString('en-GB', {day: 'numeric', month: 'short', year: 'numeric'}) : 'Pick a date';
    t.classList.toggle('muted', !inp.value);
  };
  const draw = () => {
    const today = iso(new Date()), first = new Date(view.getFullYear(), view.getMonth(), 1);
    if (months) {   // month grid for one year; ‹ › change the year
      const y = view.getFullYear(), ym = m => `${y}-${String(m + 1).padStart(2, '0')}`;
      const mOut = m => (inp.min && ym(m) < inp.min.slice(0, 7)) || (inp.max && ym(m) > inp.max.slice(0, 7));
      pop.innerHTML = `<div class="dp-head"><button type="button" class="dp-nav" data-y="-1"${inp.min && `${y - 1}-12` < inp.min.slice(0, 7) ? ' disabled' : ''} aria-label="Previous year"><svg class="ic"><use href="#i-chev"/></svg></button>
        <button type="button" class="dp-title" data-act="days">${y}</button>
        <button type="button" class="dp-nav next" data-y="1"${inp.max && `${y + 1}-01` > inp.max.slice(0, 7) ? ' disabled' : ''} aria-label="Next year"><svg class="ic"><use href="#i-chev"/></svg></button></div>
        <div class="dp-months">${[...Array(12)].map((_, m) => `<button type="button" class="dp-mon${m === view.getMonth() ? ' on' : ''}" data-mon="${m}"${mOut(m) ? ' disabled' : ''}>
          ${new Date(y, m, 1).toLocaleDateString('en-GB', {month: 'short'})}</button>`).join('')}</div>`;
      return;
    }
    const start = new Date(first); start.setDate(1 - first.getDay());   // grid starts on the Sunday before the 1st
    const out = d => (inp.min && d < inp.min) || (inp.max && d > inp.max);
    const prevOk = !inp.min || iso(new Date(view.getFullYear(), view.getMonth(), 0)) >= inp.min;
    const nextOk = !inp.max || iso(new Date(view.getFullYear(), view.getMonth() + 1, 1)) <= inp.max;
    let cells = '';
    for (let i = 0; i < 42; i++) {
      const d = new Date(start); d.setDate(start.getDate() + i); const v = iso(d);
      cells += `<button type="button" class="dp-day${d.getMonth() !== view.getMonth() ? ' other' : ''}${v === today ? ' today' : ''}${v === inp.value ? ' on' : ''}"
        data-v="${v}"${out(v) ? ' disabled' : ''}>${d.getDate()}</button>`;
    }
    pop.innerHTML = `<div class="dp-head"><button type="button" class="dp-nav" data-m="-1"${prevOk ? '' : ' disabled'} aria-label="Previous month"><svg class="ic"><use href="#i-chev"/></svg></button>
      <button type="button" class="dp-title" data-act="months" title="Choose month and year">${view.toLocaleDateString('en-GB', {month: 'long', year: 'numeric'})}<svg class="ic"><use href="#i-chev"/></svg></button>
      <button type="button" class="dp-nav next" data-m="1"${nextOk ? '' : ' disabled'} aria-label="Next month"><svg class="ic"><use href="#i-chev"/></svg></button></div>
      <div class="dp-grid">${['Su', 'Mo', 'Tu', 'We', 'Th', 'Fr', 'Sa'].map(x => `<span>${x}</span>`).join('')}${cells}</div>
      <div class="dp-foot"><button type="button" class="link" data-act="clear">Clear</button><button type="button" class="link" data-act="today"${out(today) ? ' disabled' : ''}>Today</button></div>`;
  };
  const pick = v => {
    togglePop(w, false); btn.focus();
    if (inp.value !== v) { inp.value = v; inp.dispatchEvent(new Event('change', {bubbles: true})); }
  };
  btn.onclick = () => {
    const v = inp.value || (inp.max && iso(new Date()) > inp.max ? inp.max : iso(new Date()));
    view = parse(v); view.setDate(1); months = false; draw(); togglePop(w);
  };
  pop.onclick = e => {
    e.stopPropagation();
    const b = e.target.closest('button'); if (!b || b.disabled) return;
    if (b.dataset.m) { view.setMonth(view.getMonth() + +b.dataset.m); draw(); }
    else if (b.dataset.y) { view.setFullYear(view.getFullYear() + +b.dataset.y); draw(); }
    else if (b.dataset.mon) { view.setMonth(+b.dataset.mon); months = false; draw(); }
    else if (b.dataset.act === 'months' || b.dataset.act === 'days') { months = b.dataset.act === 'months'; draw(); }
    else if (b.dataset.v) pick(b.dataset.v);
    else if (b.dataset.act === 'clear') pick('');
    else if (b.dataset.act === 'today') pick(iso(new Date()));
  };
  const val = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
  Object.defineProperty(inp, 'value', {configurable: true, get() { return val.get.call(this); }, set(v) { val.set.call(this, v); sync(); }});
  inp.addEventListener('change', sync);
  sync();
}
// Filter button with a menu of choices, plus a chip that shows the active filter:
//   [Search…………] [Filter (1) ^]     (● High ×)  Clear all
// onPick(value, clearAll) runs on every change; value 'all' = no filter, clearAll = also empty the search.
function filterMenu(title, options, onPick) {
  const dotOf = v => ['high', 'medium', 'low'].includes(v) ? `<span class="dot ${v}"></span>` : '';
  const w = document.createElement('div'); w.className = 'flt has-pop';
  w.innerHTML = `<button type="button" class="flt-btn" aria-haspopup="menu" aria-expanded="false"><svg class="ic"><use href="#i-filter"/></svg>Filter
      <span class="flt-n" hidden>1</span><svg class="ic car"><use href="#i-chev"/></svg></button>
    <div class="pop flt-menu" role="menu"><div class="pop-h">${esc(title)}</div>` +
    [['all', 'All'], ...options].map(([v, l]) => `<button type="button" class="pop-opt" role="menuitemradio" data-v="${esc(v)}">
      <span class="radio"></span>${dotOf(v)}<span class="pop-label">${esc(l)}</span><span class="cnt"></span></button>`).join('') + '</div>';
  const chips = document.createElement('div'); chips.className = 'flt-chips';
  const set = v => {
    w.querySelectorAll('.pop-opt').forEach(o => { const on = o.dataset.v === v; o.classList.toggle('on', on); o.setAttribute('aria-checked', on); });
    const o = options.find(x => x[0] === v);
    w.querySelector('.flt-n').hidden = chips.hidden = !o;
    chips.innerHTML = o ? `<button type="button" class="chip" data-x="1" title="Remove this filter">${dotOf(v)}${esc(o[1])}<span class="x">×</span></button>
      <button type="button" class="link" data-x="2">Clear all</button>` : '';
  };
  w.querySelector('.flt-btn').onclick = () => togglePop(w);
  w.querySelector('.flt-menu').onclick = e => {
    const o = e.target.closest('.pop-opt'); if (!o) return;
    set(o.dataset.v); togglePop(w, false); onPick(o.dataset.v, false);
  };
  chips.onclick = e => { const b = e.target.closest('[data-x]'); if (b) { set('all'); onPick('all', b.dataset.x === '2'); } };
  set('all');
  return {el: w, chips, set};
}
// Search box + Filter button above a table (or list): tableTools(id, [['high', 'High'], …], placeholder, 'Risk level').
// Rows carry data-f="<value>" for the filter; the search matches any text in the row.
const TT = {};
// groups: a Filter whose choices come from the rows themselves (see groupFilter), e.g. [['mitre', 'MITRE technique']]
function tableTools(id, filters = null, placeholder = 'Search…', title = 'Status', groups = null) {
  const body = $(id); if (TT[id] || !body) return;
  TT[id] = {q: '', f: 'all'};
  const bar = document.createElement('div'); bar.className = 'rep-toolbar tt-bar';
  bar.innerHTML = `<label class="rep-search"><svg class="ic"><use href="#i-search"/></svg>
      <input class="settings-input" type="search" placeholder="${esc(placeholder)}" aria-label="Search"></label>`;
  (body.closest('.tbl-wrap') || body).before(bar);
  const input = bar.querySelector('input');
  input.addEventListener('input', e => { TT[id].q = e.target.value.trim().toLowerCase(); PG[id] = 1; paginate(id); });
  if (filters) {
    const fm = filterMenu(title, filters, (v, clearAll) => {
      TT[id].f = v; if (clearAll) { input.value = ''; TT[id].q = ''; } PG[id] = 1; paginate(id); });
    bar.append(fm.el, fm.chips);
  }
  if (groups) bar.append(...groupFilter(id, groups));
  TT[id].bar = bar;
}
// Filter button for tables that also have tabs: each row says what it is in data-g="key:value|key:value"
// (a key can repeat, e.g. two MITRE techniques). Tick any number: a row needs one tick of each group it has ticks in.
const rowPairs = r => (r.dataset.g || '').split('|').filter(Boolean).map(s => [s.slice(0, s.indexOf(':')), s.slice(s.indexOf(':') + 1)]);
const rowHasAll = (r, g) => Object.entries(g).every(([k, vs]) => rowPairs(r).some(p => p[0] === k && vs.includes(p[1])));
function groupFilter(id, groups) {
  const t = TT[id]; t.g = {};
  const w = document.createElement('div'); w.className = 'flt has-pop';
  w.innerHTML = `<button type="button" class="flt-btn" aria-haspopup="menu" aria-expanded="false"><svg class="ic"><use href="#i-filter"/></svg>Filter
      <span class="flt-n" hidden></span><svg class="ic car"><use href="#i-chev"/></svg></button><div class="pop flt-menu grp" role="menu"></div>`;
  const chips = document.createElement('div'); chips.className = 'flt-chips'; chips.hidden = true;
  const redo = () => { PG[id] = 1; paginate(id); };
  w.querySelector('.flt-btn').onclick = () => togglePop(w);
  const flip = (k, v) => {   // tick / untick one choice
    const vs = (t.g[k] || []).includes(v) ? t.g[k].filter(x => x !== v) : [...(t.g[k] || []), v];
    if (vs.length) t.g[k] = vs; else delete t.g[k];
  };
  w.querySelector('.flt-menu').onclick = e => {
    e.stopPropagation();   // the menu stays open, so several can be ticked
    const o = e.target.closest('.pop-opt'); if (!o) return;
    flip(o.dataset.k, o.dataset.v); redo();
    w.querySelector(`.pop-opt[data-k="${CSS.escape(o.dataset.k)}"][data-v="${CSS.escape(o.dataset.v)}"]`)?.focus();
  };
  chips.onclick = e => { const b = e.target.closest('[data-k]'); if (!b) return; if (b.dataset.k === '*') t.g = {}; else flip(b.dataset.k, b.dataset.v); redo(); };
  t.grp = {w, chips, groups};
  return [w, chips];
}
// Rebuilds the Filter menu from the rows the tab + search leave, with how many rows each choice has
function groupMenu(id, base) {
  const t = TT[id], {w, chips, groups} = t.grp;
  w.querySelector('.flt-menu').innerHTML = groups.map(([k, title]) => {
    const n = {};
    base.forEach(r => new Set(rowPairs(r).filter(p => p[0] === k).map(p => p[1])).forEach(v => { n[v] = (n[v] || 0) + 1; }));
    (t.g[k] || []).forEach(v => { if (!(v in n)) n[v] = 0; });
    const on = v => (t.g[k] || []).includes(v);
    const lvl = v => { const i = ['High', 'Medium', 'Low'].indexOf(v); return i < 0 ? 9 : i; };   // risk levels in their own order
    const vals = Object.keys(n).sort((a, b) => lvl(a) - lvl(b) || n[b] - n[a] || a.localeCompare(b));
    return `<div class="pop-h">${esc(title)}</div>` + (vals.map(v => `<button type="button" class="pop-opt gopt ${on(v) ? 'on' : ''}" role="menuitemcheckbox"
      aria-checked="${on(v)}" data-k="${esc(k)}" data-v="${esc(v)}"><span class="box"><svg class="ic"><use href="#i-check"/></svg></span><span class="pop-label">${esc(v)}</span><span class="cnt">${n[v]}</span></button>`).join('')
      || '');
  }).filter(h => h.includes('pop-opt')).join('') || '<div class="pop-none">Nothing to filter</div>';
  const ticks = groups.flatMap(([k]) => (t.g[k] || []).map(v => [k, v]));
  w.querySelector('.flt-n').hidden = chips.hidden = !ticks.length;
  w.querySelector('.flt-n').textContent = ticks.length;
  chips.innerHTML = ticks.map(([k, v]) => `<button type="button" class="chip" data-k="${esc(k)}" data-v="${esc(v)}" title="Remove this filter">${esc(v)}<span class="x">×</span></button>`).join('')
    + (ticks.length ? '<button type="button" class="link" data-k="*">Clear all</button>' : '');   // Clear all whenever a filter is on
}
// Tabs above a table that filter its rows by data-f (e.g. All / High / Medium); counts go in .tab-n
function tabFilter(tabsId, id) {
  $(tabsId).addEventListener('click', e => {
    const b = e.target.closest('.tab'); if (!b) return;
    $(tabsId).querySelectorAll('.tab').forEach(x => x.classList.toggle('active', x === b));
    TT[id].f = b.dataset.v; PG[id] = 1; paginate(id);
  });
}
function tabCounts(tabsId, rows) {   // rows: the level of each row, e.g. ['high', 'low', …]
  $(tabsId).querySelectorAll('.tab').forEach(b => {
    b.querySelector('.tab-n').textContent = b.dataset.v === 'all' ? rows.length : rows.filter(v => v === b.dataset.v).length; });
}
// Shows one page of a table's rows (or a list's items) and the pager below it. Call it after filling the
// tbody; the page, search and filter stay the same when the data refreshes.
const PSIZE = {};   // rows per page, per table (set once, reused by tabs / search / pager)
function paginate(id, size) {
  size = PSIZE[id] = size || PSIZE[id] || 10;
  $(id).querySelector(':scope > .no-match')?.remove();
  const body = $(id), all = [...body.children].filter(r => !r.classList.contains('empty') && !r.querySelector('.empty'));
  const t = TT[id], hasF = r => (r.dataset.f || '').split(' ').includes(t.f);
  if (t) t.bar.querySelectorAll('.pop-opt:not(.gopt)').forEach(b => {
    const v = b.dataset.v; b.querySelector('.cnt').textContent = v === 'all' ? all.length : all.filter(r => (r.dataset.f || '').split(' ').includes(v)).length; });
  const base = t ? all.filter(r => (t.f === 'all' || hasF(r)) && (!t.q || `${r.textContent} ${r.dataset.search || ''}`.toLowerCase().includes(t.q))) : all;
  if (t?.grp) groupMenu(id, base);
  const rows = t?.g ? base.filter(r => rowHasAll(r, t.g)) : base;
  let pager = $(id + '-pager');
  if (!pager) {
    pager = document.createElement('div'); pager.className = 'rep-pager'; pager.id = id + '-pager';
    (body.closest('.tbl-wrap') || body).after(pager);
    pager.addEventListener('click', e => { const b = e.target.closest('button[data-p]'); if (b && !b.disabled) { PG[id] = +b.dataset.p; paginate(id, size); } });
  }
  const pages = Math.max(1, Math.ceil(rows.length / size));
  const page = PG[id] = Math.min(Math.max(1, PG[id] || 1), pages);
  all.forEach(r => { r.hidden = true; });
  rows.forEach((r, i) => { r.hidden = i < (page - 1) * size || i >= page * size; });
  pager.style.display = rows.length ? '' : 'none';
  if (rows.length) pager.innerHTML = pagerHtml((page - 1) * size + 1, Math.min(page * size, rows.length), rows.length, page, pages);
  else if (all.length) {   // everything filtered out: say so in the middle of the table
    const cols = body.closest('table')?.querySelectorAll('thead th').length;
    body.insertAdjacentHTML('beforeend', cols ? `<tr class="no-match"><td colspan="${cols}" class="empty">No matches for this search / filter</td></tr>`
      : '<div class="no-match empty">No matches for this search / filter</div>');
  }
}
const mitreTag = (t, name=true) => `<a class="mitre-tag ${t.source === 'ML model' ? 'ml' : ''}" href="${esc(t.url)}" target="_blank" rel="noopener"
  title="${esc(t.tactic)} · ${esc(t.name)}${t.estimated ? ' · Inferred: available evidence does not fully confirm this technique' : ''}"><span class="mitre-id">${esc(t.id)}</span>${name ? ` <span class="nm">${esc(t.name)}${t.estimated ? ' · Inferred' : ''}</span>` : t.estimated ? ' · Inferred' : ''}</a>`;
const pct = (v, d=1) => v == null ? '–' : (v*100).toFixed(d) + '%';
const RISK_ORDER = {high:0, medium:1, low:2};
async function api(url, opts) {
  const r = await fetch(url, opts);
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || r.statusText);
  return d;
}
const post = (url, body) => api(url, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body || {})});
const store = {
  get(k, d) { try { const v = localStorage.getItem('rs_'+k); return v === null ? d : JSON.parse(v); } catch(e) { return d; } },
  set(k, v) { try { localStorage.setItem('rs_'+k, JSON.stringify(v)); } catch(e) {} }
};
// The model's 21 flow features in plain English: [name, unit]
const FEATURE_LABELS = {
  'Flow Duration':['Flow duration','µs'],
  'Total Fwd Packets':['Packets from source','packets'],
  'Total Backward Packets':['Reply packets','packets'],
  'Total Length of Fwd Packets':['Packet data from source','bytes'],
  'Total Length of Bwd Packets':['Reply packet data','bytes'],
  'Fwd Packet Length Max':['Largest source packet','bytes'],
  'Fwd Packet Length Min':['Smallest source packet','bytes'],
  'Fwd Packet Length Mean':['Average source packet size','bytes'],
  'Bwd Packet Length Max':['Largest reply packet','bytes'],
  'Bwd Packet Length Min':['Smallest reply packet','bytes'],
  'Bwd Packet Length Mean':['Average reply packet size','bytes'],
  'Flow Bytes/s':['Flow data rate','bytes/s'],
  'Flow Packets/s':['Flow packet rate','packets/s'],
  'Fwd Packets/s':['Source packet rate','packets/s'],
  'Bwd Packets/s':['Reply packet rate','packets/s'],
  'Flow IAT Mean':['Average gap between packets','µs'],
  'Flow IAT Max':['Longest gap between packets','µs'],
  'Flow IAT Min':['Shortest gap between packets','µs'],
  'Min Packet Length':['Smallest packet','bytes'],
  'Max Packet Length':['Largest packet','bytes'],
  'Down/Up Ratio':['Reply-to-source packet ratio',''],
};
// a feature value with a readable unit (µs → ms / s, big numbers with commas)
function featVal(name, v) {
  const unit = (FEATURE_LABELS[name] || [])[1] || '';
  if (typeof v !== 'number') return String(v);
  const format = n => n.toLocaleString('en-US', {
    minimumFractionDigits: Number.isInteger(n) ? 0 : 2,
    maximumFractionDigits: 2,
  });
  if (unit === 'µs') return v >= 1e6 ? `${format(v / 1e6)} s` : v >= 1e3 ? `${format(v / 1e3)} ms` : `${format(v)} µs`;
  const n = format(v);
  return unit ? `${n} ${unit}` : n;
}
const LEVEL_HINT = {high: 'High: attack behaviour (e.g. brute force, DoS); redirected to the honeypot',
  medium: 'Medium: scanning / probing (reconnaissance), not an attack yet; monitored',
  low: 'Low: normal traffic'};
const badge = lvl => { const t = String(lvl || ''); return `<span class="badge ${esc(t)}"${LEVEL_HINT[t] ? ` title="${LEVEL_HINT[t]}"` : ''}>${esc(t.charAt(0).toUpperCase() + t.slice(1))}</span>`; };   // High / Medium / Low pill
// Copy `value` and say so next to the button that was clicked (green, gone after 3 s).
// below = put the message under the button's row instead (for a big title like the profile IP).
// Copy buttons (.ap-copy, .mt-copy-ip): dark tooltip ("Copy IP") on hover; after a click the icon
// becomes a tick and the tooltip says "Copied!" for 1.5 s. The title moves into data-ctip so the
// browser's own tooltip does not show as well.
const COPY_TICK = '<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>';
const copyState = new WeakMap();
function copyTip(b) {
  if (!b.dataset.ctip) { b.dataset.ctip = b.title || b.getAttribute('aria-label') || 'Copy'; b.removeAttribute('title'); }
}
['mouseover', 'focusin'].forEach(ev => document.addEventListener(ev, e => {
  const b = e.target.closest && e.target.closest('.ap-copy, .mt-copy-ip'); if (b) copyTip(b);
}));
function legacyCopy(value, near) {   // Clipboard API needs HTTPS; the dashboard runs on plain HTTP, so fall back to execCommand
  try {
    const ta = document.createElement('textarea');
    ta.value = value; ta.setAttribute('readonly', '');
    ta.style.position = 'fixed'; ta.style.top = '-1000px'; ta.style.opacity = '0';
    // inside a modal <dialog> the rest of the page is inert (cannot be selected), so the textarea must sit in the dialog
    const host = (near && near.closest && near.closest('dialog[open]')) || document.body;
    host.appendChild(ta); ta.focus(); ta.select(); ta.setSelectionRange(0, value.length);
    const ok = document.execCommand('copy'); host.removeChild(ta);
    if (near && near.focus) near.focus();
    return ok;
  } catch (_) { return false; }
}
async function copyNear(button, value) {
  copyTip(button);
  const st = copyState.get(button) || {html: button.innerHTML, tip: button.dataset.ctip};
  clearTimeout(st.timer); copyState.set(button, st);
  let ok = false;
  try { if (navigator.clipboard?.writeText) { await navigator.clipboard.writeText(value); ok = true; } } catch (_) {}
  if (!ok) ok = legacyCopy(value, button);   // HTTP / insecure-context fallback so copy still works and shows "Copied!"
  button.innerHTML = ok ? COPY_TICK : st.html;
  button.dataset.ctip = ok ? 'Copied!' : 'Select the text to copy it';
  button.classList.add('copied');
  st.timer = setTimeout(() => { button.innerHTML = st.html; button.dataset.ctip = st.tip; button.classList.remove('copied'); copyState.delete(button); }, 1500);
}
const copyStatusTimers = new WeakMap();
function showCopySuccess(id) {
  const node = $(id);
  if (!node) return;
  clearTimeout(copyStatusTimers.get(node));
  node.textContent = 'Copied to clipboard';
  const timer = setTimeout(() => {
    if (copyStatusTimers.get(node) !== timer) return;
    if (node.textContent === 'Copied to clipboard') node.textContent = '';
    copyStatusTimers.delete(node);
  }, 3000);
  copyStatusTimers.set(node, timer);
}

function toast(msg, kind='info') {
  const t = document.createElement('div');
  t.className = 'toast ' + kind; t.textContent = msg;
  $('toasts').appendChild(t);
  setTimeout(() => t.remove(), 4500);
}

// ─── state ─────────────────────────────────────────────────────
const S = {
  page:'monitor', traffic:[], alerts:[], httpFindings:[], stats:{}, risk:{}, system:null, eval:null, ipTable:[],
  seenTraffic:0, seenAlert: Date.now() / 1000, online:true,   // baseline = page-open time: alerts created after this pop
  readUntil: store.get('readUntil', 0), httpReadUntil: store.get('httpReadUntil', 0), readKeys: store.get('readKeys', []), popups: store.get('popups', true),
  refresh: store.get('refresh', 3000), hpSel:null, xaiIp:null, timer:null, slowTick:0, hp:[], hpCool:{}, http:[], httpCool:{},
};

const PAGES = {
  monitor:   ['Live Monitor', 'Network flows and ML risk detection'],
  classifier:['ML Classifier', 'How well the ML model works, and why'],
  honeypot:  ['Honeypot', 'Cowrie SSH honeypot sessions and redirect rules'],
  alerts:    ['Alerts', 'ML risk alerts and separate HTTP Web Attack findings'],
  reports:   ['Reports', 'Create, view and export reports for any period'],
  simulator: ['Simulator', 'Follow one attack through the ReconHive pipeline in 3D'],
  profile:   ['Attacker Profile', 'Everything one source IP did, in time order'],
  mitre:     ['MITRE ATT&CK', 'Observed attacker behaviour mapped to ATT&CK tactics and techniques'],
  ipmgr:     ['IP Manager', 'Every IP seen · block, whitelist or release any of them'],
  xai:       ['Explainable ML', 'Why the model rated each flow'],
  settings:  ['Settings', 'Display, alerts, IP reputation and system status'],
};

// Each page has its own address, e.g. http://localhost:5000/live-monitor (app.py serves them all)
const PATHS = {monitor:'live-monitor', classifier:'ml-classifier', xai:'explainable-ai', alerts:'alerts',
  honeypot:'honeypot', ipmgr:'ip-manager', map:'attack-map', profile:'attacker-profile', mitre:'mitre-attack', reports:'reports', simulator:'simulator', settings:'settings'};
const pageFromPath = () => Object.keys(PATHS).find(k => '/' + PATHS[k] === location.pathname);

function goTo(page, push=true) {
  if (page === 'map') page = 'monitor';   // the attack map is part of Live Monitor
  if (page !== 'profile' && S.apOpen) apDrawer(false);
  if (page !== 'mitre' && S.mtOpen) mtDrawer(false);
  if (page !== 'alerts' && S.alOpen) alDrawer(null);
  if (page !== 'ipmgr') {
    if (S.ipManageOpen) closeIpManage();
    if (S.ipModal) ipModal(false);
  }
  if (S.page && S.page !== page)   // a sidebar click: one "200 GET /page" line in the server terminal (first load is logged by itself)
    fetch('/api/page-view', {method: 'POST', headers: {'Content-Type': 'application/json'},
                             body: JSON.stringify({path: '/' + PATHS[page]})}).catch(() => {});
  S.page = page;
  const path = '/' + PATHS[page];
  if (location.pathname !== path) history[push ? 'pushState' : 'replaceState']({page}, '', path);
  document.querySelectorAll('.nav-item').forEach(n => n.classList.toggle('active', n.dataset.page === page));
  document.querySelectorAll('.page').forEach(p => p.classList.toggle('active', p.id === 'page-' + page));
  $('page-title').textContent = PAGES[page][0];
  $('page-sub').textContent = PAGES[page][1];
  document.querySelectorAll('#topbar-tools > [data-page]').forEach(t => { t.hidden = !t.dataset.page.split(' ').includes(page); });
  store.set('page', page);
  loadPage(page);
  renderBadges();
}
document.querySelectorAll('.nav-item').forEach(n => n.addEventListener('click', () => goTo(n.dataset.page)));
window.addEventListener('popstate', () => { const p = pageFromPath(); if (p) goTo(p, false); });   // browser back / forward

// ─── light / dark mode ─────────────────────────────────────────
const currentTheme = () => document.documentElement.dataset.theme ||
  (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
function showThemeButton() {
  const light = currentTheme() === 'light';
  $('btn-theme').innerHTML = `<svg class="ic"><use href="#i-${light ? 'moon' : 'sun'}"/></svg>`;
  $('btn-theme').title = light ? 'Switch to dark mode' : 'Switch to light mode';
}
$('btn-theme').onclick = () => {
  const next = currentTheme() === 'light' ? 'dark' : 'light';
  document.documentElement.dataset.theme = next;
  store.set('theme', next);
  $('sel-theme').value = next;   // keep the Settings dropdown in step with the top-bar button
  showThemeButton();
};
showThemeButton();

// ─── sidebar collapse ──────────────────────────────────────────
function setSidebar(collapsed) {
  $('sidebar').classList.toggle('collapsed', collapsed);
  $('sb-toggle').title = collapsed ? 'Expand sidebar' : 'Collapse sidebar';
  store.set('sidebar', collapsed);
}
// on a phone the sidebar is a slide-in menu: the same buttons close it instead of collapsing it
$('sb-toggle').onclick = () => onPhone() ? setMobileNav(false) : setSidebar(!$('sidebar').classList.contains('collapsed'));
$('sb-collapse').onclick = () => onPhone() ? setMobileNav(false) : setSidebar(true);
setSidebar(store.get('sidebar', false));

// Phone (≤ 760 px): the sidebar becomes a slide-in menu (☰ button in the top bar), always with labels
const mobileMq = matchMedia('(max-width:760px)');
function onPhone() { return mobileMq.matches; }   // phone: open boxes without focusing a field (no keyboard pop-up)
function setMobileNav(open) {
  document.body.classList.toggle('nav-open', open);
  $('mob-menu').setAttribute('aria-expanded', String(open));
}
function applyMobileLayout() {
  if (mobileMq.matches) $('sidebar').classList.remove('collapsed');   // the slide-in menu shows full labels
  else { setMobileNav(false); $('sidebar').classList.toggle('collapsed', store.get('sidebar', false)); }
}
$('mob-menu').onclick = () => setMobileNav(!document.body.classList.contains('nav-open'));
$('sb-backdrop').onclick = () => setMobileNav(false);
document.querySelectorAll('.sidebar .nav-item').forEach(n => n.addEventListener('click', () => setMobileNav(false)));
mobileMq.addEventListener('change', applyMobileLayout);
applyMobileLayout();

// ─── clock ─────────────────────────────────────────────────────
setInterval(() => { $('clock').textContent = new Date().toLocaleTimeString('en-GB'); }, 1000);

// ─── core polling ──────────────────────────────────────────────
async function poll() {
  try {
    const [traffic, alerts, stats, risk, hp, http, httpFindings] = await Promise.all([
      api('/api/traffic?limit=200'), api('/api/alerts?limit=200'), api('/api/stats'), api('/api/risk-summary'),
      api('/api/honeypot-notifications').catch(() => S.hp),   // own catch: a honeypot hiccup never breaks the core poll
      api('/api/http-notifications').catch(() => S.http),     // HTTP Web Attack pop-ups
      api('/api/http-findings?limit=200').then(data => data.rows).catch(() => S.httpFindings)
    ]);
    S.traffic = traffic; S.alerts = alerts; S.stats = stats; S.risk = risk; S.hp = hp; S.http = http;
    S.httpFindings = httpFindings;   // include HTTP alerts in the sidebar on every page
    setOnline(true);
    ingest();
    renderBadges();
    if (++S.slowTick % 4 === 1) loadSystem();
    loadPage(S.page, true);
  } catch (e) { setOnline(false); }
  S.timer = setTimeout(poll, S.refresh);
}
function setOnline(on) {
  if (S.online === on) return;
  S.online = on;
  renderStatus();
  if (!on) toast('Lost connection to Flask backend', 'high');
}
// one status line: Online (green) · Capture Off (amber) · Offline (red)
function renderStatus() {
  const level = !S.online ? 'off' : S.capturing === false ? 'warn' : S.capturing ? 'ok' : 'wait';
  const text = {off: 'Offline', warn: 'Capture Off', ok: 'Online', wait: 'Connecting…'}[level];
  for (const id of ['status-dot', 'status-txt']) {
    $(id).classList.toggle('off', level === 'off');
    $(id).classList.toggle('warn', level === 'warn');
  }
  $('status-txt').textContent = text;
  $('sb-status').title = {off: 'The dashboard cannot reach the Python backend',
    warn: 'Backend is running, but packet capture is off: no traffic is being analysed',
    ok: 'Backend running and capturing traffic', wait: 'Checking…'}[level];
}

async function loadSystem() {
  try {
    S.system = await api('/api/system');
    const s = S.system;
    const cap = s.capture || {};
    S.capturing = !!cap.running; renderStatus();
  } catch (e) {}
}

// new alerts → pop-up toasts: any alert created AFTER the page was opened pops (even on the first poll);
// alerts that already existed when the page opened do not (seenAlert starts at the page-open time).
function ingest() {
  if (S.popups) S.alerts.filter(a => a.ts > S.seenAlert && a.risk_level !== 'low').reverse()
    .forEach(a => toast(`${a.risk_level.toUpperCase()}: ${a.message}`, a.risk_level));
  if (S.alerts.length) S.seenAlert = Math.max(S.seenAlert, S.alerts[0].ts);
  ingestHoneypot();
  ingestHttp();
}

// HTTP Web Attack pop-ups: a red WARNING when the HTTP detector flags a request (SQLi / XSS / path
// traversal / command injection). Dedup by the monotonic finding id (each pops once); 60 s cooldown
// per source IP + attack type. Gated by the Dashboard Pop-up setting. Separate from ML risk alerts.
function ingestHttp() {
  const ev = S.http || [];
  const maxId = ev.reduce((m, e) => Math.max(m, e.id), S.httpSeenId || 0);
  if (S.httpSeenId === undefined) { S.httpSeenId = maxId; return; }   // first poll: adopt baseline, don't pop old findings
  if (S.popups) ev.filter(e => e.id > S.httpSeenId).sort((a, b) => a.id - b.id).forEach(e => {
    const key = e.src_ip + '|' + e.subtype, now = Date.now() / 1000;
    if (S.httpCool[key] && now - S.httpCool[key] < 60) return;        // 60 s per source-IP + attack-type cooldown
    S.httpCool[key] = now;
    toast(`Web Attack: ${e.subtype} from ${e.src_ip}`, 'high');
  });
  S.httpSeenId = maxId;   // advance past every seen finding (even cooldown-skipped) → never re-pops
}

// Honeypot pop-ups: INFO when a new IP connects, WARNING on a login (failed/accepted). Dedup by the
// monotonic event id (each row pops once, never again on re-poll); 60 s cooldown per source IP + type.
// Gated by the same Dashboard Pop-up setting (S.popups). Separate from ML risk alerts; LOW flows and
// individual honeypot commands are never popped.
function ingestHoneypot() {
  const ev = S.hp || [];
  const maxId = ev.reduce((m, e) => Math.max(m, e.id), S.hpSeenId || 0);
  if (S.hpSeenId === undefined) { S.hpSeenId = maxId; return; }   // first poll: adopt baseline, don't pop pre-existing events
  if (S.popups) ev.filter(e => e.id > S.hpSeenId).sort((a, b) => a.id - b.id).forEach(e => {
    const key = e.src_ip + '|' + e.kind, now = Date.now() / 1000;
    if (S.hpCool[key] && now - S.hpCool[key] < 60) return;        // 60 s per source-IP + type cooldown
    S.hpCool[key] = now;
    toast(hpMsg(e), e.kind === 'connect' ? 'info' : 'medium');    // connect = INFO (cyan), login = WARNING (amber)
  });
  S.hpSeenId = maxId;   // advance past every seen event (even cooldown-skipped) → never re-pops
}
function hpMsg(e) {
  const u = e.user ? ` (user: ${e.user})` : '';   // username only — the attempted password is never shown
  return e.kind === 'connect' ? `Honeypot: ${e.src_ip} connected`
       : e.kind === 'login_failed' ? `Honeypot: login failed — ${e.src_ip}${u}`
       : `Honeypot: login accepted — ${e.src_ip}${u}`;
}

const COLORS = {low:'var(--risk-low)', medium:'var(--risk-medium)', high:'var(--risk-high)'};   // chart marks (see --risk-* in shared.css)

// an alert is read once opened, or when "Mark all read" moved readUntil past it
const alKey = a => `${a.ts}|${a.src_ip}`;
const isRead = a => a.ts <= S.readUntil || S.readKeys.includes(alKey(a));
function renderBadges() {
  // only Alerts gets a badge: how many alerts you haven't read yet
  const unread = S.alerts.filter(a => !isRead(a)).length + (S.httpFindings || []).filter(a =>
    !(a.ts <= (S.httpReadUntil || 0) || S.readKeys.includes(`http:${a.id}`))).length;
  $('alert-count').textContent = unread || '';
}

// ─── page loaders (each page.js adds its own: loaders.<page> = …) ───
const loaders = {};
let loading = {};
async function loadPage(page, bg=false) {
  if (loading[page]) return;
  loading[page] = true;
  try { await loaders[page](bg); } catch (e) { if (!bg) toast('Failed to load: ' + e.message, 'high'); }
  loading[page] = false;
}

// ─── start-up: shared.html calls this after every page.js has been loaded ───
function startDashboard() {
  // ─── search + filter for every data table ──────────────────────
  const RISKS = [['high', 'High'], ['medium', 'Medium'], ['low', 'Low']];
  tableTools('alerts-list', null, 'Search IP, attack type or action…', '', [['risk', 'ML risk level'], ['type', 'Attack type'], ['act', 'What happened']]);   // source tabs supply their own filter groups
  tableTools('hp-body', [['in', 'Logged in'], ['brute', 'Brute-forcing'], ['conn', 'Connected']], 'Search IP…', 'Session');
  tableTools('retrain-history', [['done', 'Updated'], ['idle', 'No new data'], ['rejected', 'Not deployed'], ['error', 'Failed']], 'Search date, result…');
  tableTools('mt-body', null, 'Search technique, tactic, evidence…', '', [['source', 'Detection Source'], ['tactic', 'Tactic'], ['technique', 'Technique']]);
  tableTools('mt-unmapped', null, 'Search commands…');
  tableTools('ap-list', null, 'Search IP, country, attack type…', '', [['type', 'Attack type'], ['loc', 'Location'], ['hp', 'Honeypot']]);   // risk = the tabs
  tableTools('ip-body', null, 'Search IP, reason…', '', [['risk', 'Risk level'], ['why', 'Reason']]);   // status = the tabs
  document.querySelectorAll('select.settings-input').forEach(niceSelect);
  document.querySelectorAll('input[type=date].settings-input').forEach(niceDate);

  // ─── boot ──────────────────────────────────────────────────────
  loadSystem().then(() => {
    const p = pageFromPath() || location.hash.slice(1) || store.get('page', 'monitor');
    goTo(PAGES[p] ? p : 'monitor', false);
    poll();
  });
}
