// ML Classifier page - fills page.html with data from routes.py (shared helpers are in src/shared/shared.js)
// ─── CLASSIFIER ────────────────────────────────────────────────
function renderClassifier(rt) {
  const e = S.eval;
  if (e) {
    const cmpSub = $('ml-cmp-sub');   // the model-comparison card is hidden per supervisor; its data stays in the backend
    if (cmpSub) cmpSub.textContent = `Why Random Forest was selected · ${(e.tuning || {}).cv || 3}-fold CV on the training data`;
    $('model-warning').innerHTML = e.accuracy < 0.7 ? `<div class="notice" style="border-color:var(--red);background:var(--red-dim)"><svg class="ic" style="color:var(--red)"><use href="#i-alert"/></svg>
      <div>Model accuracy is ${pct(e.accuracy, 2)} after the last retrain (${esc(e.last_retrained || '')}). Predictions may be unreliable —
      rerun <code>py -3.13 src/detect/ml_classifier/train_model.py</code> to restore the original model.</div></div>` : '';
    const labels = ['Low', 'Medium', 'High'], cm = e.confusion_matrix || [];
    renderConfusion(cm, labels);
    const cr = e.class_report || {};
    $('class-report').innerHTML = labels.filter(l => cr[l]).map(l => `<tr><td style="color:var(--txt)">${l}</td>
      <td>${pct(cr[l].precision, 2)}</td><td>${pct(cr[l].recall, 2)}</td><td>${pct(cr[l]['f1-score'], 2)}</td><td>${fmt(cr[l].support)}</td></tr>`).join('');
    renderMlStats(e, cr);
    renderRocCurve(e.roc);
    const hi = cr.High || cr.high;   // plain-words note on the weakest number
    $('ml-weak-note').textContent = hi && hi.precision < 0.95 ? `High-risk precision (${pct(hi.precision, 2)}) is lower than the other levels: some normal flows get rated High (false High alerts), mostly Low → High in the confusion matrix.` : '';
    const cmp = e.comparison || [];
    renderOverview(e, cmp);
    renderImportance(e.feature_importance); renderAttackTypes(e.attack_types);
  }
  if (rt) {
    const showRetrainNotice = rt.status === 'running' || rt.status === 'error';
    $('retrain-notice').hidden = !showRetrainNotice;
    $('retrain-msg').innerHTML = !showRetrainNotice ? ''
      : rt.status === 'running' ? `<span class="dots"><i></i><i></i><i></i></span>${esc(rt.message)}` : esc(rt.message);
    $('ml-open-retrain').firstChild.textContent = rt.status === 'running' ? 'Retraining…' : 'Retraining';
    for (const id of ['btn-retrain']) {
      $(id).disabled = rt.status === 'running';
      $(id).textContent = rt.status === 'running' ? 'Retraining…' : 'Retrain now';
    }
    $('tg-autoretrain').checked = !!rt.auto_enabled;
    if (S.retraining && rt.status !== 'running') {
      S.retraining = false; S.eval = null; loadPage('classifier');
      toast(rt.message, rt.status === 'error' ? 'high' : 'ok');
    }
  }
}
// Final model performance: 4 headline numbers of the deployed model on the test set
function renderMlStats(e, cr) {
  const med = cr.Medium || {}, auc = (e.roc || {}).macro_auc;
  const stats = [
    ['Accuracy', e.accuracy, '% of test flows rated correctly'],
    ['Macro F1', e.f1_macro, 'Precision + recall combined, all 3 levels'],
    ['Medium F1', med['f1-score'], 'Precision + recall combined, Medium (reconnaissance) only'],
    ['Macro ROC-AUC', auc, 'How well the 3 levels are separated (100% = perfect)'],
  ];
  $('ml-stats').innerHTML = stats.map(([k, v, tip]) => `<div class="ml-stat" title="${esc(tip)}">
    <b>${v == null ? '–' : pct(v, 2)}</b><span>${k}</span></div>`).join('');
  $('ml-final-note').textContent = `Final test evaluation · ${fmt(e.test_size)} flows` + (e.trained_at ? ` · trained ${e.trained_at.slice(0, 16)}` : '');
}

// ROC curve: one line per risk level (log scale on the false-alarm axis, where the differences are)
function renderRocCurve(roc) {
  const box = $('roc'); if (!roc || !roc.curves) return;
  const key = JSON.stringify(roc.macro_auc) + box.clientWidth;
  if (box.dataset.key === key) return;   // redraw only when the data or width changes (keeps the tooltip)
  box.dataset.key = key;
  const W = 456, H = 312, L = 60, R = 22, T = 10, B = 46, lo = 1e-5;   // wider L / taller B so the axis titles clear the tick labels
  const x = f => L + (Math.log10(Math.max(f, lo)) - Math.log10(lo)) / -Math.log10(lo) * (W - L - R);
  const y = t => T + (1 - t) * (H - T - B);
  const colour = {Low: 'var(--risk-low)', Medium: 'var(--risk-medium)', High: 'var(--risk-high)'};
  let g = '<g class="grid">' + [1e-5, 1e-4, 1e-3, 1e-2, 1e-1, 1].map(f => `<line x1="${x(f)}" x2="${x(f)}" y1="${T}" y2="${H - B}"/>`).join('')
    + [0, .25, .5, .75, 1].map(t => `<line x1="${L}" x2="${W - R}" y1="${y(t)}" y2="${y(t)}"/>`).join('') + '</g>';
  const ticks = [[1e-5, '0.001%'], [1e-4, '0.01%'], [1e-3, '0.1%'], [1e-2, '1%'], [1e-1, '10%'], [1, '100%']];
  g += ticks.map(([f, t], i) => `<text class="ax" x="${x(f)}" y="${H - B + 14}" text-anchor="${i ? 'middle' : 'start'}">${t}</text>`).join('');   // first tick left-aligned so "0.001%" clears the "0%" y-label
  g += [0, .25, .5, .75, 1].map(t => `<text class="ax" x="${L - 6}" y="${y(t) + 4}" text-anchor="end">${t * 100}%</text>`).join('');
  g += `<text class="ax" x="${L + (W - L - R) / 2}" y="${H - 8}" text-anchor="middle">False Positive Rate (FPR)</text>`;
  g += `<text class="ax" transform="translate(16 ${T + (H - T - B) / 2}) rotate(-90)" text-anchor="middle">True Positive Rate (TPR)</text>`;
  const order = ['Low', 'Medium', 'High'].filter(k => roc.curves[k]).map(k => [k, roc.curves[k]]);
  order.forEach(([cls, c]) => {
    const pts = c.fpr.map((f, i) => `${x(f).toFixed(1)},${y(c.tpr[i]).toFixed(1)}`).join(' ');
    g += `<polyline points="${pts}" fill="none" stroke="${colour[cls] || 'var(--v1)'}" stroke-width="2"
      data-tip="<b>${cls}</b> · AUC ${pct(c.auc, 2)}"/>`;
  });
  const legend = order.map(([cls, c]) => `<span><i class="key" style="background:${colour[cls]}"></i>${cls} <b>${pct(c.auc, 2)}</b></span>`).join('');
  box.innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="ROC curve per risk level">${g}</svg><div class="roc-legend">${legend}</div>`;
  chartTips(box);
}

// ─── charts (SVG) ─ colours: --v1..--v3 categorical, --v1 ramp for magnitude ───
// Marks carry data-tip; one tooltip per chart follows the pointer.
function chartTips(box) {
  let tip = box.querySelector('.roc-tip');
  if (!tip) { tip = document.createElement('div'); tip.className = 'roc-tip'; box.appendChild(tip); }
  box.onmousemove = ev => {
    const m = ev.target.closest('[data-tip]');
    if (!m) { tip.style.display = 'none'; return; }
    tip.innerHTML = m.dataset.tip; tip.style.display = 'block';
    const r = box.getBoundingClientRect(), x = ev.clientX - r.left, y = ev.clientY - r.top;
    tip.style.left = Math.min(x + 14, r.width - tip.offsetWidth - 4) + 'px';
    tip.style.top = Math.max(0, y - tip.offsetHeight - 10) + 'px';
  };
  box.onmouseleave = () => { tip.style.display = 'none'; };
}

const ATTACK_TECHNIQUE = {PortScan: 'T1595', Infiltration: 'T1046', 'Brute Force': 'T1110', DoS: 'T1499', DDoS: 'T1499',
  'Web Attack': 'T1190', Heartbleed: 'T1190', Bot: 'T1071.001'};   // same as mitre_map.py
function renderAttackTypes(a) {
  if (!a) return;
  const configured = Object.keys(ATTACK_TECHNIQUE);
  const evaluated = new Set(a.types || []);
  const missing = configured.filter(type => !evaluated.has(type));
  $('at-coverage').textContent = `${configured.length} attack types configured · ${configured.length - missing.length} included in this evaluation`;
  $('at-unevaluated').hidden = !missing.length;
  $('at-unevaluated').textContent = missing.length
    ? `${missing.join(' and ')} ${missing.length === 1 ? 'has' : 'have'} no results in this evaluation.` : '';
  const pp = v => (v * 100).toFixed(2) + '%';
  $('at-note').textContent = `Tested on ${fmt(a.test_attacks)} attack flows · Accuracy ${pp(a.accuracy)} · Macro F1 ${pp(a.f1_macro)}`;
  $('at-body').innerHTML = a.types.map(t => { const r = a.per_type[t], tid = ATTACK_TECHNIQUE[t];
    return `<tr><td style="font-family:var(--font-body);color:var(--txt)">${esc(t)}</td>
      <td>${tid ? `<a class="mitre-tag ml" href="https://attack.mitre.org/techniques/${tid.replace('.', '/')}/" target="_blank" rel="noopener">${tid}</a>` : '<span class="muted">normal traffic</span>'}</td>
      <td>${pp(r.precision)}</td><td>${pp(r.recall)}</td><td${r.f1 < 0.7 ? ' class="ml-weak" title="Weak: few test flows of this type"' : ''}>${pp(r.f1)}</td><td>${fmt(r.support)}</td></tr>`; }).join('');
  const e2e = a.end_to_end;   // both models together: of the flows the risk model flagged, how many got the right attack type
  $('ml-combined-performance').hidden = !e2e;
  if (e2e) {
    $('e2e-note').textContent = `${pp(e2e.correct)} of ${fmt(e2e.flagged)} flows flagged as Medium or High were assigned the correct attack type.`;
  }
}

function renderConfusion(cm, labels) {
  if (!cm.length) return;
  const key = JSON.stringify(cm);   // the page refreshes every few seconds: redraw only when the numbers change,
  if ($('cm').dataset.key === key) return;   // so a hover tooltip stays open
  $('cm').dataset.key = key;
  const W = 455, H = 330, L = 100, T = 26, B = 40, R = 8, cw = (W - L - R) / 3, ch = (H - T - B) / 3;
  let g = labels.map((l, j) => `<text class="lbl" x="${L + cw * (j + .5)}" y="${T - 9}" text-anchor="middle">${l}</text>`).join('');
  g += labels.map((l, i) => `<text class="lbl" x="${L - 10}" y="${T + ch * (i + .5) + 4}" text-anchor="end">${l}</text>`).join('');
  g += `<text class="lbl" x="${L + (W - L - R) / 2}" y="${H - 13}" text-anchor="middle">Predicted class</text>`;
  g += `<text class="lbl" transform="translate(26 ${T + (H - T - B) / 2}) rotate(-90)" text-anchor="middle">Actual class</text>`;
  cm.forEach((row, i) => {
    const tot = row.reduce((a, b) => a + b, 0) || 1;
    row.forEach((v, j) => {
      const p = v / tot, dark = p > .5, x0 = L + cw * j, y0 = T + ch * i;
      const pt = v && p < .00005 ? '<0.01%' : (p * 100).toFixed(2) + '%';
      g += `<g data-tip="Actual <b>${labels[i]}</b> → predicted <b>${labels[j]}</b><br>${fmt(v)} flows · ${pt} of ${labels[i]}">
        <rect x="${x0 + 1}" y="${y0 + 1}" width="${cw - 2}" height="${ch - 2}" rx="4" fill="var(--v1)" fill-opacity="${(0.07 + p * 0.9).toFixed(3)}"/>
        <text x="${x0 + cw / 2}" y="${y0 + ch / 2 - 2}" text-anchor="middle" style="fill:${dark ? '#fff' : 'var(--txt)'};font-size:14px;font-weight:600">${fmt(v)}</text>
        <text x="${x0 + cw / 2}" y="${y0 + ch / 2 + 15}" text-anchor="middle" style="fill:${dark ? '#fff' : 'var(--txt2)'};font-size:10.5px">${pt}</text></g>`;
    });
  });
  $('cm').innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Confusion matrix">${g}</svg>`;
  chartTips($('cm'));
}

function renderImportance(fi) {
  if (!fi) return;
  const items = Object.entries(fi).sort((a, b) => b[1] - a[1]);
  const W = Math.max(360, $('fi-chart').clientWidth || 760), rowH = 19, L = 190, R = 56, T = 4, B = 26, H = T + items.length * rowH + B, max = items[0][1];
  const key = W + JSON.stringify(items);   // redraw only when the data or width changes, so a tooltip stays open
  if ($('fi-chart').dataset.key === key) return;
  $('fi-chart').dataset.key = key;
  const x = v => L + v / max * (W - L - R);
  const step = max > .08 ? .02 : .01, ticks = [];
  for (let t = 0; t <= max + 1e-9; t += step) ticks.push(+t.toFixed(2));
  let g = '<g class="grid">' + ticks.map(t => `<line x1="${x(t)}" x2="${x(t)}" y1="${T}" y2="${H - B}"/>`).join('') + '</g>';
  g += ticks.map(t => `<text x="${x(t)}" y="${H - B + 14}" text-anchor="middle">${Math.round(t * 100)}%</text>`).join('');
  items.forEach(([name, v], i) => {
    const y = T + i * rowH + 3, h = rowH - 6, w = Math.max(1, x(v) - L), r = Math.min(3, w);
    const nice = (FEATURE_LABELS[name] || [name])[0];   // plain name; the dataset name is in the tooltip
    g += `<text class="lbl" x="${L - 8}" y="${y + h - 2}" text-anchor="end">${esc(nice)}</text>`;
    g += `<path d="M${L},${y} h${w - r} a${r},${r} 0 0 1 ${r},${r} v${h - 2 * r} a${r},${r} 0 0 1 -${r},${r} h-${w - r} z" fill="var(--v1)"
      data-tip="<b>#${i + 1} ${esc(nice)}</b><br>${esc(name)} · importance ${(v * 100).toFixed(2)}%"/>`;
    g += `<text class="val" x="${L + w + 6}" y="${y + h - 2}">${(v * 100).toFixed(2)}%</text>`;
  });
  $('fi-chart').innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Feature importance of the 21 flow features">${g}</svg>`;
  chartTips($('fi-chart'));
}

// Save PNG: copies the chart with its current colours (light or dark) onto a canvas, 2× for print
async function saveChartPng(box, name, title) {
  const svg = box.querySelector('svg'); if (!svg) return;
  const clone = svg.cloneNode(true), src = svg.querySelectorAll('*'), dst = clone.querySelectorAll('*');
  const props = ['fill', 'fill-opacity', 'stroke', 'stroke-width', 'stroke-dasharray', 'opacity', 'font-family', 'font-size', 'font-weight'];
  src.forEach((el, i) => { const cs = getComputedStyle(el); props.forEach(p => dst[i].style.setProperty(p, cs.getPropertyValue(p))); });
  clone.querySelectorAll('[id^="roc-d"], #roc-x, #roc-hit').forEach(n => n.remove());   // hover helpers
  const vb = svg.viewBox.baseVal, legend = box.querySelector('.roc-legend');
  const scale = 2, pad = 24, head = 34, lineH = 20, font = getComputedStyle(document.body).fontFamily;
  const cv = document.createElement('canvas'), ctx = cv.getContext('2d'), rootCs = getComputedStyle(document.documentElement);
  // legend items laid out in lines that wrap at the chart width
  const items = [], lines = [[]];
  ctx.font = `12px ${font}`;
  if (legend) legend.querySelectorAll('span').forEach(sp => {
    const key = sp.querySelector('.key'), text = sp.textContent.trim();
    const w = (key ? 18 : 0) + ctx.measureText(text).width, line = lines[lines.length - 1];
    const used = line.reduce((a, it) => a + it.w + 20, 0);
    if (line.length && used + w > vb.width) lines.push([]);
    lines[lines.length - 1].push({key: key && getComputedStyle(key).backgroundColor, text, w});
  });
  const foot = legend ? lines.length * lineH + 10 : 0;
  cv.width = (vb.width + pad * 2) * scale; cv.height = (vb.height + pad * 2 + head + foot) * scale;
  ctx.scale(scale, scale);
  ctx.fillStyle = getComputedStyle(box.closest('.card')).backgroundColor; ctx.fillRect(0, 0, cv.width, cv.height);
  ctx.fillStyle = rootCs.getPropertyValue('--txt'); ctx.font = `600 15px ${font}`;
  ctx.fillText(title, pad, pad + 12);
  clone.setAttribute('width', vb.width); clone.setAttribute('height', vb.height);
  const url = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(clone)], {type: 'image/svg+xml'}));
  const img = new Image();
  await new Promise((ok, fail) => { img.onload = ok; img.onerror = fail; img.src = url; });
  ctx.drawImage(img, pad, pad + head, vb.width, vb.height);
  URL.revokeObjectURL(url);
  ctx.font = `12px ${font}`;
  if (legend) lines.forEach((line, n) => {
    let lx = pad; const ly = pad + head + vb.height + 20 + n * lineH;
    line.forEach(it => {
      if (it.key) { ctx.fillStyle = it.key; ctx.fillRect(lx, ly - 5, 12, 4); lx += 18; }
      ctx.fillStyle = rootCs.getPropertyValue('--txt2'); ctx.fillText(it.text, lx, ly);
      lx += it.w - (it.key ? 18 : 0) + 20;
    });
  });
  cv.toBlob(b => { const a = document.createElement('a'); a.href = URL.createObjectURL(b); a.download = name + '.png'; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); });
}
document.addEventListener('click', e => {
  const b = e.target.closest('[data-save]'); if (!b) return;
  saveChartPng($(b.dataset.save), b.dataset.name, b.closest('.card').querySelector('.card-title').textContent)
    .then(() => toast('Chart saved as ' + b.dataset.name + '.png', 'ok')).catch(() => toast('Could not save the chart', 'high'));
});

// ROC curve: log-scale FPR, one line per class, crosshair + tooltip on hover
$('ml-open-retrain').onclick = () => {
  $('ml-retrain-view').hidden = false;
  $('ml-retrain-view').classList.add('open');
  showDetail('page-classifier', true);
  $('ml-retrain-title').focus({preventScroll:true});
};
$('ml-retrain-back').onclick = () => {
  $('ml-retrain-view').hidden = true;
  $('ml-retrain-view').classList.remove('open');
  showDetail('page-classifier', false);
  $('ml-open-retrain').focus({preventScroll:true});
};
$('btn-retrain').onclick = async () => {
  try { const r = await post('/api/retrain'); toast(r.message, 'info'); S.retraining = true; loadPage('classifier', true); }
  catch (e) { toast(e.message, 'high'); }
};
$('tg-autoretrain').onchange = async e => {
  try { await post('/api/retrain/auto', {enabled:e.target.checked, interval_h:24}); toast('Auto-retrain ' + (e.target.checked ? 'enabled' : 'disabled'), 'info'); }
  catch (err) { toast(err.message, 'high'); }
};

// overview: the 3 algorithms' F1 + the 5 most important features, as simple bars
function renderOverview(e, cmp) {
  const s = S.system || {};
  // model selection: the 3 algorithms side by side, best value per column in green, the deployed one marked
  const rows = [...cmp].sort((a, b) => b.f1_macro - a.f1_macro), best = k => Math.max(...cmp.map(c => c[k]));
  const g = (v, b) => v === b ? ' class="ml-best"' : '';
  // the deployed algorithm shows the results of the model in use (from the last training); the others their test results
  const full = e.full_training || e;   // after a retrain: the numbers from train_model.py, so all 3 rows used the same data
  const ma = (full.class_report || {})['macro avg'] || {};
  const shown = rows.map(c => c.selected && !c.basis ? {...c, accuracy: full.accuracy, precision: ma.precision ?? c.precision, recall: ma.recall ?? c.recall, f1_macro: full.f1_macro} : c)
    .sort((a, b) => b.f1_macro - a.f1_macro);
  // after a retrain: one extra row on top for the model in use now (the 3 rows below stay the fair comparison)
  const cur = e.full_training && rows.length ? {...(rows.find(c => c.selected) || rows[0]), retrained: true, accuracy: e.accuracy,
    precision: ((e.class_report || {})['macro avg'] || {}).precision, recall: ((e.class_report || {})['macro avg'] || {}).recall, f1_macro: e.f1_macro} : null;
  const all = cur ? [cur, ...shown] : shown;
  const top = k => Math.max(...all.map(c => c[k] ?? 0));
  const label = c => c.retrained ? ' (retrained) <span class="badge low">Selected</span>' : c.selected ? (cur ? '' : ' <span class="badge low">Selected</span>') : '';
  const ovCmp = $('ov-cmp');   // comparison table removed from the UI (supervisor); guard so the rest still renders
  if (ovCmp) ovCmp.innerHTML = all.map(c => `<tr class="${(cur ? c.retrained : c.selected) ? 'ml-deployed' : ''}">
      <td>${esc(c.algorithm)}${label(c)}</td>
      ${['accuracy', 'f1_macro'].map(k => `<td${g(c[k], top(k))}>${pct(c[k], 2)}</td>`).join('')}</tr>`).join('');
  const pick = cmp.find(c => c.selected) || rows[0] || {algorithm: (s.model || 'Random Forest').replace('Classifier', ''), f1_macro: e.f1_macro};
  $('ov-cur-name').textContent = pick.algorithm;
  const bp = (e.tuning || {}).best_params || {}, nf = Object.keys(e.feature_importance || {}).length || 21;
  $('ov-cur-name').title = /forest/i.test(pick.algorithm) && bp.n_estimators
    ? `${bp.n_estimators} trees · Max depth ${bp.max_depth} · ${nf} features`
    : `${nf} features`;
  const fi = Object.entries(e.feature_importance || {}).sort((a, b) => b[1] - a[1]).slice(0, 5), max = fi.length ? fi[0][1] : 1;
  const featureBox = $('ov-fi'), featureKey = JSON.stringify(fi);
  if (featureBox.dataset.importanceKey !== featureKey) {
    featureBox.dataset.importanceKey = featureKey;
    featureBox.innerHTML = fi.map(([name, v], i) => `<div class="hbar" style="--i:${i}">
      <div class="hbar-top"><span class="hbar-name" title="${esc(name)}">${esc((FEATURE_LABELS[name] || [name])[0])}</span><span class="hbar-n">${(v * 100).toFixed(2)}%</span></div>
      <div class="ml-feature-rail" title="${esc(name)} · ${(v * 100).toFixed(2)}% importance"><div class="hbar-track" style="width:${max > 0 ? v / max * 100 : 0}%"><i style="flex:1;background:var(--cyan)"></i></div></div></div>`).join('');
  }
}
document.addEventListener('click', ev => { const b = ev.target.closest('[data-goto-tab]'); if (b) showMlTab(b.dataset.gotoTab); });

// Preserve older links without separate overview and technical tabs.
function showMlTab(t) {
  const section = t === 'select' ? $('ml-comparison') : $('ml-risk-performance');
  if (t !== 'perf' && section) { if (section.tagName === 'DETAILS') section.open = true; section.scrollIntoView({block:'start'}); }
}
if (location.pathname === '/ml-classifier' && location.hash) showMlTab(location.hash.slice(1));
document.querySelectorAll('#page-classifier .ml-sec').forEach(section => {
  section.addEventListener('toggle', () => {
    if (section.open && S.eval && section.contains($('fi-chart'))) renderImportance(S.eval.feature_importance);
  });
});

loaders.classifier = async (bg) => {
    if (!bg || !S.eval) S.eval = await api('/api/eval').catch(() => null);
    const [st, hist] = await Promise.all([api('/api/retrain/status'), api('/api/retrain/history')]);
    renderClassifier(st);
    $('retrain-history').innerHTML = hist.map(h => `<tr data-f="${esc(h.status)}"><td class="log-ts">${esc(new Date(h.ts * 1000).toLocaleString('en-GB'))}</td>
      <td><span class="badge ${RETRAIN_TONE[h.status] || 'neutral'}">${esc(RETRAIN_WORD[h.status] || h.status)}</span></td><td>${h.new_samples ?? 0}</td>
      <td title="${esc(h.message || '')}">${rtPct(h.f1_before)} → ${rtPct(h.f1_after)}</td><td>${rtPct(h.med_before)} → ${rtPct(h.med_after)}</td><td>${rtPct(h.fpr_before)} → ${rtPct(h.fpr_after)}</td><td>${rtPct(h.rec_before)} → ${rtPct(h.rec_after)}</td></tr>`).join('')
      || '<tr><td colspan="7" class="empty">No retraining yet</td></tr>'; paginate('retrain-history');
  };

// Feature importance: top 5 bars by default, the full 21-feature chart on request
$('ov-fi').addEventListener('animationend', event => {
  if (event.target === $('ov-fi').querySelector('.hbar:last-child .hbar-track')) {
    $('ov-fi').classList.add('ml-bars-settled');
  }
});
$('ml-fi-all').onclick = () => {
  const show = $('fi-chart').hidden;
  $('fi-chart').hidden = !show; $('ov-fi').hidden = show;
  // Measure the visible container before the browser paints the expanded chart.
  if (show && S.eval) renderImportance(S.eval.feature_importance);
  $('ml-fi-all').textContent = show ? 'Show top 5' : 'Show all 21 features';
};

// Retraining history: plain words for the stored status codes
const RETRAIN_WORD = {done: 'Updated', idle: 'No new data', rejected: 'Not deployed', error: 'Failed', running: 'Running'};
const RETRAIN_TONE = {done: 'low', idle: 'neutral', rejected: 'medium', error: 'high', running: 'info'};   // green / grey / amber / red / blue
const rtPct = v => v != null ? Number(v).toFixed(2) + '%' : '–';   // retraining history numbers
