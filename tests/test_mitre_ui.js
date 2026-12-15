// Run with: node tests/test_mitre_ui.js (no browser or extra packages required).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

const elements = new Map();
function element(id) {
  if (!elements.has(id)) {
    const classes = new Set();
    elements.set(id, {
      innerHTML: '', textContent: '', style: {}, attributes: {}, hidden: false, disabled: false,
      clientWidth: 600, scrollWidth: 1200, scrollLeft: 0, scrollTop: 0,
      classList: {toggle(name, on) { on ? classes.add(name) : classes.delete(name); }},
      setAttribute(name, value) { this.attributes[name] = value; },
      addEventListener(name, callback) { (this.listeners ||= {})[name] = callback; },
      querySelectorAll() { return []; },
      querySelector() { return {focus() {}}; },
      focus() { this.focused = true; },
      showModal() { this.open = true; },
      close() { this.open = false; this.listeners?.close?.(); },
      scrollBy(options) { this.lastScroll = options; },
    });
  }
  return elements.get(id);
}
const preferences = new Map();
const escape = value => String(value).replace(/[&<>"']/g, character => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[character]));
const context = {
  $: element, esc: escape, fmt: value => value.toLocaleString('en-GB'),
  store: {get: (key, fallback) => preferences.get(key) ?? fallback, set: (key, value) => preferences.set(key, value)},
  document: {addEventListener() {}, querySelectorAll: () => [], querySelector: () => element('content')},
  window: {matchMedia: () => ({matches: false})},
  requestAnimationFrame: callback => callback(), ResizeObserver: class {observe() {}},
  S: {}, loaders: {}, paginate() {}, mitreTag: value => escape(value.id), showDetail() {}, CSS: {escape: value => value},
};
context.setTimeout=()=>1; context.clearTimeout=()=>{};
vm.createContext(context);
const sharedCopy = fs.readFileSync(path.join(__dirname,'../src/shared/shared.js'),'utf8');
vm.runInContext(sharedCopy.slice(sharedCopy.indexOf('const copyStatusTimers ='),sharedCopy.indexOf('function toast(')),context);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../src/review/mitre_attack/page.js'), 'utf8'), context);
const technique = (id, events, source = 'ML model') => ({
  id, events, source, name: `Name <${id}>`, url: `https://attack.mitre.org/techniques/${id}/`,
  ip_count: 1, ips: ['192.0.2.1'], evidence: ['Example <evidence>'], tactic: 'Example', last_seen: 0,
});
const scan = technique('T1595', 90), shell = technique('T1059.004', 1, 'Honeypot');
const data = {
  seen: 2, covered: 4, ips: 1, tactics_seen: 2, observed: [scan, shell],
  columns: [
    {tactic: 'Reconnaissance', techniques: [scan]},
    {tactic: 'Execution', techniques: [technique('T1059', 0), shell]},
    {tactic: 'Persistence', techniques: [technique('T1098', 0)]},
  ],
};

context.renderMitre(data);
assert.equal(element('mt-matrix').innerHTML.match(/class="mx-column"/g).length, 3);
assert.equal(element('mt-matrix').innerHTML.match(/class="mx-cell /g).length, 4);
assert.match(element('mt-matrix').innerHTML, /90 events/);
assert.match(element('mt-matrix').innerHTML, />1 event</);
assert.match(element('mt-matrix').innerHTML, /Name &lt;T1595&gt;/);
assert.equal(element('mt-tactics').textContent, '2 / 3');

// Use the real shared filter predicate against the rendered list's row metadata.
const shared = fs.readFileSync(path.join(__dirname, '../src/shared/shared.js'), 'utf8');
vm.runInContext(shared.slice(shared.indexOf('const rowPairs ='), shared.indexOf('function groupFilter('))
  + '\nglobalThis.matchesGroups = rowHasAll;', context);
const rowMetadata = [...element('mt-body').innerHTML.matchAll(/data-g="([^"]+)"/g)]
  .map(match => ({dataset: {g: match[1]}}));
assert.equal(rowMetadata.length, 2);
assert.equal(rowMetadata.filter(row => context.matchesGroups(row, {source: ['ML model']})).length, 1);
assert.equal(rowMetadata.filter(row => context.matchesGroups(row, {source: ['ML model', 'Honeypot']})).length, 2);
assert.equal(rowMetadata.filter(row => context.matchesGroups(row, {source: ['ML model'], tactic: ['Example'], technique: ['T1595 Name &lt;T1595&gt;']})).length, 1);
assert.equal(rowMetadata.filter(row => context.matchesGroups(row, {source: ['Honeypot'], technique: ['T1595 Name &lt;T1595&gt;']})).length, 0);
assert.equal(rowMetadata.filter(row => context.matchesGroups(row, {})).length, 2);
assert.ok(shared.includes("[['source', 'Detection Source'], ['tactic', 'Tactic'], ['technique', 'Technique']]"));

const tag = vm.runInNewContext(shared.slice(shared.indexOf('const mitreTag ='), shared.indexOf('const pct ='))
  + '\nmitreTag(technique);', {esc: escape, technique: scan});
assert.match(tag, /<span class="mitre-id">T1595<\/span>/);
assert.match(tag, /<span class="nm">Name &lt;T1595&gt;<\/span>/);
const evidence = ['first', 'second', 'third', '<script>fourth</script>', 'fifth'];
context.renderMitre({...data, observed: [{...scan, evidence}, shell]});
assert.ok(!element('mt-body').innerHTML.includes('mt-evidence-lines'));
assert.match(element('mt-body').innerHTML, /data-search="first second third/);
assert.match(element('mt-body').innerHTML, /href="https:\/\/attack.mitre.org\/techniques\/T1595\/" target="_blank" rel="noopener"/);
context.mtDrawer(true);
element('content').scrollTop = 280;
element('mt-body').onclick({target: {closest: selector => selector === 'a' ? {} : null}});
assert.ok(!element('mt-technique-detail').open);
element('mt-body').onclick({target: {closest: selector => selector === 'tr[data-technique]' ? {dataset: {technique: 'T1595'}} : null}});
assert.equal(element('mt-technique-detail').open, true);
assert.equal(element('mt-list-view').hidden, false);
assert.equal(element('content').scrollTop, 280);
assert.equal(element('mt-technique-id').textContent, 'MITRE ATT&CK · T1595');
assert.equal(element('mt-technique-evidence').innerHTML.match(/class="pd-ev /g).length, 5);
assert.ok(!element('mt-body').innerHTML.includes('row-detail-link'));
assert.match(element('mt-body').innerHTML, /Press Enter to view details/);
assert.match(element('mt-technique-evidence').innerHTML, /&lt;script&gt;fourth&lt;\/script&gt;/);
assert.match(element('mt-technique-ips').innerHTML, /192.0.2.1/);
context.renderMitre({...data, observed: [{...scan, evidence: [...evidence, 'new evidence']}, shell]});
assert.equal(element('mt-technique-detail').open, true);
assert.match(element('mt-technique-evidence').innerHTML, /new evidence/);
element('mt-technique-close').onclick();
assert.equal(element('mt-technique-detail').open, false);
assert.equal(element('mt-list-view').hidden, false);
assert.equal(element('content').scrollTop, 280);
assert.equal(context.S.mtOpen, true);
context.openMitreTechnique('missing');
assert.equal(element('mt-technique-detail').open, false);
context.openMitreTechnique('T1595');
element('mt-technique-detail').onclick({target: element('mt-technique-detail')});
assert.equal(element('mt-technique-detail').open, false);
context.openMitreTechnique('T1595');
context.mtDrawer(false);
assert.equal(element('mt-technique-detail').open, false);
assert.equal(element('mt-list-view').hidden, false);
context.renderMitreTechnique({...scan, evidence: []});
assert.match(element('mt-technique-evidence').innerHTML, /No evidence recorded/);

element('mt-view-observed').onclick();
assert.equal(element('mt-matrix').innerHTML.match(/class="mx-column"/g).length, 2);
assert.equal(element('mt-matrix').innerHTML.match(/class="mx-cell /g).length, 2);
assert.equal(element('mt-view-observed').attributes['aria-pressed'], 'true');
assert.equal(element('mt-view-all').attributes['aria-pressed'], 'false');
assert.equal(preferences.get('mtMatrixView'), 'observed');
assert.equal(element('mt-matrix-summary').textContent, '2 observed techniques · 2 tactics');

element('mt-matrix-wrap').scrollLeft = 200;
context.renderMitre(data); // Periodic updates preserve both the filter and scroll position.
assert.equal(element('mt-matrix-wrap').scrollLeft, 200);
assert.equal(element('mt-matrix').innerHTML.match(/class="mx-cell /g).length, 2);

context.renderMitre({...data, seen: 0, tactics_seen: 0, observed: [], columns: [{tactic: 'Execution', techniques: [technique('T1059', 0)]}]});
assert.match(element('mt-matrix').innerHTML, /No techniques observed yet/);
assert.equal(element('mt-matrix').style.minWidth, '0');
element('mt-view-all').onclick();
assert.match(element('mt-matrix').innerHTML, /T1059/);

const wrap = element('mt-matrix-wrap');
wrap.scrollLeft = 0;
context.updateMitreScroll();
assert.equal(element('mt-scroll-controls').hidden, false);
assert.equal(element('mt-scroll-left').disabled, true);
assert.equal(element('mt-scroll-right').disabled, false);
element('mt-scroll-right').onclick();
assert.ok(wrap.lastScroll.left > 0);
assert.equal(wrap.lastScroll.behavior, 'smooth');
context.window.matchMedia = () => ({matches: true});
element('mt-scroll-left').onclick();
assert.ok(wrap.lastScroll.left < 0);
assert.equal(wrap.lastScroll.behavior, 'auto');
wrap.scrollLeft = 600;
context.updateMitreScroll();
assert.equal(element('mt-scroll-right').disabled, true);
wrap.scrollWidth = 600;
wrap.scrollLeft = 0;
context.updateMitreScroll();
assert.equal(element('mt-scroll-controls').hidden, true);
assert.equal(element('mt-scroll-hint').hidden, true);

const html = fs.readFileSync(path.join(__dirname, '../src/review/mitre_attack/page.html'), 'utf8');
assert.ok(html.indexOf('Tactics Observed') < html.indexOf('Techniques Mapped'));
assert.ok(!html.includes('Tactics Reached'));
assert.match(html, /<dialog id="mt-technique-detail"/);
assert.ok(!html.includes('Back to technique list'));
context.renderMitreTechnique({...scan, description:'Scan <target>', evidence:['ML attack type: PortScan']});
assert.equal(element('mt-technique-description').textContent, 'Scan <target>');
assert.match(element('mt-technique-basis').textContent, /Technique mapped based on ML attack classification/);
assert.match(element('mt-technique-evidence').innerHTML, /ML classification: PortScan/);
assert.match(element('mt-technique-ips').innerHTML, /aria-label="Copy 192.0.2.1"/);
context.renderMitreExtra({...data, coverage:{flows:{total:10,estimated:2},commands:{total:4,mapped:3}}});
assert.match(element('mt-coverage').textContent, /Mapping coverage: ML attack-type flows 8\/10 \(80%\)/);
assert.match(element('mt-coverage').textContent, /3\/4 \(75%\)/);
assert.match(element('mt-coverage').textContent, /Not ML accuracy/);
context.renderMitreExtra({...data, coverage:{flows:{total:0,estimated:0},commands:{total:0,mapped:0}}});
assert.match(element('mt-coverage').textContent, /0\/0 \(n\/a\)/);
context.renderMitreTechnique({...shell, id:'T1078', estimated:2});
assert.match(element('mt-technique-basis').textContent, /not verified/);
assert.ok(!element('mt-technique-basis').textContent.includes('risk and port'));
(async () => {
  // Copying goes through the shared copyNear() helper (its success/failure tooltip is covered by test_copy_status.js)
  const copies=[];
  context.copyNear=(button,value)=>copies.push({button,value});
  const button={dataset:{copyIp:'192.0.2.1'}};
  await element('mt-technique-ips').listeners.click({target:{closest:()=>button}});
  assert.deepEqual(copies,[{button,value:'192.0.2.1'}]);
  await element('mt-technique-ips').listeners.click({target:{closest:()=>null}});
  assert.equal(copies.length,1);   // a click outside a copy button copies nothing
  console.log('PASS: matrix/list navigation, terminology, coverage ratios, descriptions, evidence caveats, IP copy and refresh preservation.');
})().catch(error=>{console.error(error);process.exitCode=1;});
