const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../src/shared/shared.js'), 'utf8');
const code = source.slice(source.indexOf('function togglePop('), source.indexOf("document.addEventListener('click'"));

function scenario({buttonTop, buttonBottom, desired = 192, viewport = 900, parents = [], inDialog = false}) {
  const classes = new Set();
  let focused = false, parent = null;
  for (const bounds of parents) parent = {parentElement: parent, overflowY: bounds.overflow || 'auto',
    clientTop: 0, getBoundingClientRect: () => bounds};
  const menu = {style: {}, getBoundingClientRect: () => ({height: desired})};
  const wrapper = {parentElement: parent,
    classList: {contains: key => classes.has(key), toggle: (key, on) => on ? classes.add(key) : classes.delete(key)},
    getBoundingClientRect: () => ({top: buttonTop, bottom: buttonBottom}),
    closest: selector => selector === 'dialog' && inDialog ? {} : null,
    querySelector: selector => selector === '.pop' ? menu : selector === '[aria-expanded]' ? {setAttribute() {}} : {focus() {focused = true;}},
  };
  const context = {document: {querySelectorAll: () => []}, innerHeight: viewport, getComputedStyle: node => ({overflowY: node.overflowY})};
  vm.createContext(context);
  vm.runInContext(code, context);
  context.togglePop(wrapper, true);
  assert.ok(focused);
  return {up: classes.has('up'), height: parseInt(menu.style.maxHeight, 10)};
}

// The viewport has room below, but the shorter dialog would clip a downward menu.
assert.deepEqual(scenario({buttonTop: 500, buttonBottom: 536, parents: [{top: 200, bottom: 590}]}), {up: true, height: 192});
// Neither direction fits the entire list: cap its height (never below 140 px) to allow internal scrolling.
assert.deepEqual(scenario({buttonTop: 300, buttonBottom: 336, desired: 300, parents: [{top: 200, bottom: 400}]}), {up: true, height: 140});
// Inside a pop-up dialog the menu always opens downwards, scrolling within the 140 px minimum.
assert.deepEqual(scenario({buttonTop: 500, buttonBottom: 536, parents: [{top: 200, bottom: 590}], inDialog: true}), {up: false, height: 140});
// A fractional menu height is rounded up, so the full list shows without a needless scrollbar.
assert.deepEqual(scenario({buttonTop: 100, buttonBottom: 136, desired: 191.2}), {up: false, height: 192});
// Normal menus still open downward when there is sufficient room.
assert.deepEqual(scenario({buttonTop: 100, buttonBottom: 136}), {up: false, height: 192});
// Every clipping ancestor matters, including a shorter outer container.
assert.deepEqual(scenario({buttonTop: 500, buttonBottom: 536, parents: [{top: 250, bottom: 600}, {top: 100, bottom: 700}]}), {up: true, height: 192});
// A visible-overflow ancestor should not constrain an ordinary page menu.
assert.deepEqual(scenario({buttonTop: 100, buttonBottom: 136, parents: [{top: 90, bottom: 150, overflow: 'visible'}]}), {up: false, height: 192});
console.log('PASS: dropdowns fit nested scroll bounds, open in the available direction (downwards in dialogs), cap height with a 140 px minimum, round up and keep option focus.');
