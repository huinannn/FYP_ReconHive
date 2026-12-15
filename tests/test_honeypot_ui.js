const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const nodes = new Map();
const node = id => {
  if (!nodes.has(id)) nodes.set(id, {innerHTML: '', textContent: '', hidden: false, listeners:{},
    addEventListener(name, fn){this.listeners[name]=fn;}, setAttribute(name,value){this[name]=value;}, querySelectorAll:()=>[], querySelector: () => ({focus() {}})});
  return nodes.get(id);
};
const esc = value => String(value).replace(/[&<>"']/g, c => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[c]));
const ctx = {$:node, esc, fmt:String, S:{}, loaders:{}, paginate() {}, mitreTag:t => esc(t.id),
  document:{hidden:false, addEventListener() {}, querySelectorAll:()=>[], querySelector:()=>null}};   // the page pauses replays on visibilitychange
ctx.setTimeout=()=>1; ctx.clearTimeout=()=>{};
vm.createContext(ctx);
const shared = fs.readFileSync(path.join(__dirname,'../src/shared/shared.js'),'utf8');
vm.runInContext(shared.slice(shared.indexOf('const copyStatusTimers ='),shared.indexOf('function toast(')),ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../src/respond/honeypot/page.js'), 'utf8'), ctx);
const sessions = [
  {session_id:'a', src_ip:'192.0.2.1', start_time:'10:00:00', started:'2026-10-28T10:00:00Z', duration:5,
    credentials_tried:[{username:'root', password:'<pass>', success:true,timestamp:'2026-10-28T10:00:02Z'}], commands:[{time:'10:00:01',timestamp:'2026-10-28T10:00:01Z', cmd:'echo <script>', mitre:['T1059']}], ended:'2026-10-28T10:00:05Z', closed:true, mitre:[{id:'T1059'}]},
  {session_id:'b', src_ip:'192.0.2.1', start_time:'11:00:00', duration:0, credentials_tried:[], commands:[], mitre:[]}
];
ctx.renderHoneypot(sessions, []);
assert.equal(ctx.S.hpSel, 'b');
assert.match(node('hp-body').innerHTML, /aria-label="View activity for session/);
assert.ok(!node('hp-body').innerHTML.includes('profile-entry-label'));
assert.match(node('hp-session-id').textContent, /session · b/);
assert.equal(node('hp-techniques').hidden, true);
node('hp-body').listeners.click({target:{closest:() => ({dataset:{sid:'a'}})}});
assert.equal(ctx.S.hpSel, 'a');
assert.match(node('hp-terminal').innerHTML, /echo &lt;script&gt;/);
assert.match(node('hp-terminal').innerHTML, /T1059/);
assert.match(node('hp-body').innerHTML, />Accepted</);
assert.equal(node('hp-terminal').innerHTML.match(/class="hp-record /g).length,4);
assert.ok(node('hp-terminal').innerHTML.indexOf('echo &lt;script&gt;') < node('hp-terminal').innerHTML.indexOf('Login accepted'));
assert.match(node('hp-terminal').innerHTML, new RegExp(vm.runInContext("hpClock('2026-10-28T10:00:02Z')",ctx)));
assert.match(node('hp-creds').innerHTML, /hp-credential-pair">root</);
assert.ok(!node('hp-creds').innerHTML.includes('pass'));   // the list shows usernames only, never passwords
assert.equal(node('hp-techniques').hidden, false);
let prevented = false;
node('hp-body').listeners.keydown({key:'Enter', preventDefault(){prevented=true;}, target:{matches:()=>true, dataset:{sid:'b'}}});
assert.ok(prevented);
assert.equal(ctx.S.hpSel, 'b');
ctx.renderHoneypot(sessions.slice(0,1), []);
assert.equal(ctx.S.hpSel, 'a');
assert.match(node('hp-terminal').innerHTML, /echo &lt;script&gt;/);
const manyCredentials = Array.from({length:7},(_,i)=>({username:`user${i}`,password:'test',success:false}));
manyCredentials.push(...Array.from({length:3},()=>({...manyCredentials[0]})));
const manySessions = [{...sessions[0],credentials_tried:manyCredentials}];
ctx.renderHoneypot(manySessions, []);
assert.equal(node('hp-creds').innerHTML.match(/<li>/g).length,5);
assert.match(node('hp-creds').innerHTML,/hp-credential-pair">user0</);
assert.match(node('hp-creds').innerHTML,/×4/);
assert.equal(node('hp-creds-toggle').hidden,false);
node('hp-creds-toggle').onclick();
assert.equal(node('hp-creds').innerHTML.match(/<li>/g).length,7);
assert.equal(node('hp-creds-toggle')['aria-expanded'],'true');
ctx.renderHoneypot(manySessions, []);
assert.equal(node('hp-creds').innerHTML.match(/<li>/g).length,7);
node('hp-creds-toggle').onclick();
assert.equal(node('hp-creds').innerHTML.match(/<li>/g).length,5);
ctx.renderHoneypot([], []);
assert.match(node('hp-terminal').innerHTML, /No sessions captured yet/);
assert.match(node('hp-creds').innerHTML, /No login attempts recorded/);
assert.equal(node('hp-creds-toggle').hidden,true);
const pageHtml = fs.readFileSync(path.join(__dirname, '../src/respond/honeypot/page.html'), 'utf8');
assert.ok(!pageHtml.includes('hp-session-meta'));
assert.ok(pageHtml.indexOf('id="hp-creds-title"') < pageHtml.indexOf('class="hp-inline-workspace"'));
// session details stay inline: the replay player is the page's only dialog
assert.deepEqual(pageHtml.match(/<dialog[^>]* id="[^"]+"/g).map(tag => tag.match(/ id="([^"]+)"/)[1]), ['hp-replay']);
(async()=>{
  ctx.renderHoneypot(sessions.slice(0,1),[]);
  // copying goes through the shared copyNear() helper (its success/failure tooltip is covered by test_copy_status.js)
  const copies=[];
  ctx.copyNear=(button,value)=>copies.push({button,value});
  await node('hp-copy-ip').onclick();
  assert.deepEqual(copies.at(-1),{button:node('hp-copy-ip'),value:'192.0.2.1'});
  await node('hp-copy-session').onclick();
  assert.deepEqual(copies.at(-1),{button:node('hp-copy-session'),value:'a'});
  const commandButton={dataset:{hpCommand:'0'}};
  await node('hp-terminal').listeners.click({target:{closest:()=>commandButton}});
  assert.equal(copies.at(-1).value,'echo <script>');   // the raw command, not the escaped HTML
  ctx.renderHoneypot([],[]);
  assert.equal(node('hp-copy-ip').disabled,true);
  assert.equal(node('hp-copy-session').disabled,true);
  console.log('PASS: session selection, timestamps, credentials ranking, IP/session/command copy, escaping and empty states.');
})().catch(error=>{console.error(error);process.exitCode=1;});
