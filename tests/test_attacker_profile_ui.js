const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const nodes = new Map();
const node = id => {
  if (!nodes.has(id)) nodes.set(id, {innerHTML: '', textContent: '', classList: {toggle() {}}, setAttribute() {},
    listeners:{}, addEventListener(name, fn) {this.listeners[name]=fn;}, querySelector: () => null, querySelectorAll: () => []});
  return nodes.get(id);
};
const escape = value => String(value).replace(/[&<>"']/g, character => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[character]));
const state = {apIp: '192.0.2.1', apAbuseIp: '192.0.2.1', apAbuseFetchedAt: Date.now(), apAbuse: {score: 100, reports: 268, users: 89, usage: 'Hosting', isp: '<ISP>'}};
const context = {$: node, S: state, document: {addEventListener() {}, querySelectorAll: () => []},
  esc: escape, fmt: value => (value ?? 0).toLocaleString('en-GB'), pct: value => `${(value * 100).toFixed(1)}%`,
  badge: risk => `<span>${escape(risk)}</span>`, mitreTag: (t, name = true) => `<a>${escape(t.id)}${name ? ` ${escape(t.name)}` : ''}</a>`,
  tabFilter() {}, tabCounts() {}, paginate() {}, loaders: {}, api() {throw new Error('Unexpected API request');}};
context.setTimeout=()=>1; context.clearTimeout=()=>{};
vm.createContext(context);
const sharedCopy = fs.readFileSync(path.join(__dirname,'../src/shared/shared.js'),'utf8');
vm.runInContext(sharedCopy.slice(sharedCopy.indexOf('const copyStatusTimers ='),sharedCopy.indexOf('function toast(')),context);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../src/review/attacker_profile/page.js'), 'utf8'), context);

const technique = {id: 'T1082', name: 'System Information Discovery'};
const event = (ts, kind, title, session_id, detail = '') => ({ts, kind, title, session_id, detail, techniques: [technique]});
const timeline = [event(1, 'flows', 'Attack detected'), event(2, 'redirect', 'Redirected'),
  event(3, 'session', 'Connected to the honeypot', 'session-a'), event(4, 'session', 'Connected to the honeypot', 'session-b'),
  event(5, 'login-fail', '2 failed logins', 'session-a', 'root/test, admin/test'),
  event(6, 'command', '$ echo <script>', 'session-a'), event(7, 'command', '$ whoami', 'session-b'),
  event(8, 'session', 'Session closed', 'session-b', 'after 4 s'), event(9, 'session', 'Session closed', 'session-a', 'after 6 s')];
const profile = {ip: state.apIp, geo: {city: 'Example City', country: 'Example Country'}, risk_level: 'high', redirected: true,
  flows: 22, ports: 1, sessions: 2, commands: 2, attack_type: 'Brute Force', attack_confidence: 1,
  first_seen: 1, last_seen: 9, techniques: [technique], timeline};
context.renderAttackerList([{...profile, sessions:2}]);
assert.match(node('ap-list').innerHTML, /aria-label="View profile for 192.0.2.1"/);
assert.match(node('ap-list').innerHTML, /2 sessions/);
context.renderProfile(profile);
const html = node('ap-timeline').innerHTML;
assert.equal(html.match(/<details class="ap-session"/g).length, 2);
assert.equal(html.match(/class="ap-activity-event/g).length, timeline.length);
assert.match(html, /\$ echo &lt;script&gt;/);
assert.match(html, /2 login attempts/);
assert.match(html, /data-session="session-a">/);
assert.match(html, /data-session="session-b">/);
assert.equal((node('ap-summary').innerHTML + html).match(/System Information Discovery/g).length, 1);
assert.match(node('ap-summary').innerHTML, /ap-profile-metrics/);
assert.match(node('ap-summary').innerHTML, /<section class="ap-detection-details"/);
assert.ok(!node('ap-summary').innerHTML.includes('ap-facts-section'));
assert.match(node('ap-summary').innerHTML, /class="ap-fold ap-reputation">/);
assert.ok(!node('ap-summary').innerHTML.includes('class="ap-technique-section" open'));
assert.equal(node('ap-activity-section').open,false);
assert.equal(node('ap-activity-count').textContent,'9 events');
assert.match(node('ap-summary').innerHTML, /100\.0% mean model confidence/);
assert.match(node('ap-profile-heading').innerHTML, /aria-label="Copy IP address"/);
assert.match(html, /aria-label="Copy session ID"/);
assert.match(html, /data-ap-copy="echo &lt;script&gt;"/);
assert.ok(!html.includes('commands ?'));
assert.ok(!context.profileEventHtml(event(1, 'flows', 'Attack detected')).includes('data-ap-copy'));
assert.ok(!context.profileEventHtml(event(2, 'redirect', 'Redirected')).includes('data-ap-copy'));
assert.match(html, /<code>session-a<\/code><button[^>]*aria-label="Copy session ID"/);
assert.match(node('ap-abuse').innerHTML, /268 reports/);
assert.match(node('ap-abuse').innerHTML, /&lt;ISP&gt;/);

node('ap-timeline').querySelectorAll = () => [{dataset: {session: 'session-a'}}];
node('ap-summary').querySelector = () => ({});
node('ap-activity-section').open=true;
context.renderProfile(profile);
assert.equal(node('ap-activity-section').open,true);
assert.match(node('ap-summary').innerHTML, /<section class="ap-detection-details"/);
assert.match(node('ap-summary').innerHTML, /class="ap-fold ap-reputation" open/);
assert.match(node('ap-timeline').innerHTML, /data-session="session-a" open/);
assert.match(node('ap-timeline').innerHTML, /data-session="session-b">/);
assert.match(node('ap-summary').innerHTML, /class="ap-technique-section" open/);

state.apIp = state.apAbuseIp = '192.0.2.2';
context.renderProfile({...profile, ip: state.apIp});
assert.equal(node('ap-activity-section').open,false);
assert.match(node('ap-summary').innerHTML, /<section class="ap-detection-details"/);
assert.match(node('ap-summary').innerHTML, /class="ap-fold ap-reputation">/);
assert.ok(!node('ap-timeline').innerHTML.includes('data-session="session-a" open'));
assert.ok(!node('ap-summary').innerHTML.includes('class="ap-technique-section" open'));
assert.match(context.profileTimelineHtml([]), /No activity recorded/);
const commandView = context.profileTimelineHtml(timeline, new Set(), 'commands');
assert.match(commandView, /\$ whoami/);
assert.match(commandView, /data-session="session-a"/);
assert.match(commandView, /data-session="session-b"/);
assert.ok(!commandView.includes('2 failed logins'));
assert.ok(!commandView.includes('Attack detected'));
const loginView = context.profileTimelineHtml(timeline, new Set(), 'logins');
assert.match(loginView, /2 failed logins/);
assert.ok(!loginView.includes('$ whoami'));
assert.ok(!loginView.includes('data-session="session-b"'));
assert.match(context.profileTimelineHtml([], new Set(), 'commands'), /No commands recorded/);
assert.match(context.profileTimelineHtml([event(1,'session','Connected to the honeypot','no-shell')]), /No commands recorded for this session/);
const stamp=s=>Date.parse(s)/1000;
const manyDays=[event(stamp('2026-11-15T12:00:00Z'),'flows','Older day traffic')];
for(let i=0;i<12;i++){
  const t=stamp('2026-11-16T10:00:00Z')+i*60;
  manyDays.push(event(t,'session','Connected to the honeypot','day-session-'+i),
    event(t+1,'command','$ whoami','day-session-'+i),event(t+2,'session','Session closed','day-session-'+i));
}
assert.deepEqual(Array.from(context.profileActivityDates(manyDays)),['2026-11-16','2026-11-15']);
let pageMeta;
const pageOne=context.profileTimelineHtml(manyDays,new Set(),'all',{day:'2026-11-16',page:1,size:8,onPage:m=>pageMeta=m});
assert.equal(pageMeta.total,12);assert.equal(pageMeta.pages,2);
assert.equal((pageOne.match(/<details class="ap-session"/g)||[]).length,8);
assert.ok(!pageOne.includes('Older day traffic'));
const pageTwo=context.profileTimelineHtml(manyDays,new Set(),'all',{day:'2026-11-16',page:2,size:8});
assert.equal((pageTwo.match(/<details class="ap-session"/g)||[]).length,4);
assert.ok(!pageOne.includes('day-session-11'));
const overnight=[event(stamp('2026-11-16T15:59:59Z'),'session','Connected to the honeypot','overnight'),
  event(stamp('2026-11-16T16:00:01Z'),'command','$ date','overnight')];
assert.deepEqual(Array.from(context.profileActivityDates(overnight)),['2026-11-16']);
assert.match(context.profileTimelineHtml(overnight,new Set(),'commands',{day:'2026-11-16',size:8}),/\$ date/);
assert.match(context.profileTimelineHtml(overnight,new Set(),'commands',{day:'2026-11-17',size:8}),/No matching activity/);
context.renderProfile({...profile,ip:state.apIp,timeline:manyDays});
assert.equal(context.S.apActivityDay,'2026-11-16');
assert.match(node('ap-activity-date').innerHTML,/16 Nov 2026 · Latest/);
node('ap-activity-date').value='2026-11-15';node('ap-activity-date').onchange();
assert.match(node('ap-timeline').innerHTML,/Older day traffic/);
assert.ok(!node('ap-timeline').innerHTML.includes('day-session-'));
const scanEvent = {...event(20, 'flows', 'PortScan'), ports:[21,22,23,25,80,110,443,8080]};
const scanHtml = context.profileEventHtml(scanEvent);
assert.ok(!scanHtml.includes('Show all'));
assert.match(scanHtml,/21, 22, 23, 25, 80, 110, 443, 8080/);
assert.match(scanHtml,/class="ap-event-port-values"/);
const legacy = context.profileTimelineHtml([event(1, 'command', '$ uname -a')]);
assert.match(legacy, /\$ uname -a/);
assert.ok(!legacy.includes('<details'));
assert.match(context.abuseHtml({error: '<offline>'}), /&lt;offline&gt;/);
assert.match(vm.runInContext('abuseCell(null)',context), /Not checked/);
assert.match(vm.runInContext('abuseCell({error:"offline"})',context), /Unavailable/);
assert.ok(!vm.runInContext('abuseCell({error:"offline"})',context).includes('0%'));
assert.match(context.profileEventHtml(event(1,'login-ok','Logged in to the honeypot','a')), /Honeypot login accepted/);
const downloadHtml = context.profileEventHtml({...event(1,'command','$ wget example/file','a'),techniques:[{id:'T1105'}]});
assert.match(downloadHtml, /\$ wget example\/file/);
assert.ok(!downloadHtml.includes('File download attempt'));
assert.match(downloadHtml, /data-ap-copy="wget example\/file"/);
node('ap-agree').parentElement={};
context.renderAgreement({high:{reported:2,checked:5,ips:7},medium:{ips:0},low:{ips:0},threshold:25});
assert.equal(node('ap-agree').textContent,'2 of 5');
assert.match(node('ap-agree-d').textContent,/checked · ≥25% abuse · 2 unchecked/);
(async()=>{
  let copied,prevented=false,stopped=false;
  context.copyNear=async(button,value)=>{copied=value;};
  const click={target:{closest:()=>({dataset:{apCopy:'session-a'},closest:()=>null})},preventDefault(){prevented=true;},stopPropagation(){stopped=true;}};
  await node('ap-timeline').listeners.click(click);
  assert.equal(copied,'session-a');
  assert.ok(prevented && stopped); // Copying inside the summary must not toggle the session.
  console.log('PASS: complete session timelines, honest event labels, mean confidence, missing reputation, copy actions and expansion-state preservation.');
})().catch(error=>{console.error(error);process.exitCode=1;});
