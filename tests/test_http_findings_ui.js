const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const nodes=new Map();
const node=id=>{
  if(!nodes.has(id))nodes.set(id,{innerHTML:'',textContent:'',dataset:{},addEventListener(){},showModal(){this.open=true;},close(){this.open=false;}});
  return nodes.get(id);
};
const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let explanationCalls=0,xaiFlow;
const context={$:node,esc,fmt:String,FEATURE_LABELS:{},S:{alerts:[],readKeys:[],readUntil:0,alSource:'http'},loaders:{},store:{set(){}},
  alKey:a=>`${a.ts}|${a.src_ip}`,isRead:a=>a.ts<=context.S.readUntil,
  tabFilter(){},tabCounts(){},paginate(){},renderBadges(){},openXai:(ip,id)=>{xaiFlow=id;},
  api:async path=>path.includes('/explanation') ? (explanationCalls++,{}) : path.includes('/status')
    ?{state:'ready',coverage:'Plain HTTP queries only'}
    :{total:1,rows:[{id:1,ts:1794816235,src_ip:'192.0.2.1',src_port:44444,dst_ip:'192.0.2.2',dst_port:8080,
      method:'GET',endpoint:'/<script>bad</script>',subtype:'SQL Injection',parser_version:'4.0.1',flow_id:7,
      ml_risk:'low',ml_score:8,ml_confidence:.9,ml_attack_type:null,
      evidence:[{parameter:'<img>',fingerprint:'sUE'}]}]}};
vm.createContext(context);
vm.runInContext(fs.readFileSync('src/respond/alerts/page.js','utf8'),context);
(async()=>{
  context.S.httpFindings = (await context.api('/api/http-findings?limit=200')).rows;
  await context.loaders.alerts();
  const html=node('alerts-list').innerHTML;
  assert.match(html,/High severity/);
  assert.match(html,/HTTP detector/);
  assert.match(html,/SQL Injection detected/);
  assert.match(html,/data-g="detector:HTTP detector\|severity:High\|type:SQL Injection\|act:HTTP finding/);
  const shared=fs.readFileSync('src/shared/shared.js','utf8');
  vm.runInContext(shared.slice(shared.indexOf('const rowPairs ='),shared.indexOf('function groupFilter(')),context);
  context.httpFilterRow={dataset:{g:html.match(/data-g="([^"]+)"/)[1]}};
  assert.equal(vm.runInContext('rowHasAll(httpFilterRow,{detector:["HTTP detector"],severity:["High"],type:["SQL Injection"]})',context),true);
  assert.equal(vm.runInContext('rowHasAll(httpFilterRow,{risk:["High"]})',context),false,'HTTP severity must not become ML High risk');
  assert.equal(vm.runInContext('rowHasAll(httpFilterRow,{detector:["ML detector"]})',context),false);
  assert.equal(vm.runInContext('rowHasAll(httpFilterRow,{})',context),true);
  assert.match(html,/&lt;script&gt;/);
  assert.ok(!html.includes('<script>'));
  context.alDrawer(context.S.alertFeed[0]);
  const detail=node('al-detail').innerHTML;
  assert.match(detail,/Suspected SQL Injection/);
  assert.match(detail,/libinjection 4\.0\.1/);
  assert.match(detail,/does not change the flow's ML risk/);
  assert.match(detail,/&lt;img&gt;/);
  assert.match(detail,/does not trigger any honeypot redirect or block/);
  assert.equal(explanationCalls,0,'HTTP finding IDs must not be used as ML alert IDs');
  assert.deepEqual(Array.from(context.S.readKeys),['http:1']);
  node('al-xai').onclick();
  assert.equal(xaiFlow,7);
  node('btn-dismiss').onclick();
  assert.equal(context.S.httpReadUntil,1794816235);
  assert.equal(context.S.readUntil,0,'Mark HTTP tab read must not mark ML alerts read');
  assert.equal(context.S.alerts.length,0,'HTTP records must not enter ML alert counters');
  assert.equal(context.S.httpFindings.length,1);
  const mlButton={dataset:{v:'ml'},classList:{toggle(){}},setAttribute(){}};
  const httpButton={dataset:{v:'http'},classList:{toggle(){}},setAttribute(){}};
  node('al-source-tabs').querySelectorAll=()=>[mlButton,httpButton];
  context.TT={'alerts-list':{g:{severity:['High']},grp:{groups:[]}}};
  context.PG={'alerts-list':4};
  node('al-source-tabs').onclick({target:{closest:()=>mlButton}});
  assert.equal(context.S.alSource,'ml');
  assert.equal(Object.keys(context.TT['alerts-list'].g).length,0);
  assert.equal(context.PG['alerts-list'],1);
  assert.equal(context.TT['alerts-list'].grp.groups[0][0],'risk');
  assert.equal(context.S.alertFeed.length,0,'ML tab excludes HTTP findings');
  assert.match(node('alerts-list').innerHTML,/No alerts yet/);
  node('al-source-tabs').onclick({target:{closest:()=>httpButton}});
  assert.equal(context.TT['alerts-list'].grp.groups[0][0],'severity');
  assert.equal(context.S.alertFeed.length,1);
  console.log('PASS: unified feed, HTTP details, escaping, separate read keys, exact ML link and unchanged ML counters.');
})().catch(error=>{console.error(error);process.exitCode=1;});
