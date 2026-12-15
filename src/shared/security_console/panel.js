// Dedicated state; no shell execution, live data mutation or replay state access.
// history: no help/clear/history, no back-to-back repeats (also tidies history saved before this rule)
const scKeepInHistory=(raw,list=SECURITY_CONSOLE.history)=>!/^(help|clear|history)$/i.test(raw.trim())&&list[list.length-1]!==raw;
const SC_SAVED_HISTORY=(store.get('consoleHistory',[])||[]).reduce((out,c)=>(!/^(help|clear|history)$/i.test(String(c).trim())&&out[out.length-1]!==c&&out.push(c),out),[]);
const SECURITY_CONSOLE = {busy:false, history:SC_SAVED_HISTORY, index:SC_SAVED_HISTORY.length,cwd:'/',files:scLoadFiles(),lastResult:''};
SECURITY_CONSOLE.dirs=scLoadDirs(SECURITY_CONSOLE.files);
{ const cwd=store.get('consoleCwd','/'); if(scIsDir(cwd)) SECURITY_CONSOLE.cwd=cwd; }   // stay in the same folder after a reload
// help text: one section per group, commands padded into a column (like a real terminal's help)
const SC_HELP_GROUPS=[
  ['MONITORING',[['status','System and module status'],['stats','Traffic and risk statistics'],['flows','Recent network flows'],['alerts','Recent security alerts'],
    ['ips [high|medium|low]','List IPs by risk level'],['ports','Most targeted ports'],['mitre','Observed ATT&CK techniques']]],
  ['INVESTIGATION',[['investigate <IP>','Investigate an attacker'],['trace <IP>','View attack timeline'],['whois <IP>','IP location and reputation'],
    ['profile <IP>','Open Attacker Profile'],['explain <IP>','Open Explainable ML'],['replay <IP>','Open honeypot replay']]],
  ['HONEYPOT',[['honeypot','Recent Cowrie activity'],['diagnose honeypot','Check honeypot health']]],
  ['WORKSPACE',[['pwd / ls [folder]','Current folder / list files'],['cd <folder>','Change folder (cd .. goes back)'],['mkdir / rmdir <folder>','Create / delete an empty folder'],
    ['<cmd> > <file>','Save output to a file (replaces it)'],['<cmd> >> <file>','Add output to the end of a file'],['echo "text" >> <file>','Add your own note'],
    ['nano <file>','Write or edit a file'],['cat <file>','Read a file'],['rm <file>','Delete a file'],['download <file>','Download a file'],['<cmd> | grep <text>','Keep only matching lines']]],
  ['GENERAL',[['history','Show recent commands'],['help','Show available commands'],['clear','Clear terminal']]]];
const SC_RULE='─'.repeat(52);
const SECURITY_CONSOLE_HELP='RECONHIVE SECURITY CONSOLE\n'+SC_RULE+'\n'
  +SC_HELP_GROUPS.map(([g,rows])=>'\n'+g+'\n'+rows.map(([c,d])=>'  '+c.padEnd(24)+d).join('\n')).join('\n')
  +'\n\n'+SC_RULE+'\nTab: autocomplete · ↑/↓: history\nRead-only · No server shell access\nFiles are stored in this browser only; use download to keep a copy.';
function scProfileLink(ip) {
  if(SECURITY_CONSOLE.capture)return;   // output is going to a file or pipe
  const row=document.createElement('div'), button=document.createElement('button');
  row.className='sc-shortcut';button.type='button';button.textContent='Open attacker profile';
  button.dataset.ip=ip;row.append(button);$('sc-output').append(row);
  scScroll();
}
// Aligned output: tables pad each column to its widest cell, key/value lists pad the labels
function scTable(head,rows){ const w=head.map((h,c)=>Math.max(h.length,...rows.map(r=>String(r[c]??'').length)));
  const line=r=>r.map((v,c)=>c===r.length-1?String(v??''):String(v??'').padEnd(w[c]+2)).join('');
  return [line(head),...rows.map(line)].join('\n'); }
function scKV(rows,indent='',width=0){ const w=width||Math.max(...rows.map(r=>r[0].length))+3; return rows.map(([k,v])=>indent+k.padEnd(w)+v).join('\n'); }
function scEventTable(command,events){   // messages are 'a · b · c' from /api/console/events
  const t=e=>e.ts==null?'–':new Date(e.ts*1000).toLocaleString('en-GB',{day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit',second:'2-digit'}).replace(',','');
  const cells=e=>e.message.split(' · ');
  if(command==='flows')return scTable(['TIME','IP','RISK','TYPE','PORT'],events.map(e=>{const [ip,risk,type,port]=cells(e);return [t(e),ip,risk,type,(port||'').replace('port ','')];}));
  if(command==='honeypot')return scTable(['TIME','IP','EVENT','DETAIL','SESSION'],events.map(e=>{const [ip,ev,detail,ses]=cells(e);return [t(e),ip,(ev||'').replace('cowrie.',''),(d=>d.length>40?d.slice(0,39)+'…':d)(detail||'–'),(ses||'').replace('session ','')];}));
  return scTable(['TIME','ALERT'],events.map(e=>[t(e),e.message.replace(/^Recorded alert · /,'')]));
}
const SC_FOLD_AT=25, SC_FOLD_SHOW=20;   // results longer than 25 lines start folded to 20
function scWrite(message, source='query', ts=null) {
  if(SECURITY_CONSOLE.capture && source==='query'){SECURITY_CONSOLE.capture.push(message);return;}   // piped: filter it first
  const row=document.createElement('div'); row.className='sc-line sc-'+source;
  if(['query','prompt','notice'].includes(source)) {row.textContent=message;if(source==='query')SECURITY_CONSOLE.lastResult=message;
    if(/\[(PASS|FAIL|UNKNOWN)\]/.test(message)) row.innerHTML=row.innerHTML.replace(/\[(PASS|FAIL|UNKNOWN)\]/g,(t,k)=>'<span class="k-'+k.toLowerCase()+'">'+t+'</span>');}
  else {
    const when=document.createElement('time'), kind=document.createElement('b'), body=document.createElement('span');
    when.textContent=ts==null?'Time unavailable':new Date(ts*1000).toLocaleString('en-GB',{day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit',second:'2-digit'});
    kind.textContent=source.toUpperCase(); body.textContent=message; row.append(when,kind,body);
  }
  const output=$('sc-output');output.append(row);
  const lines=source==='query'?message.split('\n').length:0;
  if(lines>SC_FOLD_AT && message!==SECURITY_CONSOLE_HELP){   // help is always shown in full   // long result: show the first lines, the rest behind "Show more"
    row.classList.add('sc-fold','sc-folded');
    const more=document.createElement('button');more.type='button';more.className='sc-more';more.dataset.more=lines-SC_FOLD_SHOW;
    more.textContent='▼ Show '+(lines-SC_FOLD_SHOW)+' more lines';output.append(more);
  }
  while(output.children.length>500) output.firstElementChild.remove();
  scScroll();
}
function scScroll(){ const s=$('sc-screen'); s.scrollTop=s.scrollHeight; }   // keep the live prompt in view
function scOpen(open) {
  $('sc-panel').hidden=!open;$('sc-launch').setAttribute('aria-expanded',String(open));
  if(open){ if(!onPhone()) $('sc-input').focus(); }   // phone: tap the line to type
  else $('sc-launch').focus();
}
async function scCommand(raw, inner=false) {
  const parts=raw.trim().split(/\s+/), command=parts[0].toLowerCase();
  if(!command) return;
  if(!inner&&SECURITY_CONSOLE.busy){$('sc-feedback').textContent='Wait for the current query to finish.';return;}
  if(!inner&&command==='clear' && parts.length===1){$('sc-output').replaceChildren();$('sc-feedback').textContent='';return;}
  if(!inner){
  const echo=document.createElement('div');echo.className='sc-line sc-prompt';
  echo.innerHTML=scPs1Html()+'<br><span class="k-frame">└─$</span> <span class="k-cmd"></span>';echo.querySelector('.k-cmd').textContent=raw;
  $('sc-output').append(echo);scScroll();
  SECURITY_CONSOLE.busy=true;
  $('sc-feedback').textContent='';
  $('sc-input').disabled=true;
  }
  const prevResult=SECURITY_CONSOLE.lastResult;
  try {
    const redirect=raw.match(/^(.+?)\s*(>>?)\s*(\S+)$/);   // cmd > file  /  cmd >> file
    if(redirect){await scRedirect(redirect[1].trim(),redirect[2],redirect[3]);return;}
    const pipe=raw.split('|').map(x=>x.trim());
    if(pipe.length>1){await scPipe(pipe);return;}
    if(await scExtra(parts,raw))return;
    if(scWorkspace(parts))return;
    if(command==='help' && parts.length===1) scWrite(SECURITY_CONSOLE_HELP);
    else if(['alerts','flows','honeypot'].includes(command) && parts.length===1){
      const source={alerts:'alert',flows:'ml',honeypot:'cowrie'}[command],data=await api('/api/console/events?source='+source);
      scWrite(data.events.length?scEventTable(command,data.events):'No saved '+command+' records.');
    } else if(command==='status'&&parts.length===1){
      const [system,health]=await Promise.all([api('/api/system'),api('/api/health')]);
      scWrite('SYSTEM STATUS\n'+SC_RULE+'\n'+scKV([['ML risk model',system.model_loaded?'Loaded':'Not loaded'],['Attack-type model',system.attack_model_loaded?'Loaded':'Not loaded'],
        ['Packet capture',(system.capture.running?'Running':'Off')+(system.capture.error?' · '+system.capture.error:'')],['Cowrie port '+system.honeypot_port,health.cowrie],
        ['Cowrie log',health.cowrie_log_available?'Readable':'Unavailable'],['Firewall tool',system.firewall_available?'Available (rules not verified)':'Unavailable'],['App uptime',system.uptime]]));
    } else if(command==='mitre'&&parts.length===1){
      const data=await api('/api/mitre');
      scWrite(data.observed.length?scTable(['ID','TECHNIQUE','SOURCE','EVENTS'],data.observed.map(t=>[t.id,t.name+(t.estimated?' *':''),t.source,t.events]))+(data.observed.some(t=>t.estimated)?'\n* includes inferred mappings':''):'No observed ATT&CK techniques.');
    }
    else if(command==='diagnose' && parts.length===2 && parts[1].toLowerCase()==='honeypot') {
      const data=await api('/api/console/diagnose/honeypot');
      const bad=data.checks.filter(c=>c.status!=='Pass');
      scWrite('HONEYPOT DIAGNOSTICS\n'+SC_RULE+'\n\n'
        +data.checks.map(c=>scPad('['+c.status.toUpperCase()+']',11)+c.name+(c.status==='Pass'?'':'\n'+' '.repeat(11)+c.detail)).join('\n')
        +'\n\nResult: '+(bad.length?'Attention required':'All checks passed')
        +(data.recommendations.length?'\n\nNext checks\n'+data.recommendations.map(r=>'  • '+r).join('\n'):''));
    } else if(command==='investigate' && parts.length===2) {
      const data=await api('/api/console/investigate/'+encodeURIComponent(parts[1]));
      if(!data.flows && !data.cowrie_events && !data.alerts && !data.redirect) {scWrite('No activity recorded for '+data.ip+'.');return;}
      const stamp=ts=>ts==null?'Unavailable':new Date(ts*1000).toLocaleString('en-GB');
      const sec=(title,rows)=>'\n\n'+title+'\n'+scKV(rows,'  ',17);
      scWrite('IP INVESTIGATION · '+data.ip+'\n'+SC_RULE
        +sec('ML DETECTION',[['Worst risk',data.worst_risk||'No saved flows'],['Flows',data.flows+' ('+data.high_flows+' High)'],['Attack types',data.attack_types.map(t=>t.name+' ('+t.flows+')').join(', ')||'Not classified'],['First flow',stamp(data.first_flow)],['Last flow',stamp(data.last_flow)]])
        +sec('MITIGATION',[['Redirect',data.redirect?(data.redirect.released==null?'Active':'Released')+' · since '+stamp(data.redirect.since):'None'],['Alerts',data.alerts]])
        +sec('COWRIE ACTIVITY',[['Sessions',data.sessions],['Login attempts',data.login_attempts],['Commands',data.commands]])
        +sec('THREAT INTELLIGENCE',[['AbuseIPDB',data.reputation?data.reputation.score+'% · checked '+stamp(data.reputation.checked):'No cached result'],['ATT&CK',data.techniques.join(', ')||'None']])
        +'\n\nFrom stored records only. No lookups or actions were triggered.');
      scProfileLink(data.ip);
    } else if(command==='trace' && parts.length===2) {
      if(!scIp(parts[1])) throw new Error('Enter a valid IPv4 address, e.g. trace 185.220.101.45');
      const data=await api('/api/console/trace/'+encodeURIComponent(parts[1]));
      if(!data.steps.length){scWrite('No activity recorded for '+data.ip+'.');return;}
      const t=ts=>ts==null?'--:--:--':new Date(ts*1000).toLocaleTimeString('en-GB'), gap=' '.repeat(20);
      const day=data.steps[0].ts?new Date(data.steps[0].ts*1000).toLocaleDateString('en-GB',{day:'2-digit',month:'short',year:'numeric'}):'';
      scWrite('ATTACK TIMELINE · '+data.ip+(day?' · '+day:'')+'\n'+SC_RULE+'\n\n'
        +data.steps.map(s=>scPad(t(s.ts),10)+s.step.toUpperCase()+'\n'+' '.repeat(10)+s.detail).join('\n'+' '.repeat(12)+'│\n'+' '.repeat(12)+'▼\n'));
      scProfileLink(data.ip);
    } else if(command==='sudo'||command==='su') scWrite(command+': not permitted · this console is read-only and has no system access');
    else if(inner) throw new Error('command not found: '+parts[0]);
    else {scWrite('zsh: command not found: '+parts[0]+'\nThis console is read-only and does not run Linux commands. Type help for what it can do.');SECURITY_CONSOLE.lastResult=prevResult;}
  } catch(e) {if(inner)throw e;scWrite(command+': '+e.message);SECURITY_CONSOLE.lastResult=prevResult;}
  finally {if(!inner){SECURITY_CONSOLE.busy=false;$('sc-input').disabled=false;$('sc-input').focus();scScroll();}}   // no return here: it would swallow errors thrown for > and |
}
$('sc-launch').onclick=()=>scOpen($('sc-panel').hidden);
$('sc-close').onclick=()=>scOpen(false);
$('sc-size').onclick=()=>{const full=$('sc-panel').classList.toggle('sc-expanded');$('sc-size').setAttribute('aria-label',full?'Restore console size':'Show console full screen');$('sc-size').setAttribute('aria-pressed',String(full));};
$('sc-form').onsubmit=event=>{event.preventDefault();const raw=$('sc-input').value.trim();if(!raw)return;if(scKeepInHistory(raw))SECURITY_CONSOLE.history.push(raw);SECURITY_CONSOLE.history=SECURITY_CONSOLE.history.slice(-200);store.set('consoleHistory',SECURITY_CONSOLE.history);SECURITY_CONSOLE.index=SECURITY_CONSOLE.history.length;$('sc-input').value='';scCommand(raw);};
$('sc-input').onkeydown=event=>{const state=SECURITY_CONSOLE;if(event.key==='ArrowUp'||event.key==='ArrowDown'){event.preventDefault();state.index=Math.max(0,Math.min(state.history.length,state.index+(event.key==='ArrowUp'?-1:1)));$('sc-input').value=state.history[state.index]||'';}};
$('sc-panel').addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();scOpen(false);}});
scPrompt();
$('sc-input').addEventListener('keydown',event=>{
  if(event.key==='Tab'){event.preventDefault();scComplete();}
  if(event.ctrlKey&&event.key.toLowerCase()==='l'){event.preventDefault();if(!SECURITY_CONSOLE.busy)scCommand('clear');}
});
document.addEventListener('click',event=>{
  if(!$('sc-panel').hidden && !$('sc-panel').contains(event.target) && !$('sc-launch').contains(event.target)) scOpen(false);
});

// ─── Extra read-only commands and pipes (only saved ReconHive records; nothing runs on the server) ───
const scPad = (v, n) => String(v ?? '').padEnd(n).slice(0, Math.max(n, String(v ?? '').length));
const scWhen = t => t ? new Date(t * 1000).toLocaleString('en-GB', {day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit'}) : '–';
const scIp = v => /^\d{1,3}(\.\d{1,3}){3}$/.test(v || '');
async function scExtra(parts, raw) {
  const c = parts[0].toLowerCase(), a = parts[1];
  if (c === 'whoami' && parts.length === 1) scWrite('analyst\nRole: read-only investigation · queries ReconHive\'s saved records, no system access');
  else if (c === 'hostname' && parts.length === 1) scWrite('reconhive');
  else if (c === 'uname') scWrite('ReconHive investigation console · read-only · not a Linux shell');
  else if (c === 'stats' && parts.length === 1) {
    const st = await api('/api/stats'), r = st.flows_by_risk || {};
    scWrite('RECONHIVE · ' + new Date().toLocaleString('en-GB') + '\n\n'
      + 'Flows analysed     ' + fmt(st.total_flows) + '\n'
      + '  High             ' + fmt(r.high || 0) + '\n  Medium           ' + fmt(r.medium || 0) + '\n  Low              ' + fmt(r.low || 0) + '\n'
      + 'Sent to honeypot   ' + fmt(st.redirected) + '\n'
      + 'Honeypot sessions  ' + fmt(st.session_count) + '\n'
      + 'Commands captured  ' + fmt(st.commands_captured));
  } else if (c === 'ips' && parts.length <= 2) {
    const rows = (await api('/api/ip-table')).filter(x => !a || x.risk_level === a.toLowerCase());
    const order = {high: 0, medium: 1, low: 2};
    rows.sort((x, y) => order[x.risk_level] - order[y.risk_level] || y.flow_count - x.flow_count);
    scWrite(rows.length ? scPad('IP', 17) + scPad('RISK', 8) + scPad('FLOWS', 7) + scPad('LAST SEEN', 18) + 'HONEYPOT\n'
      + rows.map(x => scPad(x.src_ip, 17) + scPad(x.risk_level.toUpperCase(), 8) + scPad(x.flow_count, 7) + scPad(scWhen(x.last_ts), 18) + (x.redirected ? 'yes' : '–')).join('\n')
      : 'No IPs' + (a ? ' with risk ' + a : '') + '.');
  } else if (c === 'ports' && parts.length === 1) {
    const m = await api('/api/monitor-summary?range=30d');
    scWrite(scPad('PORT', 8) + scPad('SERVICE', 12) + scPad('FLOWS', 8) + scPad('HIGH', 6) + 'MEDIUM\n'
      + (m.top_ports || []).map(p => scPad(p.port, 8) + scPad(p.port_name, 12) + scPad(p.count, 8) + scPad(p.high, 6) + p.medium).join('\n'));
  } else if (c === 'whois' && parts.length === 2) {
    if (!scIp(a)) throw new Error('Enter a valid IPv4 address, e.g. whois 185.220.101.45');
    const [geo, inv] = await Promise.all([api('/api/geo'), api('/api/console/investigate/' + encodeURIComponent(a))]);
    const g = geo.find(x => x.ip === a), rep = inv.reputation;
    scWrite('WHOIS ' + a + '\n\n'
      + 'Location   ' + (g ? [g.city, g.country].filter(x => x && x !== '–').join(', ') : 'Not looked up yet') + '\n'
      + 'ISP        ' + (g?.isp || '–') + '\n'
      + 'AbuseIPDB  ' + (rep ? rep.score + '% abuse confidence' + (rep.days ? ' (last ' + rep.days + ' days)' : '') : 'No cached result') + '\n'
      + 'ReconHive  ' + (inv.worst_risk ? inv.worst_risk + ' risk · ' + inv.flows + ' flows' : 'No flows recorded'));
  } else if (['profile', 'explain', 'replay'].includes(c) && parts.length === 2) {
    if (!scIp(a)) throw new Error('Enter a valid IPv4 address, e.g. ' + c + ' 185.220.101.45');
    if (c === 'profile') { scWrite('Opening ' + a + ' in Attacker Profile…', 'notice'); scOpen(false); openProfile(a); }
    else if (c === 'explain') { scWrite('Opening ' + a + ' in Explainable ML…', 'notice'); scOpen(false); openXai(a); }
    else {
      const ses = (await api('/api/honeypot')).filter(x => x.src_ip === a).sort((x, y) => y.commands.length - x.commands.length)[0];
      if (!ses) { scWrite('No honeypot session recorded for ' + a + '.'); return true; }
      scWrite('Replaying session ' + ses.session_id + ' from ' + a + '…', 'notice'); scOpen(false);
      S.hpSel = ses.session_id; goTo('honeypot');
      setTimeout(() => { const b = $('hp-replay-btn'); if (b && !b.disabled) b.click(); }, 1200);
    }
  } else return false;
  return true;
}
async function scPipe(stages) {   // cmd | grep x | head n | tail n | wc -l
  const outer = SECURITY_CONSOLE.capture; SECURITY_CONSOLE.capture = [];
  try { await scCommand(stages[0], true); }
  finally { var text = SECURITY_CONSOLE.capture.join('\n'); SECURITY_CONSOLE.capture = outer; }
  let lines = text.split('\n');
  for (const st of stages.slice(1)) {
    const [f, ...args] = st.split(/\s+/), arg = args.join(' ');
    if (f === 'grep' && arg) { const q = arg.replace(/^["']|["']$/g, '').toLowerCase(); lines = lines.filter(l => l.toLowerCase().includes(q)); }
    else if (f === 'head' || f === 'tail') { const n = Math.max(1, parseInt((arg || '10').replace(/^-n\s*|^-/, ''), 10) || 10); lines = f === 'head' ? lines.slice(0, n) : lines.slice(-n); }
    else if (f === 'wc' && /^-l$/.test(arg)) lines = [String(lines.filter(l => l.trim()).length)];
    else throw new Error('Unsupported pipe "' + st + '". Use grep <text>, head [n], tail [n] or wc -l.');
  }
  scWrite(lines.join('\n') || '(no matching lines)');
}

// Window style: macOS (dots on the left) or Windows (─ ☐ ✕ on the right); set in Settings → Display
function scSetStyle(v){ v=v==='windows'?'windows':'mac'; store.set('consoleStyle',v);
  $('sc-panel').classList.toggle('sc-mac',v==='mac'); $('sc-panel').classList.toggle('sc-win',v==='windows'); }
scSetStyle(store.get('consoleStyle','mac'));
['sc-min','sc-wmin','sc-wclose'].forEach(id=>$(id).onclick=()=>scOpen(false));
$('sc-wmax').onclick=()=>$('sc-size').click();
$('sc-screen').addEventListener('click',e=>{ if(!window.getSelection().toString() && !e.target.closest('button')) $('sc-input').focus(); });   // click anywhere = type

// Welcome banner, shown once when the page loads (clear removes it, like a real terminal)
const SC_BANNER = String.raw`
 ____                             _   _  _
|  _ \   ___   ___   ___   _ __  | | | |(_)__   __  ___
| |_) | / _ \ / __| / _ \ | '_ \ | |_| || |\ \ / / / _ \
|  _ < |  __/| (__ | (_) || | | ||  _  || | \ V / |  __/
|_| \_\ \___| \___| \___/ |_| |_||_| |_||_|  \_/   \___|`.slice(1);
// Screen output is kept across reloads (this browser only); first visit or after clear shows the banner
const SC_SCREEN_KEY='consoleScreen';
function scBanner(){ const b=document.createElement('div'); b.className='sc-line sc-banner';
  b.innerHTML='<pre class="k-art"></pre><div>ReconHive Security Investigation Console</div><div class="k-sub">ML Detection · Honeypot · Threat Intelligence</div><div class="k-sub">Type \'help\' to view available commands.</div>';
  b.querySelector('pre').textContent=SC_BANNER; $('sc-output').append(b); }
(()=>{ const saved=store.get(SC_SCREEN_KEY,'');
  if(saved) $('sc-output').innerHTML=saved; else scBanner();
  let t; new MutationObserver(()=>{ clearTimeout(t); t=setTimeout(()=>{
    const out=$('sc-output'); while(out.innerHTML.length>300000 && out.children.length>1) out.firstElementChild.remove();   // keep localStorage small
    store.set(SC_SCREEN_KEY,out.innerHTML); },300); }).observe($('sc-output'),{childList:true});
  $('sc-output').addEventListener('click',e=>{ const m=e.target.closest('.sc-more'); if(m){
    const row=m.previousElementSibling, open=row.classList.toggle('sc-folded')===false;
    m.textContent=open?'▲ Show less':'▼ Show '+m.dataset.more+' more lines'; store.set(SC_SCREEN_KEY,$('sc-output').innerHTML); return; } });
  $('sc-output').addEventListener('click',e=>{ const b=e.target.closest('.sc-shortcut button[data-ip]'); if(b){scOpen(false);openProfile(b.dataset.ip);} });
})();
