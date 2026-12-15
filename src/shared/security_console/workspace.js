// Browser-only workspace (like a small home folder). These paths never access the server filesystem.
// /docs is built in and read-only; everything else is created by the analyst with mkdir, nano and > / >>.
const SC_COMMANDS=['help','trace','status','alerts','flows','honeypot','mitre','investigate','diagnose','pwd','ls','cd','mkdir','rmdir','nano','cat','download','rm','history','clear','tree','find','head','tail','wc','date','echo',
  'whoami','hostname','uname','stats','ips','ports','whois','profile','explain','replay','grep'];
const SC_DOCS={'/docs/help.txt':'ReconHive workspace\n\n~/docs    Console documentation (read-only)\n~         Your own folders and files, stored in this browser\n\nWrite your own notes:\n  nano case.txt                open the editor (Ctrl+O save, Ctrl+X exit)\n\nSave a result to a file:\n  alerts > alerts.txt          write (replaces the file)\n  trace 1.2.3.4 >> case.txt    add to the end of the file\n  echo "note" >> case.txt      add your own note\n\nFolders:\n  mkdir cases                  create a folder\n  cd cases                     go into it (cd .. goes back)\n  ls                           list files here\n\nThen: cat case.txt to read it, download case.txt to keep a copy, rm case.txt to delete it.\nFiles stay in this browser only. They are not server files and this is not a Linux shell.'};
const SC_NAME=/^[A-Za-z0-9][\w.-]{0,63}$/, SC_FILES_KEY='reconhive_console_files', SC_DIRS_KEY='reconhive_console_dirs';
function scLoadFiles(){
  try {
    const files=JSON.parse(localStorage.getItem(SC_FILES_KEY)||'{}');
    if(!files || typeof files!=='object' || Array.isArray(files)) return {};
    return Object.fromEntries(Object.entries(files).filter(([path,text])=>scUserPath(path)&&typeof text==='string'&&text.length<=200000).slice(0,50));
  }catch(e){return {};}
}
function scLoadDirs(files){
  let dirs=[];
  try { dirs=JSON.parse(localStorage.getItem(SC_DIRS_KEY)||'[]'); if(!Array.isArray(dirs)) dirs=[]; } catch(e){}
  dirs=dirs.filter(scUserPath);
  for(const path of Object.keys(files)) for(let d=scParent(path);d!=='/';d=scParent(d)) if(!dirs.includes(d)) dirs.push(d);   // e.g. files saved in the old /saved folder
  return dirs;
}
const scUserPath=p=>typeof p==='string'&&p.split('/').slice(1).every(n=>SC_NAME.test(n))&&p.length>1&&!scInDocs(p);
const scInDocs=p=>p==='/docs'||p.startsWith('/docs/');
const scParent=p=>p.slice(0,p.lastIndexOf('/'))||'/';
const scIsDir=p=>p==='/'||p==='/docs'||SECURITY_CONSOLE.dirs.includes(p);
function scPath(path='.'){
  path=path.replace(/^~(?=\/|$)/,'/');   // ~ is the workspace root
  const parts=(path.startsWith('/')?[]:SECURITY_CONSOLE.cwd.split('/').filter(Boolean));
  for(const part of path.split('/')){if(part==='..')parts.pop();else if(part&&part!=='.')parts.push(part);}
  return '/'+parts.join('/');
}
function scDir(){return '~'+(SECURITY_CONSOLE.cwd==='/'?'':SECURITY_CONSOLE.cwd);}
function scPromptText(){return '┌──(analyst㉿reconhive)-['+scDir()+']';}   // Kali-style first line; the second line is └─$
function scPrompt(){ $('sc-ps1').innerHTML=scPs1Html(); document.querySelector('.sc-title strong').textContent='analyst㉿reconhive: '+scDir(); }
function scPs1Html(){return '<span class="k-frame">┌──(</span><span class="k-user">analyst㉿reconhive</span><span class="k-frame">)-[</span><span class="k-path">'+esc(scDir())+'</span><span class="k-frame">]</span>';}
function scFileText(path){return SC_DOCS[path]??SECURITY_CONSOLE.files[path];}
function scStore(files,dirs){   // write to this browser; limits keep localStorage small
  const payload=JSON.stringify(files);
  if(Object.keys(files).length>50 || payload.length>1000000)throw new Error('workspace full (50 files / 1 MB). Download and rm some files first.');
  if(dirs.length>30)throw new Error('too many folders (30 max).');
  localStorage.setItem(SC_FILES_KEY,payload);localStorage.setItem(SC_DIRS_KEY,JSON.stringify(dirs));
  SECURITY_CONSOLE.files=files;SECURITY_CONSOLE.dirs=dirs;
}
function scCheckNew(name,path,kind){   // can a file / folder be created at path?
  if(scInDocs(path))throw new Error(name+': Permission denied');
  if(!scIsDir(scParent(path)))throw new Error(name+': No such file or directory');
  if(!SC_NAME.test(path.split('/').pop()))throw new Error(name+': use letters, numbers, dot, dash or underscore');
  if(kind==='file'&&scIsDir(path))throw new Error(name+': Is a directory');
}
// cmd > file / cmd >> file: run the command without printing, write what it would have printed
async function scRedirect(left,op,name){
  const path=scPath(name);
  scCheckNew(name,path,'file');
  const outer=SECURITY_CONSOLE.capture;SECURITY_CONSOLE.capture=[];
  let text;
  try { await scCommand(left,true); } finally { text=SECURITY_CONSOLE.capture.join('\n'); SECURITY_CONSOLE.capture=outer; }
  const old=SECURITY_CONSOLE.files[path];
  scStore({...SECURITY_CONSOLE.files,[path]:op==='>>'&&old?old+'\n'+text:text},SECURITY_CONSOLE.dirs);
}
function scList(dir){   // direct children of a folder: folders first (with /), then files
  const kids=new Set();
  for(const p of [...SECURITY_CONSOLE.dirs.map(d=>d+'/'),'/docs/',...Object.keys(SC_DOCS),...Object.keys(SECURITY_CONSOLE.files)]){
    const base=dir==='/'?'/':dir+'/';
    if(!p.startsWith(base)||p===base)continue;
    const rest=p.slice(base.length),cut=rest.indexOf('/');
    kids.add(cut<0?rest:rest.slice(0,cut+1));
  }
  return [...kids].sort((a,b)=>(b.endsWith('/')-a.endsWith('/'))||a.localeCompare(b));
}
function scTree(dir,pad=''){
  return scList(dir).map((n,i,all)=>{const last=i===all.length-1;
    return pad+(last?'└── ':'├── ')+n+(n.endsWith('/')?scTree(scPath(dir+'/'+n),pad+(last?'    ':'│   ')):'');}).map(l=>'\n'+l).join('');
}
function scWorkspace(parts){
  const command=parts[0].toLowerCase(),arg=parts[1];
  if(!['pwd','ls','cd','mkdir','rmdir','nano','cat','download','rm','history','tree','find','head','tail','wc','date','echo'].includes(command))return false;
  if(command==='echo'){scWrite(parts.slice(1).join(' ').replace(/^(["'])(.*)\1$/,'$2'));return true;}
  if(parts.length>2 || (['cat','download','rm','mkdir','rmdir','nano','find','head','tail','wc'].includes(command)&&!arg) || (['pwd','history','tree','date'].includes(command)&&arg))throw new Error('missing or extra argument. Type help for usage.');
  const path=scPath(arg||(command==='cd'?'/':'.'));
  if(command==='pwd')scWrite(scDir());
  else if(command==='date')scWrite(new Date().toLocaleString('en-GB')+' · '+Intl.DateTimeFormat().resolvedOptions().timeZone);
  else if(command==='tree')scWrite('~'+scTree('/'));
  else if(command==='find')scWrite(['/docs',...SECURITY_CONSOLE.dirs,...Object.keys({...SC_DOCS,...SECURITY_CONSOLE.files})].filter(p=>p.split('/').pop().toLowerCase().includes(arg.toLowerCase())).sort().map(p=>'~'+p).join('\n')||'No matching files.');
  else if(command==='history')scWrite(SECURITY_CONSOLE.history.length?'RECENT COMMANDS\n'+SC_RULE+'\n'+SECURITY_CONSOLE.history.slice(-10).map((line,i)=>String(i+1).padStart(3)+'  '+line).join('\n'):'No command history.');
  else if(command==='cd'){
    if(!scIsDir(path))throw new Error(arg+': No such directory');
    SECURITY_CONSOLE.cwd=path;store.set('consoleCwd',path);scPrompt();
  } else if(command==='ls'){
    if(!scIsDir(path))throw new Error('cannot access '+arg+': No such directory');
    scWrite(scList(path).join('\n')||'(empty)');
  } else if(command==='mkdir'){
    if(scIsDir(path)||scFileText(path)!==undefined)throw new Error('cannot create directory '+arg+': File exists');
    scCheckNew('cannot create directory '+arg,path,'dir');
    scStore(SECURITY_CONSOLE.files,[...SECURITY_CONSOLE.dirs,path]);
  } else if(command==='rmdir'){
    if(scInDocs(path))throw new Error('failed to remove '+arg+': Permission denied');
    if(!SECURITY_CONSOLE.dirs.includes(path))throw new Error('failed to remove '+arg+': No such directory');
    if(scList(path).length)throw new Error('failed to remove '+arg+': Directory not empty');
    if(SECURITY_CONSOLE.cwd===path||SECURITY_CONSOLE.cwd.startsWith(path+'/'))throw new Error('failed to remove '+arg+': you are inside it (cd .. first)');
    scStore(SECURITY_CONSOLE.files,SECURITY_CONSOLE.dirs.filter(d=>d!==path));
  } else if(command==='nano'){
    if(SECURITY_CONSOLE.capture)throw new Error('cannot be used with > or |');
    if(scIsDir(path))throw new Error(arg+': Is a directory');
    if(scFileText(path)===undefined)scCheckNew(arg,path,'file');
    scNano(path);
  } else if(command==='rm'){
    if(scIsDir(path))throw new Error('cannot remove '+arg+': Is a directory (use rmdir)');
    if(SC_DOCS[path])throw new Error('cannot remove '+arg+': Permission denied');
    if(!Object.hasOwn(SECURITY_CONSOLE.files,path))throw new Error('cannot remove '+arg+': No such file or directory');
    const files={...SECURITY_CONSOLE.files};delete files[path];scStore(files,SECURITY_CONSOLE.dirs);
  } else {
    if(scIsDir(path))throw new Error(arg+': Is a directory');
    const text=scFileText(path);
    if(text===undefined)throw new Error(arg+': No such file or directory');
    if(command==='head'||command==='tail')scWrite((command==='head'?text.split('\n').slice(0,10):text.split('\n').slice(-10)).join('\n'));
    else if(command==='wc')scWrite((text.match(/\n/g)||[]).length+' lines · '+(text.trim()?text.trim().split(/\s+/).length:0)+' words · '+new TextEncoder().encode(text).length+' bytes\n'+arg);
    else if(command==='download'){
      const url=URL.createObjectURL(new Blob([text],{type:'text/plain;charset=utf-8'})),link=document.createElement('a');
      link.href=url;link.download=path.split('/').pop();link.addEventListener('click',event=>event.stopPropagation());document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
      scWrite('Download requested: '+link.download,'notice');
    } else scWrite(text||'(empty file)');
  }
  return true;
}
function scComplete(){
  const input=$('sc-input');
  if(input.selectionStart!==input.value.length || input.selectionEnd!==input.value.length)return;
  const tokens=input.value.split(/\s+/),prefix=tokens.pop(),command=tokens[0]?.toLowerCase();
  let choices=[];
  if(!tokens.length)choices=SC_COMMANDS;
  else if(command==='diagnose'&&tokens.length===1)choices=['honeypot'];
  else if(['cd','ls','cat','nano','download','rm','rmdir','head','tail','wc','>','>>'].includes(tokens[tokens.length-1]?.toLowerCase()) || (['cd','ls','cat','nano','download','rm','rmdir','head','tail','wc'].includes(command)&&tokens.length===1)){
    const slash=prefix.lastIndexOf('/'),base=prefix.slice(0,slash+1),directory=scPath(base||'.');
    choices=scIsDir(directory)?scList(directory).map(n=>base+n):[];
    if(['cd','rmdir'].includes(command))choices=choices.filter(p=>p.endsWith('/'));
  }
  const matches=choices.filter(c=>c.startsWith(prefix));
  if(!matches.length){$('sc-feedback').textContent='No completion.';return;}
  let common=matches[0];for(const candidate of matches)while(!candidate.startsWith(common))common=common.slice(0,-1);
  input.value=(tokens.length?tokens.join(' ')+' ':'')+common+(matches.length===1&&!common.endsWith('/')?' ':'');
  $('sc-feedback').textContent=matches.length>1?matches.join('  '):'';
}

// nano: small full-window editor. Ctrl+O / Ctrl+S save, Ctrl+X exit (asks to save changes). /docs opens read-only.
function scNano(path){
  const ro=scInDocs(path), text=scFileText(path)??'', name=path.split('/').pop();
  let box=$('sc-nano');
  if(!box){
    box=document.createElement('div');box.id='sc-nano';box.className='sc-nano';
    box.innerHTML='<div class="nano-top"><span>GNU nano</span><b id="nano-name"></b><span id="nano-mod"></span></div>'
      +'<textarea id="nano-text" spellcheck="false" aria-label="File contents"></textarea>'
      +'<div class="nano-msg" id="nano-msg"></div>'
      +'<div class="nano-keys"><button type="button" data-k="o"><kbd>^O</kbd> Write Out</button><button type="button" data-k="x"><kbd>^X</kbd> Exit</button></div>';
    $('sc-panel').append(box);
    box.querySelector('.nano-keys').onclick=e=>{const b=e.target.closest('button');if(b)scNanoKey(b.dataset.k);};
    $('nano-text').addEventListener('input',()=>{SECURITY_CONSOLE.nano.dirty=true;$('nano-mod').textContent='Modified';});
    box.addEventListener('keydown',e=>{
      const n=SECURITY_CONSOLE.nano;
      if(n.ask){ e.preventDefault();e.stopPropagation(); const k=e.key.toLowerCase();
        if(k==='y'){scNanoKey('o');scNanoClose();} else if(k==='n')scNanoClose(); else if(k==='c'||k==='escape'){n.ask=false;$('nano-msg').textContent='';$('nano-text').focus();} return; }
      if(e.key==='Escape'){e.preventDefault();e.stopPropagation();scNanoKey('x');return;}   // Esc must not close the whole console
      if(e.ctrlKey&&['o','s','x'].includes(e.key.toLowerCase())){e.preventDefault();e.stopPropagation();scNanoKey(e.key.toLowerCase()==='x'?'x':'o');}
    });
  }
  SECURITY_CONSOLE.nano={path,ro,dirty:false,ask:false};
  $('nano-name').textContent=name+(ro?'  [ Read-only ]':scFileText(path)===undefined?'  [ New File ]':'');
  $('nano-mod').textContent='';$('nano-msg').textContent='';
  $('nano-text').value=text;$('nano-text').readOnly=ro;
  box.hidden=false;setTimeout(()=>$('nano-text').focus(),0);
}
function scNanoKey(k){
  const n=SECURITY_CONSOLE.nano;
  if(k==='o'){
    if(n.ro){$('nano-msg').textContent='[ File is read-only ]';return;}
    try { scStore({...SECURITY_CONSOLE.files,[n.path]:$('nano-text').value},SECURITY_CONSOLE.dirs); }
    catch(e){$('nano-msg').textContent='[ '+e.message+' ]';return;}
    n.dirty=false;$('nano-mod').textContent='';$('nano-name').textContent=n.path.split('/').pop();
    $('nano-msg').textContent='[ Wrote '+$('nano-text').value.split('\n').length+' lines ]';
  } else if(n.dirty){n.ask=true;$('nano-msg').textContent='Save modified buffer?   Y Yes    N No    C Cancel';}
  else scNanoClose();
}
function scNanoClose(){ $('sc-nano').hidden=true;SECURITY_CONSOLE.nano=null;$('sc-input').focus();scScroll(); }
