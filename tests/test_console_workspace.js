const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const stored=new Map(),output=[],input={value:''},feedback={textContent:''},prompt={innerHTML:''},title={textContent:''};
const state={cwd:'/',files:{},dirs:[],lastResult:'',history:[]};
const ctx={SECURITY_CONSOLE:state,TextEncoder,Intl,Date,SC_RULE:'────',
 localStorage:{getItem:k=>stored.get(k),setItem:(k,v)=>stored.set(k,v)},
 store:{set(){}},esc:v=>String(v),
 document:{querySelector:()=>title},
 $:id=>({'sc-input':input,'sc-ps1':prompt})[id]||feedback,
 scWrite:text=>{(state.capture||output).push(text);}};
vm.createContext(ctx);vm.runInContext(fs.readFileSync('src/shared/security_console/workspace.js','utf8'),ctx);
const run=line=>ctx.scWorkspace(line.split(/\s+/));
// a ReconHive command that a > / >> redirect captures instead of printing
ctx.scCommand=async (line,quiet)=>{assert.equal(quiet,true);ctx.scWrite('result of '+line);};

(async()=>{
  // built-in read-only docs
  run('ls');assert.equal(output.at(-1),'docs/');
  run('ls docs');assert.equal(output.at(-1),'help.txt');
  assert.throws(()=>run('cat help.txt'),/No such file/);
  run('cat docs/help.txt');assert.ok(output.at(-1).includes('ReconHive workspace'));
  run('cd docs');assert.equal(state.cwd,'/docs');assert.match(prompt.innerHTML,/~\/docs/);
  run('head help.txt');assert.equal(output.at(-1).split('\n').length,10);
  run('tail help.txt');assert.equal(output.at(-1).split('\n').length,10);
  run('wc help.txt');assert.match(output.at(-1),/lines · .* words · .* bytes/);
  assert.throws(()=>run('rm help.txt'),/Permission denied/);
  assert.throws(()=>run('mkdir notes'),/Permission denied/);
  run('cd ~');assert.equal(state.cwd,'/');run('pwd');assert.equal(output.at(-1),'~');

  // own folders and files, saved in browser storage
  run('mkdir cases');assert.deepEqual([...state.dirs],['/cases']);
  assert.throws(()=>run('mkdir cases'),/File exists/);
  assert.throws(()=>run('mkdir bad/name'),/No such file or directory/);
  run('cd cases');
  await ctx.scRedirect('alerts','>','case.txt');
  await ctx.scRedirect('trace 1.2.3.4','>>','case.txt');
  assert.equal(state.files['/cases/case.txt'],'result of alerts\nresult of trace 1.2.3.4');
  assert.equal(JSON.parse(stored.get('reconhive_console_files'))['/cases/case.txt'],state.files['/cases/case.txt']);
  await ctx.scRedirect('alerts','>','case.txt');assert.equal(state.files['/cases/case.txt'],'result of alerts');   // > replaces
  assert.equal(output.includes('result of alerts'),false);   // redirected output is not printed
  run('cat case.txt');assert.equal(output.at(-1),'result of alerts');
  run('cd ..');run('find case');assert.equal(output.at(-1),'~/cases\n~/cases/case.txt');   // folder and file names both match
  run('tree');assert.ok(output.at(-1).includes('case.txt'));
  run('echo "a note"');assert.equal(output.at(-1),'a note');

  // removing and limits of what can be removed
  assert.throws(()=>run('rmdir cases'),/Directory not empty/);
  assert.throws(()=>run('rm cases'),/use rmdir/);
  run('rm cases/case.txt');assert.equal(state.files['/cases/case.txt'],undefined);
  run('rmdir cases');assert.deepEqual([...state.dirs],[]);
  assert.throws(()=>run('cat'),/missing or extra argument/);
  assert.equal(run('sudo'),false);   // not a workspace command

  // a reload keeps saved files and rebuilds their folders
  stored.set('reconhive_console_files',JSON.stringify({'/saved/old.txt':'kept','/docs/x.txt':'not allowed'}));
  stored.set('reconhive_console_dirs','[]');
  const files=ctx.scLoadFiles();assert.deepEqual({...files},{'/saved/old.txt':'kept'});
  assert.deepEqual([...ctx.scLoadDirs(files)],['/saved']);

  // tab completion
  input.value='hea';input.selectionStart=input.selectionEnd=3;ctx.scComplete();assert.equal(input.value,'head ');
  input.value='cat do';input.selectionStart=input.selectionEnd=6;ctx.scComplete();assert.equal(input.value,'cat docs/');
  console.log('PASS: read-only docs, navigation, folders, > and >> redirection, head/tail/wc, find/tree, rm/rmdir rules, reload and completion.');
})().catch(error=>{console.error(error);process.exitCode=1;});
