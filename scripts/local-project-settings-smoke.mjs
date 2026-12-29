import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import nativeFs from 'node:fs';
import { readSettingsJson, updateSettingsJson } from './settings-storage.mjs';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import net from 'node:net';
import { pathToFileURL } from 'node:url';
import { assertReceipt, createScratch, removeScratch } from '../dist/scratchSafety.js';
import { readWorkspaceProfile, saveWorkspaceProfile, profilePathForRoot } from '../dist/profileStore.js';
import { trustProjectHooks, revokeProjectHooks } from '../dist/projectTrust.js';
import { startLocalProjectSettings } from './local-project-settings.mjs';
import { resolveBashRuntime } from '../dist/bashOps.js';
import { nativeFilesystemRoots } from '../dist/config.js';
import { withWindowsExclusiveLock } from './windows-exclusive-lock.mjs';

const scratch=await createScratch();
const originalHome=process.env.CODEXPRO_HOME;
const originalTrustDir=process.env.CODEXPRO_TRUST_DIR;
const launcher=path.resolve('scripts/codexpro.mjs');
let editor,child,browser;
let checkedDuplicate=false;
try {
  const dirs={};
  for(const name of ['primary','project with spaces','other-project','private-state','host-scope']){
    const dir=path.join(scratch.root,name);await fs.mkdir(dir);dirs[name]=await fs.realpath(dir);
  }
  const root=dirs.primary, project=dirs['project with spaces'], other=dirs['other-project'], home=dirs['private-state'], host=dirs['host-scope'];
  const extraProjects=[];
  for(let i=1;i<=5;i++){const dir=path.join(scratch.root,'external project '+i+(i===5?path.delimiter+' literal':''));await fs.mkdir(dir);extraProjects.push(await fs.realpath(dir));}
  const runningProjects=[project,other,...extraProjects];
  process.env.CODEXPRO_HOME=home;
  // The editor's hooks bridge spawns the contract CLI with the inherited
  // environment, so trust must resolve inside the fixture home instead of the
  // real user trust directory. Launcher starts below strip CODEXPRO_* on
  // purpose and never see this directory.
  await fs.mkdir(path.join(home,'trust-fixture'),{recursive:true});
  const trustDirFixture=await fs.realpath(path.join(home,'trust-fixture'));
  process.env.CODEXPRO_TRUST_DIR=trustDirFixture;
  await fs.writeFile(path.join(home,'user-preferences.json'),JSON.stringify({autoUpdateEnabled:false,examplePreservedPreference:42}));
  const port=await new Promise((resolve,reject)=>{const s=net.createServer();s.on('error',reject);s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>resolve(p));});});
  const fixtureCredential=randomBytes(32).toString('hex');
  saveWorkspaceProfile(root,{accessProfile:'full',hostScopeRoots:[host],tunnel:'none',port:String(port),mode:'agent',bash:'off',write:'off',toolMode:'minimal',token:fixtureCredential,hookOverrides:{'h0123456789abcdef':false}});
  // Simulate an antivirus or a sharing violation at the atomic replacement
  // boundary; do not allow a retry to overwrite an independent external edit.
  const storageFixture=path.join(home,'storage-fixture.json');
  updateSettingsJson(storageFixture,()=>({value:1}));
  const rename=nativeFs.renameSync;
  if(process.platform==='win32'){
    let attempts=0;
    try{
      nativeFs.renameSync=(from,to)=>{
        if(to===storageFixture&&++attempts<=2)throw Object.assign(new Error('fixture sharing violation'),{code:'EBUSY'});
        return rename(from,to);
      };
      updateSettingsJson(storageFixture,()=>({value:2}));
      assert.equal(attempts,3);
      assert.deepEqual(readSettingsJson(storageFixture),{value:2});
      attempts=0;
      nativeFs.renameSync=(from,to)=>{
        if(to===storageFixture&&++attempts===1){
          nativeFs.writeFileSync(storageFixture,JSON.stringify({value:999}));
          throw Object.assign(new Error('fixture sharing violation'),{code:'EPERM'});
        }
        return rename(from,to);
      };
      assert.throws(()=>updateSettingsJson(storageFixture,()=>({value:3})),/settings changed elsewhere/i);
      assert.deepEqual(readSettingsJson(storageFixture),{value:999});
      assert.equal(attempts,1);
    }finally{nativeFs.renameSync=rename;}
    // A real exclusive Windows handle can also prevent the initial snapshot
    // read, before the replacement retry loop is reached.
    await withWindowsExclusiveLock(storageFixture,1800,async()=>{
      assert.throws(()=>nativeFs.readFileSync(storageFixture),error=>['EBUSY','EPERM','EACCES'].includes(error.code));
      const program=`import {updateSettingsJson} from ${JSON.stringify(pathToFileURL(path.resolve('scripts/settings-storage.mjs')).href)}; updateSettingsJson(process.argv[1],current=>({value:current.value+1}));`;
      const writer=spawn(process.execPath,['--input-type=module','-e',program,storageFixture],{windowsHide:true,stdio:['ignore','pipe','pipe']});
      let errors='';writer.stderr.on('data',chunk=>{errors+=String(chunk);});
      const timer=setTimeout(()=>writer.kill(),10000);
      try{const [code,signal]=await once(writer,'close');assert.equal(code,0,`exclusive-handle writer failed (${signal??''}): ${errors}`);}
      finally{clearTimeout(timer);}
    });
    assert.deepEqual(readSettingsJson(storageFixture),{value:1000});
  }
  // A lock-free reader racing an atomic replacement must return a consistent
  // snapshot, without weakening the transaction's stale-edit rejection above.
  const readRaceFile=path.join(home,'read-race.json');
  const readRaceStage=path.join(home,'read-race-stage.json');
  updateSettingsJson(readRaceFile,()=>({value:1}));
  nativeFs.writeFileSync(readRaceStage,JSON.stringify({value:2}),{flag:'wx'});
  const openSync=nativeFs.openSync;
  let readRaceInjected=false;
  try{
    nativeFs.openSync=(name,...args)=>{
      if(name===readRaceFile&&args[0]==='r'&&!readRaceInjected){
        readRaceInjected=true;
        nativeFs.renameSync(readRaceStage,readRaceFile);
      }
      return openSync(name,...args);
    };
    assert.deepEqual(readSettingsJson(readRaceFile),{value:2});
    assert(readRaceInjected,'atomic replacement race was not exercised');
  }finally{nativeFs.openSync=openSync;}
  // Known dead owners remain recoverable. An empty or malformed lock is
  // ambiguous even when its creation time is old (NTFS name tunneling can
  // carry an old birthtime to a freshly opened lock).
  const recoveryFixture=path.join(home,'lock-recovery-fixture.json');
  const recoveryLock=recoveryFixture+'.lock';
  updateSettingsJson(recoveryFixture,()=>({round:1}));
  const deadRecord=JSON.stringify({pid:999999999,createdAt:'2026-01-01T00:00:00.000Z'});
  nativeFs.writeFileSync(recoveryLock,deadRecord,{flag:'wx'});
  {const started=Date.now();updateSettingsJson(recoveryFixture,()=>({round:2}));const elapsed=Date.now()-started;assert(elapsed<4000,`dead-holder recovery took ${elapsed} ms`);}
  assert.equal(readSettingsJson(recoveryFixture).round,2);
  const fileIdentity=stat=>[stat.dev,stat.ino,stat.birthtimeNs,stat.nlink].map(String).join(':');
  async function removeFixtureLock(file,expected){
    await assertReceipt(scratch);
    const current=nativeFs.lstatSync(file,{bigint:true});
    assert(current.isFile()&&!current.isSymbolicLink()&&current.nlink===1n);
    const relative=path.relative(scratch.root,file);
    assert(relative&&!path.isAbsolute(relative)&&relative!=='..'&&!relative.startsWith('..'+path.sep));
    assert.equal(path.relative(home,path.dirname(file)),'');
    assert.equal(path.relative(home,nativeFs.realpathSync.native(home)),'');
    assert.equal(path.relative(file,nativeFs.realpathSync.native(file)),'');
    assert.equal(fileIdentity(current),fileIdentity(expected),'fixture lock identity changed');
    nativeFs.unlinkSync(file);
    assert(!nativeFs.existsSync(file),'fixture lock still exists');
  }
  // Allow a prior filename's cached birthtime to age, then keep the new
  // writer's actual empty descriptor open during contention.
  await new Promise(resolve=>setTimeout(resolve,2300));
  const pendingFd=nativeFs.openSync(recoveryLock,'wx',0o600);
  const pendingStat=nativeFs.fstatSync(pendingFd,{bigint:true});
  try{
    assert.throws(()=>updateSettingsJson(recoveryFixture,()=>({round:3})),/settings storage is busy|unverified lock/i);
    assert.equal(readSettingsJson(recoveryFixture).round,2);
    assert.equal(fileIdentity(nativeFs.lstatSync(recoveryLock,{bigint:true})),fileIdentity(pendingStat));
    assert.equal(nativeFs.fstatSync(pendingFd,{bigint:true}).size,0n);
    console.log('Record-less live lock retained despite old or tunneled creation time');
  }finally{
    nativeFs.closeSync(pendingFd);
    await removeFixtureLock(recoveryLock,pendingStat);
  }
  nativeFs.writeFileSync(recoveryLock,'{"pid":',{flag:'wx'});
  const malformedStat=nativeFs.lstatSync(recoveryLock,{bigint:true});
  try{
    assert.throws(()=>updateSettingsJson(recoveryFixture,()=>({round:3})),/settings storage is busy|unverified lock/i);
    assert.equal(nativeFs.readFileSync(recoveryLock,'utf8'),'{"pid":');
    assert.equal(readSettingsJson(recoveryFixture).round,2);
  }finally{await removeFixtureLock(recoveryLock,malformedStat);}
  // A second recovery attempt must not steal an existing recovery claim.
  nativeFs.writeFileSync(recoveryLock,deadRecord,{flag:'wx'});
  const recoveryClaim=recoveryLock+'.recover';
  const claimBody=JSON.stringify({pid:process.pid,createdAt:new Date().toISOString()});
  nativeFs.writeFileSync(recoveryClaim,claimBody,{flag:'wx'});
  const claimStat=nativeFs.lstatSync(recoveryClaim,{bigint:true});
  try{
    assert.throws(()=>updateSettingsJson(recoveryFixture,()=>({round:3})),/settings storage is busy|unverified lock/i);
    assert.equal(nativeFs.readFileSync(recoveryClaim,'utf8'),claimBody);
    assert.equal(nativeFs.readFileSync(recoveryLock,'utf8'),deadRecord);
  }finally{await removeFixtureLock(recoveryClaim,claimStat);}
  updateSettingsJson(recoveryFixture,()=>({round:3}));
  assert.equal(readSettingsJson(recoveryFixture).round,3);
  // Competing independent recovery processes both preserve the serialized
  // read-modify-write result, with no orphaned lock or recovery claim.
  const concurrentFile=path.join(home,'concurrent-recovery.json');
  const concurrentGate=path.join(home,'concurrent-recovery.ready');
  updateSettingsJson(concurrentFile,()=>({round:0}));
  nativeFs.writeFileSync(concurrentFile+'.lock',deadRecord,{flag:'wx'});
  const recoveryProgram=`import fs from 'node:fs'; import {updateSettingsJson} from ${JSON.stringify(pathToFileURL(path.resolve('scripts/settings-storage.mjs')).href)};
    const deadline=Date.now()+5000;
    while(!fs.existsSync(process.argv[2])){if(Date.now()>=deadline)throw new Error('fixture gate timeout');await new Promise(resolve=>setTimeout(resolve,10));}
    updateSettingsJson(process.argv[1],current=>{Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,150);return {round:current.round+1};});`;
  const contenders=Array.from({length:2},()=>{
    const worker=spawn(process.execPath,['--input-type=module','-e',recoveryProgram,concurrentFile,concurrentGate],{windowsHide:true,stdio:['ignore','ignore','pipe'],timeout:15000});
    let errors='';worker.stderr.on('data',chunk=>{errors+=String(chunk);});
    return once(worker,'close').then(([code,signal])=>({code,signal,errors}));
  });
  nativeFs.writeFileSync(concurrentGate,'ready',{flag:'wx'});
  const contenderResults=await Promise.allSettled(contenders);
  for(const outcome of contenderResults){
    assert.equal(outcome.status,'fulfilled',String(outcome.reason??''));
    assert.equal(outcome.value.code,0,JSON.stringify(outcome.value));
  }
  assert.equal(readSettingsJson(concurrentFile).round,2);
  assert(!nativeFs.existsSync(concurrentFile+'.lock')&&!nativeFs.existsSync(concurrentFile+'.lock.recover'));
  {
    const holder=spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore',windowsHide:true});
    try{
      await once(holder,'spawn');
      const liveLock=JSON.stringify({pid:holder.pid,createdAt:new Date().toISOString()});
      nativeFs.writeFileSync(recoveryLock,liveLock);
      const started=Date.now();
      assert.throws(()=>updateSettingsJson(recoveryFixture,()=>({round:4})),/settings storage is busy/i);
      const elapsed=Date.now()-started;
      assert(elapsed>=4500&&elapsed<9500,`live-writer busy took ${elapsed} ms`);
      assert.equal(nativeFs.readFileSync(recoveryLock,'utf8'),liveLock,'a live writer\'s lock must not be touched');
    }finally{holder.kill();await once(holder,'close').catch(()=>{});}
    // Once that holder is gone, the same lock recovers.
    nativeFs.writeFileSync(recoveryLock,JSON.stringify({pid:999999998,createdAt:new Date().toISOString()}));
    updateSettingsJson(recoveryFixture,()=>({round:4}));
    assert.equal(readSettingsJson(recoveryFixture).round,4);
  }
  const selfLock=JSON.stringify({pid:process.pid,createdAt:new Date().toISOString()});
  nativeFs.writeFileSync(recoveryLock,selfLock);
  {const started=Date.now();assert.throws(()=>updateSettingsJson(recoveryFixture,()=>({round:5})),/already holds this settings lock|settings storage is busy/i);assert(Date.now()-started<3000,'in-process reentrancy must fail fast');}
  assert.equal(nativeFs.readFileSync(recoveryLock,'utf8'),selfLock,'our own in-process lock must never be stolen');
  nativeFs.rmSync(recoveryLock,{force:true});
  nativeFs.mkdirSync(recoveryLock);
  assert.throws(()=>updateSettingsJson(recoveryFixture,()=>({round:6})),/settings storage is busy/i);
  assert.ok(nativeFs.statSync(recoveryLock).isDirectory(),'a lock-shaped directory must not be removed');
  nativeFs.rmSync(recoveryLock,{recursive:true,force:true});
  updateSettingsJson(recoveryFixture,()=>({round:7}));
  assert.equal(readSettingsJson(recoveryFixture).round,7);
  await fs.writeFile(storageFixture,Buffer.from([123,34,120,34,58,34,255,34,125]));
  assert.throws(()=>readSettingsJson(storageFixture),/malformed/i);
  assert.throws(()=>updateSettingsJson(storageFixture,()=>({value:4})),/malformed/i);
  assert.ok(!(await fs.readdir(home)).some(name=>name.endsWith('.lock')||name.endsWith('.tmp')));
  console.log('Settings storage retry, independent edit protection, malformed UTF-8 rejection and cleanup passed');
  const profileFile=profilePathForRoot(root);
  const initialBytes=await fs.readFile(profileFile);
  const lockFile=profileFile+'.lock';
  await fs.writeFile(lockFile,JSON.stringify({pid:process.pid}),{flag:'wx'});
  try{
    assert.throws(()=>saveWorkspaceProfile(root,{...readWorkspaceProfile(root),toolCards:false}),/settings.*busy|already holds this settings lock/i);
    const cliEnv=Object.fromEntries(Object.entries(process.env).filter(([key])=>!/^CODEXPRO_|^CODEBASE_BRIDGE_/i.test(key)));
    cliEnv.CODEXPRO_HOME=home;
    const blocked=spawnSync(process.execPath,[launcher,'settings','set','--root',root,'--tunnel','none','--bash','off'],{cwd:root,env:cliEnv,encoding:'utf8',timeout:10000,windowsHide:true});
    assert.notEqual(blocked.status,0);
    assert.match(blocked.stderr+blocked.stdout,/settings.*busy/i);
    assert.deepEqual(await fs.readFile(profileFile),initialBytes);
  }finally{await fs.unlink(lockFile);}
  const stale=readWorkspaceProfile(root);
  saveWorkspaceProfile(root,{...stale,toolCards:false},stale);
  assert.throws(()=>saveWorkspaceProfile(root,{...stale,toolCards:true},stale),/settings changed elsewhere/i);
  const latest=readWorkspaceProfile(root);
  assert.equal(latest.toolCards,false);
  const {toolCards:_fixtureOnly,...restored}=latest;
  saveWorkspaceProfile(root,restored,latest);
  assert.ok(!(await fs.readdir(path.dirname(profileFile))).some(name=>name.endsWith('.lock')||name.endsWith('.tmp')));
  console.log('Shared settings lock, independent CLI contention, compare-and-save and atomic cleanup passed');
  // Copying an explicit expanded profile must not manufacture a legacy Full
  // Bash grant in a different workspace or overwrite its existing Bash choice.
  const sourceBeforeReuse=readWorkspaceProfile(root);
  saveWorkspaceProfile(root,{...sourceBeforeReuse,bash:'full'},sourceBeforeReuse);
  try{
    const reuseEnv=Object.fromEntries(Object.entries(process.env).filter(([key])=>!/^CODEXPRO_|^CODEBASE_BRIDGE_/i.test(key)));
    reuseEnv.CODEXPRO_HOME=home;
    const reuse=()=>{
      const result=spawnSync(process.execPath,[launcher,'settings','use','--root',other,'--from-root',root],{cwd:other,env:reuseEnv,encoding:'utf8',timeout:10000,windowsHide:true});
      assert.equal(result.status,0,result.stderr);
      return readWorkspaceProfile(other);
    };
    const copied=reuse();
    assert.equal(copied.accessProfile,undefined);
    assert.equal(copied.hostScopeRoots,undefined);
    assert.notEqual(copied.bash,'full','copy must not manufacture legacy Full Bash');
    saveWorkspaceProfile(other,{...copied,bash:'off',allowedRoots:[project]},copied);
    const reused=reuse();
    assert.equal(reused.bash,'off');
    assert.deepEqual(reused.allowedRoots,[project]);
  }finally{saveWorkspaceProfile(root,sourceBeforeReuse,readWorkspaceProfile(root));}
  console.log('Explicit expanded-profile reuse does not transfer Full Bash or change destination scope');
  const runningHealth=await checkStart([root,...runningProjects],runningProjects.flatMap(dir=>['--project',dir]));
  assert.deepEqual(readWorkspaceProfile(root).allowedRoots??[],[],'launch-only projects must not mutate saved settings');
  editor=await startLocalProjectSettings(root,runningHealth);
  const url=new URL(editor.url),base=url.origin,operatorKey=url.hash.slice(1);
  const get=async(route,auth=operatorKey,origin)=>fetch(base+'/api/'+route,{headers:{Authorization:'Bearer '+auth,...(origin?{Origin:origin}:{})}});
  const post=async(route,body,auth=operatorKey,origin=base)=>fetch(base+'/api/'+route,{method:'POST',headers:{Authorization:'Bearer '+auth,Origin:origin,'Content-Type':'application/json'},body:JSON.stringify(body)});
  assert.equal((await get('state',fixtureCredential)).status,401);
  assert.equal((await get('state',operatorKey,'https://untrusted.example')).status,403);
  // Reject Windows drive-current/root-current selectors before resolving them.
  if(process.platform==='win32'){
    const rootRelative=project.slice(2),driveRelative=project.slice(0,2)+project.slice(3);
    for(const invalid of [rootRelative,driveRelative]){
      const before=await fs.readFile(profilePathForRoot(root));
      const state=await (await get('state')).json();
      assert.equal((await get('folders?path='+encodeURIComponent(invalid))).status,400);
      assert.equal((await post('review',{revision:state.revision,profile:'full',projects:[invalid]})).status,400);
      assert.deepEqual(await fs.readFile(profilePathForRoot(root)),before);
      const malformed={...JSON.parse(before.toString('utf8')),allowedRoots:[invalid]};
      try{
        await fs.writeFile(profilePathForRoot(root),JSON.stringify(malformed));
        assert.throws(()=>readWorkspaceProfile(root),/invalid saved project roots/i);
        const cli=spawnSync(process.execPath,[launcher,'settings','show','--root',root,'--json'],{env:process.env,cwd:root,encoding:'utf8',timeout:10000,windowsHide:true});
        assert.notEqual(cli.status,0);
        assert.match(cli.stderr+cli.stdout,/invalid saved project roots/i);
      }finally{await fs.writeFile(profilePathForRoot(root),before);}
    }
  }
  const initial=await (await get('state')).json();
  assert.equal(initial.root,root);
  assert.deepEqual(initial.running,{profile:'full',projects:runningProjects});
  const locations=await (await get('locations')).json();
  assert.ok(locations.locations.some(item=>item.path===path.parse(root).root));
  assert.ok(locations.locations.some(item=>item.path===root));
  assert.equal((await get('locations',fixtureCredential)).status,401);
  const malformed=await fetch(base+'/api/review',{method:'POST',headers:{Authorization:'Bearer '+operatorKey,Origin:base,'Content-Type':'application/json'},body:Buffer.from([123,34,120,34,58,34,0xff,34,125])});
  assert.equal(malformed.status,400);assert.match((await malformed.json()).error,/UTF-8/);
  assert.deepEqual(initial.selection,{profile:'full',projects:[],runtime:{bashRuntime:'auto',bashExecutable:'',gitExecutable:''}});
  assert.equal(JSON.stringify(initial).includes(fixtureCredential),false);
  for(const invalid of [[root],['relative'],[home],[project,project],[path.join(scratch.root,'missing')]]){
    assert.equal((await post('review',{revision:initial.revision,profile:'full',projects:invalid})).status,400);
  }
  assert.equal((await post('review',{revision:initial.revision,profile:'full',projects:[project]},fixtureCredential)).status,401);
  assert.equal((await post('review',{revision:initial.revision,profile:'full',projects:[project]},operatorKey,'https://untrusted.example')).status,403);
  const globals=await (await get('global')).json();
  assert.deepEqual(globals.selection,{autoUpdateEnabled:false,localServiceProbeEnabled:false,scriptExecutionApprovalEnabled:false});
  assert.equal((await post('global',{revision:globals.revision,...globals.selection},fixtureCredential)).status,401);
  assert.equal((await post('global',{revision:globals.revision,autoUpdateEnabled:'false',localServiceProbeEnabled:false})).status,400);
  assert.equal((await post('global',{revision:globals.revision,autoUpdateEnabled:false,localServiceProbeEnabled:false,scriptExecutionApprovalEnabled:'yes'})).status,400);
  assert.equal((await post('review',{revision:initial.revision,...initial.selection,runtime:{bashRuntime:'auto',bashExecutable:'relative'}})).status,400);
  assert.equal((await post('review',{revision:initial.revision,...initial.selection,runtime:{gitExecutable:root}})).status,400);
  const moved=path.join(scratch.root,'moved-project');
  const identityReview=await (await post('review',{revision:initial.revision,profile:'full',projects:[project]})).json();
  await fs.rename(project,moved);
  await fs.mkdir(project);
  try { assert.equal((await post('save',{id:identityReview.id})).status,409); }
  finally { await fs.rmdir(project); await fs.rename(moved,project); }
  const folders=await (await get('folders?path='+encodeURIComponent(scratch.root))).json();
  assert.ok(folders.directories.some(d=>d.path===project));
  assert.ok(!folders.directories.some(d=>d.path===home));
  const reviewed=await (await post('review',{revision:initial.revision,profile:'full',projects:[project,other]})).json();
  assert.deepEqual(readWorkspaceProfile(root).allowedRoots??[],[]);
  assert.equal((await post('save',{id:'stale-review'})).status,409);
  assert.equal((await post('save',{id:reviewed.id})).status,200);
  assert.deepEqual(readWorkspaceProfile(root).allowedRoots,[project,other]);
  assert.equal(readWorkspaceProfile(root).hostScopeRoots,undefined);
  assert.equal(readWorkspaceProfile(root).token,fixtureCredential);
  assert.equal((readWorkspaceProfile(root).hookOverrides||{})['h0123456789abcdef'],false,'an editor settings save must not discard recorded hook switches');
  assert.equal((await post('save',{id:reviewed.id})).status,409);
  assert.equal((await post('review',{revision:initial.revision,profile:'full',projects:[project]})).status,409);
  // D-046: the Codex CLI home is reviewable, browsable and saveable as a
  // project workspace. Runs after the save above so the fresh revision is used.
  const codexState=await (await get('state')).json();
  const codexHomeFixture=path.join(scratch.root,'.codex');
  await fs.mkdir(codexHomeFixture,{recursive:true});
  const codexReview=await (await post('review',{revision:codexState.revision,profile:'full',projects:[codexHomeFixture]})).json();
  assert.ok(codexReview.id,'a Codex CLI home directory must be reviewable as a project workspace (D-046)');
  const codexBrowse=await (await get('folders?path='+encodeURIComponent(codexHomeFixture))).json();
  assert.equal(codexBrowse.path,codexHomeFixture,'the Codex CLI home must be browsable as a project directory (D-046)');
  console.log('Local operator authentication, canonical validation, exact review, persistence and stale conflicts passed');

  async function checkStart(expected, extraArgs=[], expectedProfile='full') {
    const env=Object.fromEntries(Object.entries(process.env).filter(([key])=>!/^CODEXPRO_|^CODEBASE_BRIDGE_/i.test(key)));
    env.CODEXPRO_HOME=home;
    // The reviewed launcher list must not merge stale inherited directory grants.
    env.CODEXPRO_ALLOWED_ROOTS=host;
    env.CODEBASE_BRIDGE_ALLOWED_ROOTS=host;
    env.CODEXPRO_ALLOW_HOME='1';
    child=spawn(process.execPath,[launcher,'start',...extraArgs],{cwd:root,env,stdio:['pipe','pipe','pipe']});
    let output='';child.stdout.on('data',d=>{output+=String(d)});child.stderr.on('data',d=>{output+=String(d)});
    const exited=once(child,'exit');
    try {
      const until=Date.now()+15000;let health;
      while(Date.now()<until&&child.exitCode===null){try{const response=await fetch('http://127.0.0.1:'+port+'/healthz',{headers:{Authorization:'Bearer '+fixtureCredential},signal:AbortSignal.timeout(1000)});if(response.ok){health=await response.json();break;}}catch{}await new Promise(r=>setTimeout(r,150));}
      assert.ok(health,'Plain start failed: '+output.slice(-3000));
      assert.deepEqual([...health.allowedRoots].sort(),[...expected].sort());
      assert.equal(health.accessProfile,expectedProfile);
      if(!checkedDuplicate){
        checkedDuplicate=true;
        const runtimeFile=path.join(home,'runtime',path.basename(profilePathForRoot(root)));
        let ready;
        const deadline=Date.now()+10000;
        while(Date.now()<deadline){
          try{const current=JSON.parse(await fs.readFile(runtimeFile,'utf8'));if(current.pid===child.pid&&current.transportState==='ready'){ready=current;break;}}catch{}
          await new Promise(r=>setTimeout(r,50));
        }
        assert.ok(ready,'runtime readiness record missing');
        assert.equal(health.runtimeGenerationId,ready.runtimeGenerationId);
        assert.equal(health.runtimePid,ready.runtimePid);
        assert.deepEqual(health.build,ready.runningBuild);
        const diagnosticResponse=await fetch('http://127.0.0.1:'+port+'/admin/diagnostics',{headers:{Authorization:'Bearer '+fixtureCredential}});
        assert.equal(diagnosticResponse.status,200);
        assert.equal((await diagnosticResponse.json()).operator.current_runtime.generation_id,ready.runtimeGenerationId);
        const secondPort=await new Promise((resolve,reject)=>{const s=net.createServer();s.on('error',reject);s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>resolve(p));});});
        const duplicate=spawn(process.execPath,[launcher,'start','--port',String(secondPort),'--no-copy-url','--auto-update','off'],{cwd:root,env,stdio:['pipe','pipe','pipe'],windowsHide:true});
        let duplicateOutput='';duplicate.stdout.on('data',d=>duplicateOutput+=d);duplicate.stderr.on('data',d=>duplicateOutput+=d);duplicate.stdin.on('error',()=>{});
        const closed=once(duplicate,'close');
        let timer;
        try{
          const [code]=await Promise.race([closed,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('duplicate launcher did not refuse startup')),12000)})]);
          assert.notEqual(code,0);
          assert.match(duplicateOutput,/active or unverified runtime|storage is busy/i);
          const after=JSON.parse(await fs.readFile(runtimeFile,'utf8'));
          assert.equal(after.pid,ready.pid);
          assert.equal(after.runtimeGenerationId,ready.runtimeGenerationId);
          assert.equal((await fetch('http://127.0.0.1:'+port+'/healthz',{headers:{Authorization:'Bearer '+fixtureCredential}})).status,200);
          await assert.rejects(()=>fetch('http://127.0.0.1:'+secondPort+'/healthz',{signal:AbortSignal.timeout(1000)}));
        }finally{
          clearTimeout(timer);
          if(duplicate.exitCode===null&&duplicate.signalCode===null){duplicate.stdin.end('q\n');await closed;}
        }
        console.log('Same-profile distinct-port duplicate refused; original runtime generation and health preserved');
      }
      if(process.env.CODEXPRO_SETTINGS_PLAYWRIGHT && expected.length===3 && expectedProfile==='full'){
        const {chromium}=await import(pathToFileURL(process.env.CODEXPRO_SETTINGS_PLAYWRIGHT).href);
        const b=await chromium.launch({executablePath:process.env.CODEXPRO_SETTINGS_CHROMIUM||undefined,headless:true});
        try{
          const p=await b.newPage();
          const dashboard=new URL('http://127.0.0.1:'+port+'/');
          dashboard.searchParams.set('codexpro_token',fixtureCredential);
          dashboard.hash='local-settings='+url.port+'.'+operatorKey;
          await p.goto(dashboard.href);
          const link=p.locator('[data-local-settings-link]');
          await link.waitFor();
          assert.equal(await link.getAttribute('href'),editor.url);
          assert.equal(new URL(p.url()).hash,'#profile');
          assert.equal(new URL(p.url()).searchParams.has('codexpro_token'),false);
          assert.equal(await p.locator('[data-access-editor]').isVisible(),false);
          const refreshed=p.waitForNavigation({waitUntil:'domcontentloaded'});
          await p.locator('[data-refresh-profile]').click();
          await refreshed;
          await link.waitFor();
          assert.equal(await link.getAttribute('href'),editor.url,'refresh must retain the launcher-issued local editor handoff');
          assert.equal(new URL(p.url()).hash,'#profile');
          assert.equal(new URL(p.url()).searchParams.has('codexpro_token'),false);
          const popup=p.waitForEvent('popup');await link.click();const localPage=await popup;
          await localPage.locator('#editor').waitFor();
          assert.equal(await localPage.locator('#projects li').count(),2);
          console.log('Launcher status page local-editor handoff passed');
        }finally{await b.close()}
      }
      return health;
    } finally {
      if(child.exitCode===null)child.stdin.end('q\n');
      const timer=setTimeout(()=>{if(child.exitCode===null)child.kill('SIGTERM')},5000);
      await exited;clearTimeout(timer);child=undefined;
    }
  }
  await checkStart([root,project,other]);
  if(process.env.CODEXPRO_SETTINGS_PLAYWRIGHT){
    const {chromium}=await import(pathToFileURL(process.env.CODEXPRO_SETTINGS_PLAYWRIGHT).href);
    browser=await chromium.launch({executablePath:process.env.CODEXPRO_SETTINGS_CHROMIUM||undefined,headless:true});
    const context=await browser.newContext({viewport:{width:1280,height:900},colorScheme:"dark"});
    const page=await context.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));
    await page.goto(editor.url);await page.locator('#editor').waitFor();
    assert.equal(await page.evaluate(()=>getComputedStyle(document.documentElement).colorScheme),'light');
    assert.equal(new URL(page.url()).hash,'');
    assert.equal(await page.locator('#projects li').count(),2);
    await page.reload();
    await page.locator('#editor').waitFor({timeout:5000});
    assert.equal(await page.locator('#running-projects li').count(),7);
    assert.equal(await page.locator('#import-running').isDisabled(),false);
    await page.locator('#project-input').fill('');
    await page.locator('#project-browse').click();
    await page.locator('#folder-locations button').first().waitFor();
    assert.equal(await page.locator('#folder-select').isDisabled(),true);
    await page.locator('#folder-path').fill(other);
    await page.locator('#folder-path').press('Enter');
    await page.waitForFunction(()=>!document.querySelector('#folder-select').disabled);
    await page.locator('#folder-select').click();
    assert.equal(await page.locator('#project-input').inputValue(),other);
    assert.equal(new URL(page.url()).hash,'');
    assert.equal(await page.locator('#projects li').count(),2);
    assert.equal(await page.evaluate(()=>localStorage.length),0);
    const unauthorized=await context.newPage();
    await unauthorized.goto(base+'/');
    await unauthorized.waitForFunction(()=>document.querySelector('#message').textContent.includes('authentication required'));
    assert.equal(await unauthorized.locator('#editor').isVisible(),false);
    await unauthorized.close();
    // Deliver a previous folder response after a newer navigation completes.
    // The browser must never replace the current selection with stale data.
    let releaseOlder,markOlderReady;
    const olderGate=new Promise(resolve=>{releaseOlder=resolve;});
    const olderReady=new Promise(resolve=>{markOlderReady=resolve;});
    await page.evaluate(()=>{
      const original=Response.prototype.json;
      window.folderResponses=[];
      Response.prototype.json=async function(){const data=await original.call(this);if(new URL(this.url).pathname==='/api/folders')window.folderResponses.push(data.path);return data;};
    });
    const folderPattern='**/api/folders?*';
    const reorderFolders=async route=>{
      if(new URL(route.request().url()).searchParams.get('path')===project){const response=await route.fetch();markOlderReady();await olderGate;await route.fulfill({response});}
      else await route.continue();
    };
    await page.route(folderPattern,reorderFolders);
    try{
      await page.locator('#project-input').fill(project);
      await page.locator('#project-browse').click();
      await Promise.race([olderReady,page.waitForTimeout(5000).then(()=>{throw Error('Older folder request did not arrive');})]);
      await page.locator('#folder-path').fill(other);
      await page.locator('#folder-go').click();
      await page.waitForFunction(expected=>document.querySelector('#folder-path').value===expected&&!document.querySelector('#folder-select').disabled,other);
      releaseOlder();
      await page.waitForFunction(expected=>window.folderResponses.includes(expected),project);
      assert.equal(await page.locator('#folder-path').inputValue(),other,'older folder response must not replace the latest directory');
      await page.locator('#folder-select').click();
      assert.equal(await page.locator('#project-input').inputValue(),other);
    }finally{releaseOlder();await page.unroute(folderPattern,reorderFolders);}
    // Editing the address must invalidate the previous canonical selection.
    // Enter should resolve the typed path, not silently select the old folder.
    await page.locator('#project-input').fill(project);
    await page.locator('#project-browse').click();
    await page.waitForFunction(()=>!document.querySelector('#folder-select').disabled);
    await page.locator('#folder-path').fill(other);
    assert.equal(await page.locator('#folder-select').isDisabled(),true,'unresolved address must not select the previous directory');
    await page.locator('#folder-path').press('Enter');
    await page.waitForFunction(expected=>document.querySelector('#folder-path').value===expected&&!document.querySelector('#folder-select').disabled,other);
    await page.locator('#folder-select').click();
    assert.equal(await page.locator('#project-input').inputValue(),other);
    await page.locator('#projects button').first().click();
    assert.equal(await page.locator('#import-running').isDisabled(),false);
    await page.locator('#import-running').click();
    assert.equal(await page.locator('#projects li').count(),7);
    assert.deepEqual(readWorkspaceProfile(root).allowedRoots,[project,other],'import must never persist before review');
    await page.locator('#review').click();await page.locator('#confirm').waitFor();
    for(const dir of runningProjects)assert.ok((await page.locator('#review-text').textContent()).includes(dir));
    await page.locator('#save').click();await page.waitForFunction(()=>document.querySelector('#message').textContent.startsWith('Saved.'));
    assert.deepEqual([...readWorkspaceProfile(root).allowedRoots].sort(),[...runningProjects].sort());
    await checkStart([root,...runningProjects]);
    console.log('Seven launch-only independent roots, including a literal path delimiter, imported, reviewed, persisted and restored');
    for(const dir of extraProjects)await page.getByRole('button',{name:'Remove '+dir,exact:true}).click();
    await page.locator('#review').click();await page.locator('#confirm').waitFor();await page.locator('#save').click();await page.waitForFunction(()=>document.querySelector('#message').textContent.startsWith('Saved.'));

    assert.equal(await page.locator('#projects li').count(),2);
    await page.getByRole('button',{name:'Remove '+project,exact:true}).click();
    await page.locator('#project-input').fill(project);
    await page.locator('#project-browse').click();
    await page.waitForFunction(()=>!document.querySelector('#folder-select').disabled&&document.querySelector('#folder-path').value.length>0);
    await page.locator('#folder-select').click();
    await page.locator('#project-add').click();
    assert.equal(await page.locator('#projects li').count(),2);
    await page.getByRole('button',{name:'Remove '+project,exact:true}).click();
    const native=resolveBashRuntime({bashRuntime:'auto'});
    assert.ok(native.available);
    await page.locator('#bash-runtime').selectOption('native-bash');
    await page.locator('#bash-executable').fill(native.executable);
    await page.locator('#review').click();await page.locator('#confirm').waitFor();
    assert.match(await page.locator('#review-text').textContent(),/other-project/);
    await page.locator('#save').click();
    await page.waitForFunction(()=>document.querySelector('#message').textContent.startsWith('Saved.'));
    assert.deepEqual(readWorkspaceProfile(root).allowedRoots,[other]);
    assert.equal(readWorkspaceProfile(root).bashRuntime,'native-bash');
    assert.equal(readWorkspaceProfile(root).bashExecutable,await fs.realpath(native.executable));
    await page.locator('#global-editor').waitFor();
    await page.locator('#default-probe').check();
    await page.locator('#script-approval').check();
    await page.locator('#global-discard').click();
    assert.equal(await page.locator('#default-probe').isChecked(),false);
    assert.equal(await page.locator('#script-approval').isChecked(),false);
    await page.locator('#default-probe').check();
    await page.locator('#global-save').click();
    await page.waitForFunction(()=>document.querySelector('#global-message').textContent.startsWith('Global defaults saved.'));
    const savedGlobals=JSON.parse(await fs.readFile(path.join(home,'user-preferences.json'),'utf8'));
    assert.deepEqual(savedGlobals,{autoUpdateEnabled:false,examplePreservedPreference:42,localServiceProbeEnabled:true,scriptExecutionApprovalEnabled:false});
    await page.locator('#script-approval').check();
    await page.locator('#default-probe').uncheck();
    const globalSave=page.waitForResponse(r=>r.url().endsWith('/api/global')&&r.request().method()==='POST');
    await page.locator('#global-save').click();
    assert.equal((await globalSave).status(),200);
    await page.waitForFunction(()=>document.querySelector('#global-save').disabled);
    assert.equal((await (await get('global')).json()).selection.localServiceProbeEnabled,false);
    assert.equal((await (await get('global')).json()).selection.scriptExecutionApprovalEnabled,true);
    // Settings > Hooks management view. The fixture configuration lives only
    // for this block and is removed afterwards so later launcher starts never
    // resolve hook trust (their environment strips CODEXPRO_TRUST_DIR).
    try{
      await fs.writeFile(path.join(root,'.codexpro-hooks.json'),JSON.stringify({version:1,hooks:{before_tool:[{command:process.execPath,args:['-e','process.exit(0)']}],session_start:[{command:process.execPath,args:['-e','process.exit(0)']}]}}));
      await trustProjectHooks(root,trustDirFixture);
      assert.equal((await get('hooks',fixtureCredential)).status,401,'hooks endpoints share the local operator credential');
      assert.equal((await post('hooks/project',{id:'nope',enabled:false})).status,400);
      assert.equal((await post('hooks/project',{id:'h0123456789abcdef0',enabled:false})).status,400);
      assert.equal((await post('hooks/project',{id:'h0123456789abcdef',enabled:'no'})).status,400);
      assert.equal((await post('hooks/global',{enabled:'yes'})).status,400);
      await page.locator('#hooks-project').waitFor();
      await page.locator('#hooks-refresh').click();
      assert.match(await page.locator('#hooks-project').textContent(),/never grants/,'the mandatory trust boundary text must stay visible');
      const hooksBackend=(await (await get('hooks')).json()).project?.ok===true;
      if(hooksBackend){
        const switches=page.locator('[data-hook-toggle]');
        await switches.first().waitFor();
        assert.equal(await switches.count(),2,'one persistent switch per configured hook');
        const ids=await page.evaluate(()=>[...document.querySelectorAll('[data-hook-toggle]')].map(element=>element.getAttribute('data-hook-toggle')));
        assert.equal(new Set(ids).size,2,'hook ids must be stable and distinct');
        const sectionText=await page.locator('#hooks-project').textContent();
        assert.match(sectionText,/trusted/);
        assert.match(sectionText,/configured/);
        await page.waitForFunction(()=>{const code=document.querySelector('[data-hook-fingerprint]');return code&&/^sha256 [0-9a-f]{64}$/.test(code.textContent||'')});
        const box=switches.first();
        const initially=await box.isChecked();
        await box.focus();
        await page.keyboard.press('Space');
        await page.waitForFunction(()=>$('hooks-project-message')?.textContent==='Hook switch saved.','switch save round-trip');
        const toggledId=ids[0];
        if(initially)assert.equal((readWorkspaceProfile(root).hookOverrides||{})[toggledId],false,'disable must persist hookOverrides false');
        else assert.notEqual((readWorkspaceProfile(root).hookOverrides||{})[toggledId],false,'enable must clear the override');
        await page.reload();
        await page.locator('#editor').waitFor({timeout:5000});
        await page.waitForFunction(initial=>{const element=document.querySelector('[data-hook-toggle]');return element&&element.checked!==initial},initially);
        await page.locator('[data-hook-toggle]').first().focus();
        await page.keyboard.press('Space');
        await page.waitForFunction(()=>$('hooks-project-message')?.textContent==='Hook switch saved.','switch save round-trip');
        assert.equal(Boolean((readWorkspaceProfile(root).hookOverrides||{})[toggledId]===false),!initially,'restore must persist too');
        const globalToggle=page.locator('#staged-commit-toggle');
        await globalToggle.waitFor();
        assert.equal(await globalToggle.isChecked(),false,'staged-commit safety fixture starts off');
        await globalToggle.click();
        await page.waitForFunction(()=>{const element=document.querySelector('#staged-commit-toggle');return element&&element.checked});
        const globalSettingsFile=path.join(home,'hooks','settings.json');
        assert.equal(JSON.parse(await fs.readFile(globalSettingsFile,'utf8')).stagedCommitSafety,true);
        const globalPayload=(await (await get('hooks')).json()).global.data;
        assert.equal(globalPayload.stagedCommitSafety===true||(Array.isArray(globalPayload.hooks)&&globalPayload.hooks.some(entry=>entry&&entry.name==='stagedCommitSafety'&&entry.enabled===true)),true,'global list must report the staged-commit switch');
        await globalToggle.click();
        await page.waitForFunction(()=>{const element=document.querySelector('#staged-commit-toggle');return element&&!element.checked});
        assert.equal(JSON.parse(await fs.readFile(globalSettingsFile,'utf8')).stagedCommitSafety,false);
        console.log('Hooks view: switches per trusted hook, keyboard toggle persisted across reload, fingerprint display, global staged-commit round-trip');
      }else{
        const sectionText=await page.locator('#hooks-project').textContent();
        assert.match(sectionText,/unavailable/,'hooks CLI absent must render an honest unavailability state');
        assert.equal(await page.locator('[data-hook-toggle]').count(),0);
        assert.match(await page.locator('#hooks-global').textContent(),/unavailable/);
        console.log('Hooks backend CLI not landed yet; honest unavailability states rendered for the present fixture configuration');
      }
      assert.ok((await page.locator('#hooks-project-commands [data-copy]').count())>=1,'project trust commands stay copyable');
      assert.ok((await page.locator('#hooks-global-commands [data-copy]').count())>=1,'global staged-commit commands stay copyable');
      await page.locator('#hooks-commands summary').click();
      await page.locator('#hooks-project-commands [data-copy]').first().click();
      await page.waitForFunction(()=>{const button=document.querySelector('#hooks-project-commands [data-copy]');return button&&button.textContent!=='Copy'});
    }finally{
      await fs.rm(path.join(root,'.codexpro-hooks.json'),{force:true});
      await revokeProjectHooks(root,trustDirFixture).catch(()=>{});
    }
    for(const width of [1280,768,390]){await page.setViewportSize({width,height:850});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);assert.ok((await page.screenshot()).length>1000);}
    await page.setViewportSize({width:1280,height:850});
    const darkBackground=await page.evaluate(()=>getComputedStyle(document.body).backgroundColor);
    await page.emulateMedia({colorScheme:'light'});
    const lightBackground=await page.evaluate(()=>getComputedStyle(document.body).backgroundColor);
    assert.notEqual(darkBackground,lightBackground,'the editor must follow light and dark theme tokens');
    await page.locator('#hooks-project').scrollIntoViewIfNeeded();
    assert.ok((await page.screenshot()).length>1000);
    await page.emulateMedia({colorScheme:'dark'});
    assert.ok((await page.screenshot()).length>1000);
    await page.setViewportSize({width:390,height:850});
    await page.locator('#hooks-project').scrollIntoViewIfNeeded();
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'hooks view must stay usable at 390px');
    assert.ok(await page.locator('#hooks-refresh').isVisible());
    await page.setViewportSize({width:1280,height:850});
    assert.deepEqual(errors,[]);
    await context.close();await browser.close();browser=undefined;
    console.log('Browser directory browse/add/remove, runtime preferences, global defaults, discard, exact review, save and responsive rendering passed');
  } else {
    const global=await (await get('global')).json();
    assert.equal((await post('global',{revision:global.revision,...global.selection,localServiceProbeEnabled:true})).status,200);
    assert.equal((await post('global',{revision:global.revision,...global.selection})).status,409);
    const refreshed=await (await get('global')).json();
    assert.equal((await post('global',{revision:refreshed.revision,...refreshed.selection,localServiceProbeEnabled:false})).status,200);
    const current=await (await get('state')).json();
    const remove=await (await post('review',{revision:current.revision,profile:'full',projects:[other]})).json();
    assert.equal((await post('save',{id:remove.id})).status,200);
  }
  await checkStart([root,other]);
  assert.equal(readWorkspaceProfile(root).hostScopeRoots,undefined);
  console.log('Plain launcher start restored the saved additional projects; removal persisted across relaunch');
  // An unavailable saved directory must never be silently replaced or granted.
  // A one-off clear permits the operator to reach Settings and remove it.
  const relocated=path.join(scratch.root,'relocated-other');
  await fs.rename(other,relocated);
  try{
    const recoveryEnv=Object.fromEntries(Object.entries(process.env).filter(([key])=>!/^CODEXPRO_|^CODEBASE_BRIDGE_/i.test(key)));
    recoveryEnv.CODEXPRO_HOME=home;
    const rejected=spawnSync(process.execPath,[launcher,'start'],{cwd:root,env:recoveryEnv,encoding:'utf8',timeout:10000,windowsHide:true});
    assert.notEqual(rejected.status,0);
    assert.match(rejected.stderr+rejected.stdout,/Directory does not exist/i);
    await checkStart([root],['--clear-projects']);
    assert.deepEqual(readWorkspaceProfile(root).allowedRoots,[other]);
    const recovery=await (await get('state')).json();
    const reviewedRecovery=await (await post('review',{revision:recovery.revision,...recovery.selection,projects:[]})).json();
    assert.equal((await post('save',{id:reviewedRecovery.id})).status,200);
    assert.deepEqual(readWorkspaceProfile(root).allowedRoots??[],[]);
    await checkStart([root]);
    console.log('Unavailable project rejected; one-off launch and reviewed removal recovered ordinary start');
  }finally{await fs.rename(relocated,other);}
  // Old scoped Unrestricted must remain narrow until explicit local review.
  const previous=readWorkspaceProfile(root);
  saveWorkspaceProfile(root,{...previous,accessProfile:'unrestricted',hostScopeRoots:[host],allowedRoots:runningProjects},previous);
  await checkStart([root,host],[],'unrestricted');
  const legacy=await (await get('state')).json();
  assert.equal(legacy.needsUnrestrictedReview,true);
  assert.deepEqual(legacy.selection.projects,runningProjects);
  assert.equal((await post('review',{revision:legacy.revision,...legacy.selection,hosts:[host]})).status,400);
  assert.equal((await post('review',{revision:legacy.revision,...legacy.selection})).status,400);
  const nativeReview=await (await post('review',{revision:legacy.revision,...legacy.selection,unrestrictedHostAccess:true})).json();
  assert.equal(readWorkspaceProfile(root).unrestrictedHostAccess,undefined);
  assert.equal((await post('save',{id:nativeReview.id})).status,200);
  const reviewedNative=readWorkspaceProfile(root);
  assert.equal(reviewedNative.unrestrictedHostAccess,true);
  assert.equal(reviewedNative.hostScopeRoots,undefined);
  assert.deepEqual(reviewedNative.allowedRoots,runningProjects);
  await checkStart(nativeFilesystemRoots(root),[],'unrestricted');
  const nativeState=await (await get('state')).json();
  assert.equal(nativeState.needsUnrestrictedReview,false);
  const fullAgain=await (await post('review',{revision:nativeState.revision,...nativeState.selection,profile:'full'})).json();
  assert.equal((await post('save',{id:fullAgain.id})).status,200);
  assert.equal(readWorkspaceProfile(root).unrestrictedHostAccess,undefined);
  assert.deepEqual(readWorkspaceProfile(root).allowedRoots,runningProjects);
  await checkStart([root,...runningProjects]);
  // Stale editors must not show a replacement directory as the reviewed project.
  assert.equal((await get('folders')).status,200);
  assert.equal((await get('folders?path=')).status,400);
  const original=path.join(scratch.root,'original-primary');
  await fs.rename(root,original);
  try {
    for(const route of ['state','folders','locations']) assert.equal((await get(route)).status,409,route+' should reject a missing primary');
    await fs.mkdir(root);
    for(const route of ['state','folders','locations']) assert.equal((await get(route)).status,409,route+' should reject a replaced primary');
    assert.equal((await post('review',{revision:nativeState.revision,profile:'full',projects:[]})).status,409);
    assert.equal((await get('global')).status,200,'global settings are independent of project identity');
    await fs.rename(root,path.join(scratch.root,'replacement-primary'));
  }finally{await fs.rename(original,root);}
  assert.equal((await get('state')).status,200,'unchanged original directory identity remains valid');
  console.log('Missing/replaced primary root and empty folder selector rejected; global settings remain independent');
  console.log('Legacy scope preserved; explicit review activates native roots; seven saved projects survive both profile transitions');
} finally {
  if(browser)await browser.close();
  if(child&&child.exitCode===null){child.stdin.end('q\n');await once(child,'exit');}
  editor?.close();
  if(originalHome===undefined)delete process.env.CODEXPRO_HOME;else process.env.CODEXPRO_HOME=originalHome;
  if(originalTrustDir===undefined)delete process.env.CODEXPRO_TRUST_DIR;else process.env.CODEXPRO_TRUST_DIR=originalTrustDir;
  await removeScratch(scratch);
}
