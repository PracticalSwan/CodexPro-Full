import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { createScratch, removeScratch } from '../dist/scratchSafety.js';

const scratch = await createScratch();
const root = path.join(scratch.root,'project');
const home = path.join(scratch.root,'home');
await fs.mkdir(root);await fs.mkdir(home);
const env = {...process.env,CODEXPRO_HOME:home,TEMP:scratch.root,TMP:scratch.root,TMPDIR:scratch.root};
const runtimePath=path.join(home,'runtime',crypto.createHash('sha256').update(root).digest('hex').slice(0,24)+'.json');
const run=args=>spawnSync(process.execPath,['scripts/codexpro.mjs',...args],{cwd:path.resolve('.'),env,encoding:'utf8',timeout:20000,windowsHide:true});
const status=()=>{const r=run(['status','--root',root,'--json']);assert.equal(r.status,0,r.stderr);return JSON.parse(r.stdout);};
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
let fakeLauncher, fakeServerPid, fakeServerKey, fakeLauncherKey, fakeClosed;
let retainReserveScratch=false;

function processStartKey(pid) {
  if (process.platform === 'win32') {
    const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-Command',
      '$p=Get-Process -Id '+pid+' -ErrorAction Stop; $p.StartTime.ToUniversalTime().Ticks'],{encoding:'utf8',timeout:5000,windowsHide:true});
    return result.status===0&&/^\d+$/.test(result.stdout.trim())?'win:'+result.stdout.trim():null;
  }
  const result=spawnSync('ps',['-o','lstart=','-p',String(pid)],{encoding:'utf8',timeout:5000});
  return result.status===0&&result.stdout.trim()?process.platform+':'+result.stdout.trim():null;
}
function alive(pid){if(!pid)return false;try{process.kill(pid,0);return true}catch(e){if(e.code==='ESRCH')return false;throw e}}
async function waitGone(pid,key){
  const deadline=Date.now()+8000;
  while(alive(pid)&&Date.now()<deadline){await delay(50)}
  if(alive(pid)){const current=processStartKey(pid);assert(current&&current!==key,'fixture process not confirmed gone');}
}
async function stopFixture(){
  if(fakeLauncher&&alive(fakeLauncher.pid)){
    assert.equal(processStartKey(fakeLauncher.pid),fakeLauncherKey,'fixture launcher identity changed');
    fakeLauncher.kill('SIGTERM');
  }
  if(fakeLauncher)await waitGone(fakeLauncher.pid,fakeLauncherKey);
  if(fakeServerPid&&alive(fakeServerPid)){
    const current=processStartKey(fakeServerPid);
    assert(current,'fixture child identity unavailable');
    if(current===fakeServerKey)process.kill(fakeServerPid,'SIGTERM');
  }
  if(fakeServerPid)await waitGone(fakeServerPid,fakeServerKey);
  if(fakeClosed)await fakeClosed;
  fakeLauncher=undefined;fakeServerPid=undefined;fakeClosed=undefined;
}
try {
  assert.equal(status().state,'stopped');
  await fs.mkdir(path.dirname(runtimePath),{recursive:true});
  const exited=spawn(process.execPath,['-e','process.exit(0)'],{stdio:'ignore',windowsHide:true});
  const gonePid=exited.pid;await new Promise((resolve,reject)=>{exited.once('error',reject);exited.once('close',resolve)});
  assert(!alive(gonePid),'fixture PID was unexpectedly reused');
  const record={version:1,root,pid:gonePid,pidStartKey:'exited-fixture',runtimePid:null,transportState:'ready',localBase:''};
  await fs.writeFile(runtimePath,JSON.stringify(record));
  assert.equal(status().state,'stale');
  assert.notEqual(run(['stop','--root',root,'--json']).status,0);
  assert.equal(JSON.parse(await fs.readFile(runtimePath,'utf8')).pid,gonePid);
  // Status observation must never erase a dead launcher's live child evidence.
  const priorHome=process.env.CODEXPRO_HOME;process.env.CODEXPRO_HOME=home;
  try{
    const {readRuntimeConnection}=await import('../dist/profileStore.js');
    const orphan={...record,runtimePid:process.pid,runtimePidStartKey:processStartKey(process.pid)};
    const bytes=JSON.stringify(orphan);await fs.writeFile(runtimePath,bytes);
    assert.deepEqual(readRuntimeConnection(root),{});
    assert.equal(await fs.readFile(runtimePath,'utf8'),bytes);
    await fs.writeFile(runtimePath,'{malformed');
    assert.deepEqual(readRuntimeConnection(root),{});
    assert.equal(await fs.readFile(runtimePath,'utf8'),'{malformed');
  }finally{if(priorHome===undefined)delete process.env.CODEXPRO_HOME;else process.env.CODEXPRO_HOME=priorHome;}

  if(process.platform==='win32'){
    const serverScript=path.join(root,'delayed-server.cjs'),launcherScript=path.join(root,'delayed-launcher.cjs');
    await fs.writeFile(serverScript,[
      'const parentPid=Number(process.argv[2]);let exiting=false;',
      'setInterval(()=>{if(exiting)return;try{process.kill(parentPid,0)}catch{exiting=true;setTimeout(()=>process.exit(0),800)}},25);'
    ].join('\n'));
    await fs.writeFile(launcherScript,[
      "const {spawn}=require('node:child_process');",
      "const child=spawn(process.execPath,[process.argv[2],String(process.pid)],{stdio:'ignore'});",
      "process.stdout.write(String(child.pid)+'\\n');setInterval(()=>{},1000);"
    ].join('\n'));
    async function startFixture(){
      fakeLauncher=spawn(process.execPath,[launcherScript,serverScript],{cwd:root,env,stdio:['ignore','pipe','pipe'],windowsHide:true});
      fakeClosed=new Promise(resolve=>fakeLauncher.once('close',resolve));
      fakeLauncherKey=processStartKey(fakeLauncher.pid);
      assert(fakeLauncherKey,'fixture launcher key missing');
      fakeServerPid=await new Promise((resolve,reject)=>{
        let output='';const timer=setTimeout(()=>reject(new Error('Fixture launcher did not report child PID')),10000);
        fakeLauncher.stdout.on('data',d=>{output+=String(d);if(output.includes('\n')){clearTimeout(timer);resolve(Number(output.trim()))}});
        fakeLauncher.once('error',e=>{clearTimeout(timer);reject(e)});
        fakeLauncher.once('exit',c=>{clearTimeout(timer);reject(new Error('Fixture launcher exited early: '+c))});
      });
      fakeServerKey=processStartKey(fakeServerPid);assert(fakeServerKey,'fixture server key missing');
      return {version:1,root,pid:fakeLauncher.pid,pidStartKey:fakeLauncherKey,runtimePid:fakeServerPid,runtimePidStartKey:fakeServerKey,
        runtimeGenerationId:crypto.randomBytes(16).toString('hex'),transportState:'ready',localBase:'',tunnel:'none'};
    }
    const owned=await startFixture();
    await fs.writeFile(runtimePath,JSON.stringify({...owned,runtimePidStartKey:undefined}));
    assert.equal(status().state,'degraded','unverified server cannot report ready');
    assert.notEqual(run(['stop','--root',root,'--json']).status,0);
    assert(alive(fakeLauncher.pid),'unverified stop signaled launcher');
    await fs.writeFile(runtimePath,JSON.stringify({...owned,runtimePid:gonePid,runtimePidStartKey:'exited-fixture'}));
    assert.equal(status().state,'degraded','dead server with live launcher is degraded');
    await fs.writeFile(runtimePath,JSON.stringify(owned));
    assert.equal(status().state,'running');
    assert.equal(status().running_build,null,'legacy runtime must not claim installed build as running');
    const delayedStop=run(['stop','--root',root,'--json']);
    assert.equal(delayedStop.status,0,delayedStop.stderr);
    assert.equal(JSON.parse(delayedStop.stdout).state,'stopped');
    await fs.access(runtimePath).then(()=>assert.fail('normal stop retained record'),e=>assert.equal(e.code,'ENOENT'));
    await stopFixture();

    // A plausible legacy prefix is not a live ownership receipt. The retained
    // scratch is reported for review, never deleted, and the reconciled record
    // is cleared so the workspace can start again.
    const legacyRoot=await fs.mkdtemp(path.join(scratch.root,'codexpro-openai-tunnel-'));
    const marker=path.join(legacyRoot,'user-like-sentinel.txt');
    await fs.writeFile(path.join(legacyRoot,'health.url'),'http://127.0.0.1:1\n');
    await fs.writeFile(marker,'keep\n');
    const legacy={...(await startFixture()),tunnel:'openai',endpoint:'tunnel_0123456789abcdef0123456789abcdef',openAiHealthRoot:legacyRoot};
    await fs.writeFile(runtimePath,JSON.stringify(legacy));
    const legacyStop=run(['stop','--root',root,'--json']);
    assert.equal(legacyStop.status,0,legacyStop.stderr);
    assert.match(legacyStop.stdout,/retained/i,'reconciled stop must report the retained scratch');
    assert.equal(await fs.readFile(marker,'utf8'),'keep\n');
    await fs.access(runtimePath).then(()=>assert.fail('reconciled stop retained the runtime record'),e=>assert.equal(e.code,'ENOENT'));
    await stopFixture();

    // A cleanup_unverified record is reconcilable by process identity, and stop
    // settles the recorded tunnel client instead of leaving it orphaned.
    const tunnelScript=path.join(root,'tunnel-child.cjs');
    await fs.writeFile(tunnelScript,'setInterval(()=>{},250);');
    const tunnelChild=spawn(process.execPath,[tunnelScript],{cwd:root,env,stdio:'ignore',windowsHide:true});
    const tunnelKey=processStartKey(tunnelChild.pid);assert(tunnelKey,'fixture tunnel child key missing');
    try{
      const reconciling={...owned,phase:'cleanup_unverified',transportState:'unknown',
        pid:gonePid,pidStartKey:'exited-fixture',runtimePid:gonePid,runtimePidStartKey:'exited-fixture',
        tunnel:'openai',tunnelPid:tunnelChild.pid,tunnelPidStartKey:tunnelKey,
        openAiHealthRoot:'',endpoint:'tunnel_0123456789abcdef0123456789abcdef',localBase:''};
      await fs.writeFile(runtimePath,JSON.stringify(reconciling));
      const reconciledStop=run(['stop','--root',root,'--json']);
      assert.equal(reconciledStop.status,0,reconciledStop.stderr);
      await waitGone(tunnelChild.pid,tunnelKey);
      await fs.access(runtimePath).then(()=>assert.fail('reconciled stop retained the runtime record'),e=>assert.equal(e.code,'ENOENT'));
    }finally{
      if(alive(tunnelChild.pid)&&processStartKey(tunnelChild.pid)===tunnelKey)tunnelChild.kill('SIGTERM');
      await waitGone(tunnelChild.pid,tunnelKey);
    }

    // The atomic start reservation admits exactly one runtime per workspace.
    const reserveToken='codexpro-reserve-local-token-0123456789abcdef';
    const sockets=[];
    const freePort=()=>new Promise((resolve,reject)=>{const s=net.createServer();sockets.push(s);s.once('error',reject);s.listen(0,'127.0.0.1',()=>resolve(s.address().port));});
    let portA,portB;
    try{portA=await freePort();portB=await freePort();}
    finally{await Promise.all(sockets.filter(s=>s.listening).map(s=>new Promise((resolve,reject)=>s.close(e=>e?reject(e):resolve()))));}
    assert.notEqual(portA,portB,'reserve fixture requires distinct ports');
    const launches=[];
    const spawnStart=port=>{
      const child=spawn(process.execPath,['scripts/codexpro.mjs','start','--root',root,'--no-profile','--headless','--tunnel','none','--port',String(port),'--token',reserveToken,'--no-copy-url'],{cwd:path.resolve('.'),env,stdio:['ignore','pipe','pipe'],windowsHide:true});
      const fixture={child,port,output:'',exited:false};
      child.stdout.on('data',d=>{fixture.output=(fixture.output+d).slice(-6000)});
      child.stderr.on('data',d=>{fixture.output=(fixture.output+d).slice(-6000)});
      child.on('error',e=>{fixture.output+=String(e)});
      fixture.closed=new Promise(resolve=>child.once('close',(code,signal)=>{fixture.exited=true;resolve({code,signal,output:fixture.output,child});}));
      launches.push(fixture);
      return fixture;
    };
    let reserveTimer;
    retainReserveScratch=true;
    try{
      const startA=spawnStart(portA);const startB=spawnStart(portB);
      const loser=await Promise.race([startA.closed,startB.closed,new Promise((_,reject)=>{
        reserveTimer=setTimeout(()=>reject(new Error('competing reserve launchers did not settle within 30 seconds')),30000);
      })]);
      clearTimeout(reserveTimer);
      const winner=loser.child===startA.child?startB:startA;
      assert.notEqual(loser.code,0,'the reserve loser must exit nonzero');
      assert.match(loser.output,/already has an active or unverified runtime/,'the reserve loser must report the running instance');
      const reserveRecord=JSON.parse(await fs.readFile(runtimePath,'utf8'));
      assert.equal(reserveRecord.pid,winner.child.pid,'the reserve loser must not own the runtime record');
      const readyDeadline=Date.now()+20000;
      let readyRecord;
      while(Date.now()<readyDeadline&&!winner.exited){
        const current=await fs.readFile(runtimePath,'utf8').then(JSON.parse,()=>null);
        if(current&&current.phase==='ready'){readyRecord=current;break;}
        await delay(50);
      }
      assert(readyRecord,'the reserve winner never became ready');
      assert.equal(readyRecord.pid,winner.child.pid,'runtime ownership changed');
      assert.equal(readyRecord.runtimeGenerationId,reserveRecord.runtimeGenerationId,'runtime generation changed');
      const serverPid=readyRecord.runtimePid;assert(Number.isInteger(serverPid),'reserve winner server pid missing');
      assert.equal(status().state,'running');
      const stoppedReserve=run(['stop','--root',root,'--json']);
      assert.equal(stoppedReserve.status,0,stoppedReserve.stderr);
      assert.equal(JSON.parse(stoppedReserve.stdout).state,'stopped');
      await fs.access(runtimePath).then(()=>assert.fail('reserve stop retained the runtime record'),e=>assert.equal(e.code,'ENOENT'));
      await waitGone(winner.child.pid,reserveRecord.pidStartKey);
      await waitGone(serverPid,readyRecord.runtimePidStartKey);
      for(const port of [portA,portB]){
        const portCheck=await new Promise((resolve)=>{const s=net.createConnection({host:'127.0.0.1',port});const finish=(v)=>{s.destroy();resolve(v)};s.once('connect',()=>finish('occupied'));s.once('error',e=>finish(e.code==='ECONNREFUSED'?'released':'unknown'));s.setTimeout(500,()=>finish('unknown'));});
        assert.equal(portCheck,'released','both fixture ports must be released with no orphan remaining');
      }
      retainReserveScratch=false;
    }catch(error){
      console.error('reserve startup failure:',JSON.stringify(launches.map(({child,port,output})=>({
        pid:child.pid,port,exitCode:child.exitCode,signal:child.signalCode,output:output.split(reserveToken).join('[fixture token]').slice(-3000)
      }))));
      const current=await fs.readFile(runtimePath,'utf8').then(JSON.parse).catch(()=>null);
      const owner=launches.find(fixture=>fixture.child.pid===current?.pid);
      try{
        // Reconcile only an established fixture owner after its competitor exits.
        if(current?.root===root&&owner&&!owner.exited&&launches.every(fixture=>fixture===owner||fixture.exited)&&current.pidStartKey&&processStartKey(current.pid)===current.pidStartKey){
          const stopped=run(['stop','--root',root,'--json']);
          console.error('reserve fixture recovery exit:',stopped.status);
          if(stopped.status===0){
            await waitGone(current.pid,current.pidStartKey);
            if(current.runtimePid&&current.runtimePidStartKey)await waitGone(current.runtimePid,current.runtimePidStartKey);
          }
        }
      }catch(recoveryError){console.error('reserve fixture recovery unverified:',recoveryError.message);}
      throw error;
    }finally{clearTimeout(reserveTimer);}
  }
}finally{
  await stopFixture();
  if(retainReserveScratch)console.error('retained runtime fixture for reviewed recovery:',scratch.root);
  else{
    const cleaned=await removeScratch(scratch);
    console.log('owned runtime fixture cleanup',cleaned.entries);
  }
}
console.log('runtime lifecycle smoke passed');
