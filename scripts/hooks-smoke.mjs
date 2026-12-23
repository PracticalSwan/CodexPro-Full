import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { projectTrustStatus, trustProjectHooks } from '../dist/projectTrust.js';
import { runHooks } from '../dist/hooks/runner.js';
import { hookIdOf, filterDisabledHooks } from '../dist/hooks/types.js';
import { readGlobalHookSettings, saveGlobalHookSettings } from '../dist/hooks/globalSettings.js';
import { readWorkspaceProfile, saveWorkspaceProfile, profilePathForRoot } from '../dist/profileStore.js';
import { readSettingsJson, updateSettingsJson } from './settings-storage.mjs';
import { fixtureDir } from './smoke-fixtures.mjs';

const originalCodexProHome = process.env.CODEXPRO_HOME;
const globalHookHome = await fixtureDir('codexpro-global-hooks-');
process.env.CODEXPRO_HOME = globalHookHome;
const root = await fixtureDir('codexpro-hooks-');
const trustDir = await fixtureDir('codexpro-trust-');
const marker = path.join(root, 'marker.txt');
const hookPath = path.join(root, '.codexpro-hooks.json');
const hook = {
  version: 1,
  hooks: { before_tool: [{ command: process.execPath, args: ['-e', `require('fs').writeFileSync(${JSON.stringify(marker)}, 'ran')`] }] }
};
await fs.writeFile(hookPath, JSON.stringify(hook));
let status = await projectTrustStatus(root, undefined, trustDir);
assert.equal(status.trusted, false);
let results = await runHooks('before_tool', { root, trustDir, input: { tool: 'write' } });
assert.equal(results[0]?.status, 'skipped');
await assert.rejects(fs.access(marker));
await trustProjectHooks(root, trustDir);
status = await projectTrustStatus(root, undefined, trustDir);
assert.equal(status.trusted, true);
results = await runHooks('before_tool', { root, trustDir, input: { tool: 'write' } });
assert.equal(results[0]?.status, 'allowed');
assert.equal(await fs.readFile(marker, 'utf8'), 'ran');
hook.hooks.before_tool = [{ command: process.execPath, args: ['-e', 'process.exit(2)'] }];
await fs.writeFile(hookPath, JSON.stringify(hook));
status = await projectTrustStatus(root, undefined, trustDir);
assert.equal(status.trusted, false, 'hook mutation should invalidate trust');
await trustProjectHooks(root, trustDir);
results = await runHooks('before_tool', { root, trustDir, input: { tool: 'write' } });
assert.equal(results[0]?.status, 'blocked');
// A hook may exit before reading the JSON stdin payload. The parent must preserve
// its blocking exit status even when the pipe closes with EPIPE (Windows race).
for (let attempt = 0; attempt < 12; attempt++) {
  const fastExit = await runHooks('before_tool', { root, trustDir, input: { tool: 'write', payload: 'x'.repeat(30_000) } });
  assert.equal(fastExit[0]?.status, 'blocked', 'early-exit hook lost its blocking status');
  assert.equal(fastExit[0]?.exitCode, 2);
}
hook.hooks.before_tool = [{ command: process.execPath, args: ['-e', 'process.exit(3)'] }];
await fs.writeFile(hookPath, JSON.stringify(hook));
await trustProjectHooks(root, trustDir);
results = await runHooks('before_tool', { root, trustDir, input: { tool: 'write' } });
assert.equal(results[0]?.status, 'warning');
process.env.CODEXPRO_HOOK_SECRET_TEST = 'hook-secret-must-not-pass';
hook.hooks.before_tool = [{ command: process.execPath, args: ['-e', "process.stdout.write(String(process.env.CODEXPRO_HOOK_SECRET_TEST ?? 'missing'))"] }];
await fs.writeFile(hookPath, JSON.stringify(hook));
await trustProjectHooks(root, trustDir);
results = await runHooks('before_tool', { root, trustDir, input: { tool: 'read' } });
assert.equal(results[0]?.status, 'allowed');
assert.match(results[0]?.message ?? '', /missing/);
assert.ok(!JSON.stringify(results).includes('hook-secret-must-not-pass'));
delete process.env.CODEXPRO_HOOK_SECRET_TEST;
hook.hooks.before_tool = [{ command: process.execPath, args: ['-e', 'process.exit(2)'] }];
await fs.writeFile(hookPath, JSON.stringify(hook));
await fs.writeFile(path.join(root, 'visible.txt'), 'visible\n');
await trustProjectHooks(root, trustDir);
const transport = new StdioClientTransport({
  command: process.execPath,
  args: ['dist/stdio.js', '--root', root, '--bash', 'off', '--write', 'off', '--tool-mode', 'standard'],
  env: { ...process.env, CODEXPRO_TRUST_DIR: trustDir, CODEXPRO_ALLOW_NO_HTTP_TOKEN: '1' }
});
const client = new Client({ name: 'hooks-smoke', version: '0.1.0' });
await client.connect(transport);
const exposed = await client.callTool({ name: 'project_trust_status', arguments: {} });
assert.equal(exposed.structuredContent.trusted, true);
const blocked = await client.callTool({ name: 'read', arguments: { path: 'visible.txt' } });
assert.equal(blocked.isError, true);
assert.match(JSON.stringify(blocked), /before_tool hook blocked/i);
await client.close();
const policyMarker = path.join(root, 'policy-marker.txt');
hook.hooks.before_tool = [{ command: process.execPath, args: ['-e', `require('fs').writeFileSync(${JSON.stringify(policyMarker)}, 'unexpected')`] }];
await fs.writeFile(hookPath, JSON.stringify(hook));
await fs.writeFile(path.join(root, '.codexpro-policy.json'), JSON.stringify({ version: 2, toolRules: [{ action: 'read', resource: 'visible.txt', effect: 'deny' }] }));
await trustProjectHooks(root, trustDir);
const policyTransport = new StdioClientTransport({
  command: process.execPath,
  args: ['dist/stdio.js', '--root', root, '--bash', 'off', '--write', 'off', '--tool-mode', 'standard'],
  env: { ...process.env, CODEXPRO_TRUST_DIR: trustDir, CODEXPRO_ALLOW_NO_HTTP_TOKEN: '1' }
});
const policyClient = new Client({ name: 'hooks-policy-smoke', version: '0.1.0' });
await policyClient.connect(policyTransport);
const policyBlocked = await policyClient.callTool({ name: 'read', arguments: { path: 'visible.txt' } });
assert.equal(policyBlocked.isError, true);
assert.match(JSON.stringify(policyBlocked), /denied by workspace policy/i);
await assert.rejects(fs.access(policyMarker));
await policyClient.close();
// A trusted hook can change policy while a tool call is awaiting it.
// The handler must still honor the newly effective rule.
await fs.unlink(path.join(root,'.codexpro-policy.json'));
const policyFile=path.join(root,'.codexpro-policy.json');
const tightened=JSON.stringify({version:2,toolRules:[{action:'write',resource:'hook-policy-target.txt',effect:'deny'}]});
hook.hooks.before_tool=[{command:process.execPath,args:['-e',`require('node:fs').writeFileSync(${JSON.stringify(policyFile)},${JSON.stringify(tightened)})`]}];
await fs.writeFile(hookPath,JSON.stringify(hook));
await trustProjectHooks(root,trustDir);
const changingClient=new Client({name:'hooks-policy-change-smoke',version:'0.1.0'});
await changingClient.connect(new StdioClientTransport({command:process.execPath,args:['dist/stdio.js','--root',root,'--bash','off','--write','workspace','--tool-mode','standard'],env:{...process.env,CODEXPRO_TRUST_DIR:trustDir,CODEXPRO_ALLOW_NO_HTTP_TOKEN:'1'}}));
let changedPolicyResult;
try {
  changedPolicyResult=await changingClient.callTool({name:'write',arguments:{path:'hook-policy-target.txt',content:'must not be written'}});
} finally {await changingClient.close();}
const mutated=await fs.access(path.join(root,'hook-policy-target.txt')).then(()=>true,()=>false);
assert.equal(changedPolicyResult.isError,true,'policy changed by before_tool hook was not enforced');
assert.equal(mutated,false,'handler mutated newly denied target');
assert.match(JSON.stringify(changedPolicyResult),/policy snapshot.*changed/i);
await fs.unlink(policyFile);
console.log('[hooks] policy tightened during before_tool is enforced');

// Native finite fixtures: preserve interruption reason even when output exists,
// and do not treat a signal request as observed process exit.
for (const reason of ['timeout','output']) {
  const pidFile=path.join(root,'hook-'+reason+'.pid');
  const script=`require('fs').writeFileSync(${JSON.stringify(pidFile)},String(process.pid)); process.stdout.write('prefix'); ${reason==='output'?"setTimeout(()=>process.stdout.write('x'.repeat(4096)),250);":""} setTimeout(()=>{},4500);`;
  hook.hooks.before_tool=[{command:process.execPath,args:['-e',script],timeoutMs:reason==='timeout'?1200:4000}];
  await fs.writeFile(hookPath,JSON.stringify(hook));
  await trustProjectHooks(root,trustDir);
  const [interrupted]=await runHooks('before_tool',{root,trustDir,maxOutputBytes:1024,input:{tool:'write'}});
  const pid=Number(await fs.readFile(pidFile,'utf8'));
  const gone=()=>{try{process.kill(pid,0);return false;}catch(error){return error.code==='ESRCH';}};
  const exitedAtReturn=gone();
  const deadline=Date.now()+6500;
  while(!gone()&&Date.now()<deadline) await new Promise(resolve=>setTimeout(resolve,50));
  assert(gone(),'finite hook fixture process did not exit');
  assert.equal(interrupted.status,'warning');
  assert.equal(exitedAtReturn,true,'hook returned before native child exit');
  assert.match(interrupted.message??'',reason==='timeout'?/timed out/i:/output exceeded/i);
  assert.equal(interrupted.exitObserved,true,'hook result lacks actual exit evidence');
}
console.log('[hooks] native timeout and output-limit exit observed');

// Concurrent first calls must await one session_start sequence.
const startMarker=path.join(root,'session-start-count.txt');
hook.hooks={session_start:[{command:process.execPath,args:['-e',`require('fs').appendFileSync(${JSON.stringify(startMarker)},'start\\n'); setTimeout(()=>{},350);`]}]};
await fs.writeFile(hookPath,JSON.stringify(hook));
await trustProjectHooks(root,trustDir);
const concurrentClient=new Client({name:'hooks-concurrent-start-smoke',version:'0.1.0'});
await concurrentClient.connect(new StdioClientTransport({command:process.execPath,args:['dist/stdio.js','--root',root,'--bash','off','--write','off','--tool-mode','standard'],env:{...process.env,CODEXPRO_TRUST_DIR:trustDir,CODEXPRO_ALLOW_NO_HTTP_TOKEN:'1'}}));
try {
  const calls=await Promise.all([concurrentClient.callTool({name:'read',arguments:{path:'visible.txt'}}),concurrentClient.callTool({name:'read',arguments:{path:'visible.txt'}})]);
  assert(calls.every(call=>call.isError!==true),'concurrent session reads failed');
  assert.equal(await fs.readFile(startMarker,'utf8'),'start\n','concurrent session_start ran more than once');
} finally {await concurrentClient.close();}
console.log('[hooks] concurrent session_start executes once');
// Completed handoffs retain their real result despite advisory after_tool
// failure; failed and replayed handoffs must not emit another task_end.
{
  const eventsPath=path.join(root,'lifecycle-events.jsonl');
  const eventScript=`const fs=require('fs');const e=JSON.parse(fs.readFileSync(0,'utf8'));fs.appendFileSync(${JSON.stringify(eventsPath)},JSON.stringify(e)+'\\n');process.exit(e.event==='after_tool'?3:0);`;
  hook.hooks={after_tool:[{command:process.execPath,args:['-e',eventScript]}],task_end:[{command:process.execPath,args:['-e',eventScript]}]};
  await fs.writeFile(hookPath,JSON.stringify(hook));await trustProjectHooks(root,trustDir);
  const lifecycleClient=new Client({name:'hooks-outcome-smoke',version:'0.1.0'});
  await lifecycleClient.connect(new StdioClientTransport({command:process.execPath,args:['dist/stdio.js','--root',root,'--bash','off','--write','workspace','--tool-mode','full'],env:{...process.env,CODEXPRO_TRUST_DIR:trustDir,CODEXPRO_ALLOW_NO_HTTP_TOKEN:'1'}}));
  try {
    for(const tool of ['handoff_to_agent','handoff_to_codex']){
      const args={title:'fixture handoff',plan:'Only write the disposable plan.',idempotency_key:'fixture-'+tool};
      const first=await lifecycleClient.callTool({name:tool,arguments:args});
      assert.equal(first.structuredContent?.operation?.state,'completed',JSON.stringify(first));
      const before=await fs.readFile(path.join(root,'.ai-bridge','current-plan.md'),'utf8');
      const replay=await lifecycleClient.callTool({name:tool,arguments:args});
      assert.equal(replay.structuredContent?.replayed,true);
      const failed=await lifecycleClient.callTool({name:tool,arguments:{...args,plan:'different intent'}});
      assert.equal(failed.isError,true);
      assert.equal(await fs.readFile(path.join(root,'.ai-bridge','current-plan.md'),'utf8'),before);
    }
    const events=(await fs.readFile(eventsPath,'utf8')).trim().split('\n').map(JSON.parse);
    for(const tool of ['handoff_to_agent','handoff_to_codex']){
      assert.deepEqual(events.filter(e=>e.tool===tool).map(e=>[e.event,e.status]),[['after_tool','ok'],['task_end','ok'],['after_tool','ok'],['after_tool','error']]);
    }
  }finally{await lifecycleClient.close();}
  console.log('[hooks] advisory after_tool failure preserves outcome; failed/replayed handoffs do not emit task_end');
}
// Fault-inject only the OS probe/stop boundary for a real, finite native
// fixture child. The registered MCP handler must refuse new effects while
// that exact child remains alive, and resume only after its observed exit.
{
  const cp=(await import('node:child_process')).default;
  const nativeFs=(await import('node:fs')).default;
  const {syncBuiltinESMExports}=await import('node:module');
  const {once}=await import('node:events');
  const {InMemoryTransport}=await import('@modelcontextprotocol/client');
  const {loadConfig}=await import('../dist/config.js');
  const {createCodexProServer}=await import('../dist/server.js');
  for(const fault of ['identity','termination']){
    const interruptedRoot=await fixtureDir('codexpro-hook-interrupted-');
    const interruptedState=await fixtureDir('codexpro-hook-interrupted-state-');
    const gate=path.join(interruptedRoot,'release.txt'),pidFile=path.join(interruptedRoot,'native.pid');
    const script=`const fs=require('fs');fs.writeFileSync(${JSON.stringify(pidFile)},String(process.pid));const deadline=Date.now()+18000;const timer=setInterval(()=>{if(fs.existsSync(${JSON.stringify(gate)})||Date.now()>=deadline)clearInterval(timer)},25);`;
    await fs.writeFile(path.join(interruptedRoot,'.codexpro-hooks.json'),JSON.stringify({version:1,hooks:{before_tool:[{command:process.execPath,args:['-e',script],timeoutMs:250}]}}));
    await trustProjectHooks(interruptedRoot,trustDir);
    const config={...loadConfig(['--root',interruptedRoot,'--allow-root',interruptedRoot,'--access-profile','full','--bash','off','--write','workspace','--tool-mode','full']),stateHome:interruptedState,projectTrustDir:trustDir,toolCards:false};
    for(const name of ['codexDir','operationDir','checkpointDir','activityDir','contextDir','goalDir','jobDir','batchDir'])config[name]=path.join(interruptedState,name);
    const server=createCodexProServer(config);
    const client=new Client({name:'hook-interruption-fixture',version:'0.1.0'});
    const [clientTransport,serverTransport]=InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);await client.connect(clientTransport);
    const originalSpawn=cp.spawn,originalSpawnSync=cp.spawnSync,originalRead=nativeFs.readFileSync,originalKill=process.kill;
    const children=[];let faultObserved=false;
    const refusal=()=>{faultObserved=true;return Object.assign(new Error('fixture termination refused'),{code:'EPERM'});};
    try{
      cp.spawn=function(command,args,options){
        const child=originalSpawn.call(this,command,args,options);
        if(command===process.execPath&&args?.[1]===script&&options?.cwd===interruptedRoot){
          children.push({child,exited:once(child,'exit')});
          if(fault==='termination'&&process.platform!=='win32')child.kill=()=>{throw refusal();};
        }
        return child;
      };
      cp.spawnSync=function(command,args,options){
        const pid=children[0]?.child.pid;
        if(pid&&fault==='identity'&&((command==='powershell.exe'&&args?.some(a=>String(a).includes('Get-Process -Id '+pid+' -ErrorAction Stop')))||(command==='ps'&&args?.includes(String(pid))))){
          faultObserved=true;return {status:1,stdout:'',stderr:''};
        }
        if(pid&&fault==='termination'&&command==='taskkill'&&args?.[1]===String(pid))throw refusal();
        return originalSpawnSync.call(this,command,args,options);
      };
      nativeFs.readFileSync=function(file,...args){
        if(fault==='identity'&&children[0]&&file==='/proc/'+children[0].child.pid+'/stat'){faultObserved=true;throw new Error('fixture identity unavailable');}
        return originalRead.call(this,file,...args);
      };
      process.kill=function(pid,signal){
        if(fault==='termination'&&children[0]&&pid===-children[0].child.pid)throw refusal();
        return originalKill.call(this,pid,signal);
      };
      syncBuiltinESMExports();
      const results=await runHooks('before_tool',{root:interruptedRoot,trustDir,input:{tool:'write'}});
      assert(faultObserved,'native fixture fault was not exercised');
      assert.equal(children.length,1);
      assert.equal(results[0]?.cleanupUnverified,true,JSON.stringify(results));
      assert.equal(results[0]?.exitObserved,false);
      assert.match(results[0]?.message??'',fault==='identity'?/termination refused/i:/termination request failed/i);
      const child=children[0].child;
      assert.equal(Number(await fs.readFile(pidFile,'utf8')),child.pid);
      assert.equal(originalKill.call(process,child.pid,0),true,'native fixture is not alive');
      const blocked=await client.callTool({name:'write',arguments:{path:'blocked.txt',content:'never'}});
      assert.equal(blocked.isError,true,JSON.stringify(blocked));
      assert.match(JSON.stringify(blocked),/hook child exit is unverified/i);
      await assert.rejects(fs.access(path.join(interruptedRoot,'blocked.txt')));
      assert.equal(children.length,1,'quarantined child overlapped another hook');
    }finally{
      cp.spawn=originalSpawn;cp.spawnSync=originalSpawnSync;nativeFs.readFileSync=originalRead;process.kill=originalKill;syncBuiltinESMExports();
      await fs.writeFile(gate,'release');
      for(const {child,exited} of children){
        let timer;
        try {await Promise.race([exited,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('finite hook fixture did not exit')),20000);})]);}
        finally{clearTimeout(timer);}
        assert.notEqual(child.exitCode,null,'native fixture exit not observed');
      }
    }
    try{
      // Change only the fixture hook configuration and explicitly trust it.
      await fs.writeFile(path.join(interruptedRoot,'.codexpro-hooks.json'),JSON.stringify({version:1,hooks:{}}));
      await trustProjectHooks(interruptedRoot,trustDir);
      const recovered=await client.callTool({name:'write',arguments:{path:'recovered.txt',content:'verified exit'}});
      assert.equal(recovered.isError??false,false,JSON.stringify(recovered));
      assert.equal(await fs.readFile(path.join(interruptedRoot,'recovered.txt'),'utf8'),'verified exit');
    }finally{await client.close();await server.close();}
    console.log('[hooks] '+fault+' refusal: live child quarantined; MCP write refused; observed exit permits recovery');
  }
}
const globalRoot = await fixtureDir('codexpro-global-hook-repo-');
for (const args of [['init'], ['config', 'user.email', 'hooks@example.invalid'], ['config', 'user.name', 'Hooks Smoke']]) {
  const git = spawnSync('git', args, { cwd: globalRoot, encoding: 'utf8' });
  assert.equal(git.status, 0, git.stderr || git.stdout);
}
await fs.writeFile(path.join(globalRoot, 'safe.txt'), 'safe\n');
let git = spawnSync('git', ['add', 'safe.txt'], { cwd: globalRoot, encoding: 'utf8' });
assert.equal(git.status, 0, git.stderr || git.stdout);
assert.equal(readGlobalHookSettings(globalHookHome).stagedCommitSafety, false);
let globalResults = await runHooks('before_tool', { root: globalRoot, input: { tool: 'git_commit' } });
assert.equal(globalResults.length, 0, 'global staged-commit hook must be opt-in');
saveGlobalHookSettings({ stagedCommitSafety: true }, globalHookHome);
globalResults = await runHooks('before_tool', { root: globalRoot, input: { tool: 'git_commit' } });
assert.equal(globalResults.length, 1);
assert.equal(globalResults[0]?.status, 'allowed');
await fs.mkdir(path.join(globalRoot, 'secrets'));
await fs.writeFile(path.join(globalRoot, 'secrets', 'token.txt'), 'not-a-real-secret\n');
git = spawnSync('git', ['add', 'secrets/token.txt'], { cwd: globalRoot, encoding: 'utf8' });
assert.equal(git.status, 0, git.stderr || git.stdout);
globalResults = await runHooks('before_tool', { root: globalRoot, input: { tool: 'git_commit' } });
assert.equal(globalResults[0]?.status, 'blocked');
assert.match(globalResults[0]?.message ?? '', /Blocked staged path/i);
saveGlobalHookSettings({ stagedCommitSafety: false }, globalHookHome);
globalResults = await runHooks('before_tool', { root: globalRoot, input: { tool: 'git_commit' } });
assert.equal(globalResults.length, 0);

const dedupRoot = await fixtureDir('codexpro-global-hook-dedup-');
for (const args of [['init'], ['config', 'user.email', 'hooks@example.invalid'], ['config', 'user.name', 'Hooks Smoke']]) {
  const result = spawnSync('git', args, { cwd: dedupRoot, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr || result.stdout);
}
await fs.writeFile(path.join(dedupRoot, 'safe.txt'), 'safe\n');
spawnSync('git', ['add', 'safe.txt'], { cwd: dedupRoot, encoding: 'utf8' });
await fs.writeFile(path.join(dedupRoot, '.codexpro-hooks.json'), JSON.stringify({ version: 1, hooks: { before_tool: [{ command: 'node', args: ['scripts/check-staged-commit.mjs'], timeoutMs: 5000 }] } }));
await trustProjectHooks(dedupRoot, trustDir);
saveGlobalHookSettings({ stagedCommitSafety: true }, globalHookHome);
const dedupResults = await runHooks('before_tool', { root: dedupRoot, trustDir, input: { tool: 'git_commit' } });
assert.equal(dedupResults.length, 1, 'managed staged-commit project hook should be de-duplicated');
assert.equal(dedupResults[0]?.status, 'allowed');
await fs.writeFile(path.join(dedupRoot, '.codexpro-hooks.json'), JSON.stringify({ version: 1, hooks: { before_tool: [{ command: 'git', args: ['scripts/check-staged-commit.mjs'], timeoutMs: 5000 }] } }));
await trustProjectHooks(dedupRoot, trustDir);
const unrelatedResults = await runHooks('before_tool', { root: dedupRoot, trustDir, input: { tool: 'git_commit' } });
assert.equal(unrelatedResults.length, 2, 'global hook must not suppress a different trusted project command that merely names the managed script path');

const cliRoot = await fixtureDir('codexpro-hooks-cli-');
const cliTrustDir = await fixtureDir('codexpro-trust-cli-');
await fs.writeFile(path.join(cliRoot, '.codexpro-hooks.json'), JSON.stringify({ version: 1, hooks: { before_tool: [] } }));
const cliHome = await fixtureDir('codexpro-hooks-cli-home-');
const cliEnv = { ...process.env, CODEXPRO_HOME: cliHome, CODEXPRO_TRUST_DIR: cliTrustDir };
let cli = spawnSync(process.execPath, ['scripts/codexpro.mjs', 'trust', 'hooks', '--root', cliRoot], { cwd: path.resolve('.'), env: cliEnv, encoding: 'utf8' });
assert.equal(cli.status, 0, cli.stderr || cli.stdout);
cli = spawnSync(process.execPath, ['scripts/codexpro.mjs', 'trust', 'status', '--root', cliRoot], { cwd: path.resolve('.'), env: cliEnv, encoding: 'utf8' });
assert.equal(cli.status, 0, cli.stderr || cli.stdout);
assert.match(cli.stdout, /Trusted\s+yes/i);
cli = spawnSync(process.execPath, ['scripts/codexpro.mjs', 'hooks', 'staged-commit', 'enable'], { cwd: path.resolve('.'), env: cliEnv, encoding: 'utf8' });
assert.equal(cli.status, 0, cli.stderr || cli.stdout);
assert.match(cli.stdout, /Staged-commit safety\s+enabled/i);
cli = spawnSync(process.execPath, ['scripts/codexpro.mjs', 'hooks', 'status'], { cwd: path.resolve('.'), env: cliEnv, encoding: 'utf8' });
assert.equal(cli.status, 0, cli.stderr || cli.stdout);
assert.match(cli.stdout, /Staged-commit safety\s+enabled/i);
cli = spawnSync(process.execPath, ['scripts/codexpro.mjs', 'hooks', 'staged-commit', 'disable'], { cwd: path.resolve('.'), env: cliEnv, encoding: 'utf8' });
assert.equal(cli.status, 0, cli.stderr || cli.stdout);
assert.match(cli.stdout, /Staged-commit safety\s+disabled/i);

// --- Per-hook overrides: stable ids, execution gating, persistence, conflicts ---
const prevHookSmokeHome = process.env.CODEXPRO_HOME;
const overridesHome = await fixtureDir('codexpro-hooks-overrides-home-');
process.env.CODEXPRO_HOME = overridesHome;
const overridesRoot = await fixtureDir('codexpro-hooks-overrides-');
const overridesTrustDir = await fixtureDir('codexpro-trust-overrides-');
const overridesHookPath = path.join(overridesRoot, '.codexpro-hooks.json');
const markerA = path.join(overridesRoot, 'marker-a.txt');
const markerB = path.join(overridesRoot, 'marker-b.txt');
const hookA = { command: process.execPath, args: ['-e', `require('fs').writeFileSync(${JSON.stringify(markerA)}, 'ran')`] };
const hookB = { command: process.execPath, args: ['-e', `require('fs').writeFileSync(${JSON.stringify(markerB)}, 'ran')`] };
await fs.writeFile(overridesHookPath, JSON.stringify({ version: 1, hooks: { before_tool: [hookA, hookB] } }));
await trustProjectHooks(overridesRoot, overridesTrustDir);
const idA = hookIdOf('before_tool', hookA);
const idB = hookIdOf('before_tool', hookB);
assert.match(idA, /^h[0-9a-f]{16}$/);
assert.notEqual(idA, idB);
assert.equal(hookIdOf('before_tool', { command: hookA.command, args: [...hookA.args] }), idA, 'ids depend only on event+command+args');
assert.notEqual(hookIdOf('after_tool', hookA), idA, 'ids differ per event');
// Gating helper: overrides can only disable; absent or true stays enabled; unknown ids are inert.
assert.deepEqual(filterDisabledHooks('before_tool', [hookA, hookB], undefined), [hookA, hookB]);
assert.deepEqual(filterDisabledHooks('before_tool', [hookA, hookB], {}), [hookA, hookB]);
assert.deepEqual(filterDisabledHooks('before_tool', [hookA, hookB], { [idA]: false }), [hookB]);
assert.deepEqual(filterDisabledHooks('before_tool', [hookA, hookB], { [idA]: true }), [hookA, hookB], 'true never disables');
assert.deepEqual(filterDisabledHooks('before_tool', [hookA, hookB], { h0123456789abcdef: false }), [hookA, hookB], 'unknown ids are inert');
const overridesCliEnv = { ...process.env, CODEXPRO_HOME: overridesHome, CODEXPRO_TRUST_DIR: overridesTrustDir };
const runCli = (args) => spawnSync(process.execPath, ['scripts/codexpro.mjs', ...args], { cwd: path.resolve('.'), env: overridesCliEnv, encoding: 'utf8', timeout: 30000, windowsHide: true });
const listHooksCli = async () => {
  const listing = runCli(['hooks', 'project', 'list', '--root', overridesRoot, '--json']);
  assert.equal(listing.status, 0, listing.stderr || listing.stdout);
  return JSON.parse(listing.stdout);
};
let listed = await listHooksCli();
assert.equal(listed.trusted, true);
assert.equal(listed.configPath, overridesHookPath);
assert.equal(listed.fingerprintSha256, createHash('sha256').update(await fs.readFile(overridesHookPath)).digest('hex'));
assert.deepEqual(listed.hooks.map(h => [h.id, h.event, h.command, h.args, h.disabled]), [
  [idA, 'before_tool', hookA.command, hookA.args, false],
  [idB, 'before_tool', hookB.command, hookB.args, false]
]);
let setHook = runCli(['hooks', 'project', 'set-hook', '--root', overridesRoot, '--id', idA, '--off']);
assert.equal(setHook.status, 0, setHook.stderr || setHook.stdout);
listed = await listHooksCli();
assert.equal(listed.hooks.find(h => h.id === idA).disabled, true, 'disable persists across process restarts');
assert.equal(listed.hooks.find(h => h.id === idB).disabled, false);
await fs.rm(markerA, { force: true });
await fs.rm(markerB, { force: true });
let gated = await runHooks('before_tool', { root: overridesRoot, trustDir: overridesTrustDir, input: { tool: 'write' } });
assert.equal(gated.length, 1);
assert.equal(gated[0]?.status, 'allowed');
await assert.rejects(fs.access(markerA), { code: 'ENOENT' }, 'disabled hook must not run');
assert.equal(await fs.readFile(markerB, 'utf8'), 'ran', 'enabled sibling in the same file still runs');
setHook = runCli(['hooks', 'project', 'set-hook', '--root', overridesRoot, '--id', idA, '--on']);
assert.equal(setHook.status, 0, setHook.stderr || setHook.stdout);
listed = await listHooksCli();
assert.equal(listed.hooks.find(h => h.id === idA).disabled, false, '--on clears the disable switch');
await fs.rm(markerA, { force: true });
gated = await runHooks('before_tool', { root: overridesRoot, trustDir: overridesTrustDir, input: { tool: 'write' } });
assert.equal(gated.length, 2);
assert.equal(await fs.readFile(markerA, 'utf8'), 'ran', 're-enabled hook runs again');
// Duplicate entries share one id and one switch.
const dupRoot = await fixtureDir('codexpro-hooks-dup-');
const dupMarker = path.join(dupRoot, 'dup-marker.txt');
const dupMarkerOther = path.join(dupRoot, 'dup-other.txt');
const dupCommand = { command: process.execPath, args: ['-e', `require('fs').writeFileSync(${JSON.stringify(dupMarker)}, 'ran')`] };
await fs.writeFile(path.join(dupRoot, '.codexpro-hooks.json'), JSON.stringify({ version: 1, hooks: { before_tool: [dupCommand, { ...dupCommand }, { command: process.execPath, args: ['-e', `require('fs').writeFileSync(${JSON.stringify(dupMarkerOther)}, 'ran')`] }] } }));
await trustProjectHooks(dupRoot, overridesTrustDir);
const dupList = runCli(['hooks', 'project', 'list', '--root', dupRoot, '--json']);
assert.equal(dupList.status, 0, dupList.stderr || dupList.stdout);
const dupParsed = JSON.parse(dupList.stdout);
assert.equal(dupParsed.trusted, true);
assert.equal(dupParsed.hooks.length, 3);
assert.equal(new Set(dupParsed.hooks.map(h => h.id)).size, 2, 'identical duplicates share one stable id');
const dupId = dupParsed.hooks[0].id;
assert.equal(dupParsed.hooks[1].id, dupId);
setHook = runCli(['hooks', 'project', 'set-hook', '--root', dupRoot, '--id', dupId, '--off']);
assert.equal(setHook.status, 0, setHook.stderr || setHook.stdout);
await fs.rm(dupMarker, { force: true });
await fs.rm(dupMarkerOther, { force: true });
const dupGated = await runHooks('before_tool', { root: dupRoot, trustDir: overridesTrustDir, input: { tool: 'write' } });
assert.equal(dupGated.length, 1);
await assert.rejects(fs.access(dupMarker), { code: 'ENOENT' }, 'one switch disables every identical duplicate');
assert.equal(await fs.readFile(dupMarkerOther, 'utf8'), 'ran', 'a different hook in the same file is untouched');
// Changing the trusted file invalidates trust; stale override entries become inert, not errors.
setHook = runCli(['hooks', 'project', 'set-hook', '--root', overridesRoot, '--id', idA, '--off']);
assert.equal(setHook.status, 0, setHook.stderr || setHook.stdout);
const hookAChanged = { command: process.execPath, args: ['-e', `require('fs').appendFileSync(${JSON.stringify(markerA)}, 'ran2')`] };
await fs.writeFile(overridesHookPath, JSON.stringify({ version: 1, hooks: { before_tool: [hookAChanged, hookB] } }));
const idAChanged = hookIdOf('before_tool', hookAChanged);
let staleTrust = await projectTrustStatus(overridesRoot, undefined, overridesTrustDir);
assert.equal(staleTrust.trusted, false, 'hook file mutation invalidates trust');
await fs.rm(markerA, { force: true });
await fs.rm(markerB, { force: true });
const staleResults = await runHooks('before_tool', { root: overridesRoot, trustDir: overridesTrustDir, input: { tool: 'write' } });
assert.equal(staleResults[0]?.status, 'skipped');
await assert.rejects(fs.access(markerA));
await trustProjectHooks(overridesRoot, overridesTrustDir);
listed = await listHooksCli();
assert.ok(!listed.hooks.some(h => h.id === idA), 'replaced hook no longer lists under its old id');
assert.equal(listed.hooks.find(h => h.id === idAChanged).disabled, false, 'new id starts enabled');
const retained = readWorkspaceProfile(overridesRoot);
assert.equal(retained.hookOverrides?.[idA], false, 'stale override entry is retained inertly without error');
gated = await runHooks('before_tool', { root: overridesRoot, trustDir: overridesTrustDir, input: { tool: 'write' } });
assert.equal(gated.length, 2);
assert.equal(await fs.readFile(markerA, 'utf8'), 'ran2', 'changed hook runs under its new id');
// --- Override snapshot determinism: one sample per hook sequence ---
// Documented behavior (docs/hooks.md): saved switches are sampled once per
// hook sequence, when the sequence starts; a toggle that lands while a
// sequence is in flight takes effect for the NEXT sequence, never
// mid-sequence. All toggles below are deterministic: they are applied
// between phases or by a hook command itself, and the runner is exercised
// only through its own public read path (runHooks); no test-only hooks were
// added to product code.
const seqRoot = await fixtureDir('codexpro-hooks-seq-');
const seqTrustDir = await fixtureDir('codexpro-trust-seq-');
const seqMarkerA = path.join(seqRoot, 'seq-marker-a.txt');
const seqMarkerB = path.join(seqRoot, 'seq-marker-b.txt');
const seqHookA = { command: process.execPath, args: ['-e', `require('fs').writeFileSync(${JSON.stringify(seqMarkerA)}, 'ran')`] };
const seqHookB = { command: process.execPath, args: ['-e', `require('fs').writeFileSync(${JSON.stringify(seqMarkerB)}, 'ran')`] };
await fs.writeFile(path.join(seqRoot, '.codexpro-hooks.json'), JSON.stringify({ version: 1, hooks: { before_tool: [seqHookA], after_tool: [seqHookB] } }));
await trustProjectHooks(seqRoot, seqTrustDir);
const seqIdB = hookIdOf('after_tool', seqHookB);
// Scenario 1: the switch for the SECOND event's hook alone is seeded before
// the sequence starts. One toggle state governs both phases: the first
// event's hook still runs and the second event's hook is skipped.
await fs.rm(seqMarkerA, { force: true });
await fs.rm(seqMarkerB, { force: true });
saveWorkspaceProfile(seqRoot, { hookOverrides: { [seqIdB]: false } });
const seqPhaseOne = await runHooks('before_tool', { root: seqRoot, trustDir: seqTrustDir, input: { tool: 'write' } });
assert.equal(seqPhaseOne.length, 1);
assert.equal(seqPhaseOne[0]?.status, 'allowed');
assert.equal(await fs.readFile(seqMarkerA, 'utf8'), 'ran', 'first event hook runs: the seeded switch targets only the second event hook');
const seqPhaseTwo = await runHooks('after_tool', { root: seqRoot, trustDir: seqTrustDir, input: { tool: 'write' } });
assert.deepEqual(seqPhaseTwo, [], 'second event hook is skipped under the same toggle state in the same sequence');
await assert.rejects(fs.access(seqMarkerB), { code: 'ENOENT' });
// Scenario 2 (labeled snapshot-semantics pin): runHooks is called twice with
// a toggle issued deterministically BETWEEN the two phases. The second
// sequence observes the toggle; the already-completed first phase is never
// retroactively affected. A toggle can never be observed by the sequence
// that is running when it is issued.
await fs.rm(seqMarkerA, { force: true });
await fs.rm(seqMarkerB, { force: true });
saveWorkspaceProfile(seqRoot, { hookOverrides: {} });
const reseqPhaseOne = await runHooks('before_tool', { root: seqRoot, trustDir: seqTrustDir, input: { tool: 'write' } });
assert.equal(reseqPhaseOne[0]?.status, 'allowed');
assert.equal(await fs.readFile(seqMarkerA, 'utf8'), 'ran');
saveWorkspaceProfile(seqRoot, { hookOverrides: { [seqIdB]: false } });
const reseqPhaseTwo = await runHooks('after_tool', { root: seqRoot, trustDir: seqTrustDir, input: { tool: 'write' } });
assert.deepEqual(reseqPhaseTwo, [], 'toggle issued between phases is observed by the next sequence, never retroactively by the completed one');
await assert.rejects(fs.access(seqMarkerB), { code: 'ENOENT' });
// Scenario 3 (deterministic mid-sequence injection): the FIRST hook of the
// sequence itself flips the saved profile, disabling the second hook, while
// the sequence is in flight. The in-flight sequence must complete with the
// snapshot taken at its start: the second hook still runs. The next
// sequence then observes the flip.
const snapRoot = await fixtureDir('codexpro-hooks-snap-');
const snapTrustDir = await fixtureDir('codexpro-trust-snap-');
const snapMarkerC = path.join(snapRoot, 'snap-c.txt');
const snapMarkerFlip = path.join(snapRoot, 'snap-flip.txt');
const snapProfilePath = profilePathForRoot(snapRoot);
const snapHookC = { command: process.execPath, args: ['-e', `require('fs').writeFileSync(${JSON.stringify(snapMarkerC)}, 'ran')`] };
const snapIdC = hookIdOf('before_tool', snapHookC);
const snapHookFlip = { command: process.execPath, args: ['-e', `require('fs').writeFileSync(${JSON.stringify(snapProfilePath)}, JSON.stringify({ version: 1, hookOverrides: { ${JSON.stringify(snapIdC)}: false } }));require('fs').writeFileSync(${JSON.stringify(snapMarkerFlip)}, 'ran');`] };
await fs.writeFile(path.join(snapRoot, '.codexpro-hooks.json'), JSON.stringify({ version: 1, hooks: { before_tool: [snapHookFlip, snapHookC] } }));
await trustProjectHooks(snapRoot, snapTrustDir);
assert.equal(readWorkspaceProfile(snapRoot).hookOverrides, undefined, 'fixture starts with no seeded switches');
const snapRunOne = await runHooks('before_tool', { root: snapRoot, trustDir: snapTrustDir, input: { tool: 'write' } });
assert.deepEqual(snapRunOne.map(r => r.status), ['allowed', 'allowed'], 'a toggle issued mid-sequence is not observed by that sequence');
assert.equal(await fs.readFile(snapMarkerFlip, 'utf8'), 'ran');
assert.equal(await fs.readFile(snapMarkerC, 'utf8'), 'ran', 'second hook still runs on the sequence-start snapshot despite the in-flight flip');
assert.equal(readWorkspaceProfile(snapRoot).hookOverrides?.[snapIdC], false, 'the mid-sequence flip did land in the saved profile');
await fs.rm(snapMarkerC, { force: true });
const snapRunTwo = await runHooks('before_tool', { root: snapRoot, trustDir: snapTrustDir, input: { tool: 'write' } });
assert.deepEqual(snapRunTwo.map(r => r.status), ['allowed'], 'the next sequence observes the toggle');
assert.equal(snapRunTwo.length, 1);
assert.equal(await fs.readFile(snapMarkerFlip, 'utf8'), 'ran', 'the flipping hook itself stays enabled and runs again');
await assert.rejects(fs.access(snapMarkerC), { code: 'ENOENT' }, 'the disabled hook no longer runs in the next sequence');
// Migration: a saved profile without hookOverrides (as an older writer or a
// hand edit would leave it) keeps every hook enabled. The switches are
// stripped through the raw storage writer; saveWorkspaceProfile itself now
// carries recorded switches forward for writers that omit the field (pinned
// below), so it can no longer model a migration drop.
assert.equal(readWorkspaceProfile(overridesRoot).hookOverrides?.[idA], false, 'a recorded switch exists before the migration strip');
updateSettingsJson(profilePathForRoot(overridesRoot), current => { const { hookOverrides: _dropped, ...rest } = current ?? {}; return rest; });
assert.equal(readWorkspaceProfile(overridesRoot).hookOverrides, undefined);
await fs.rm(markerA, { force: true });
await fs.rm(markerB, { force: true });
const migratedRun = await runHooks('before_tool', { root: overridesRoot, trustDir: overridesTrustDir, input: { tool: 'write' } });
assert.equal(migratedRun.length, 2);
assert.ok(migratedRun.every(r => r.status === 'allowed'), 'profile without hookOverrides keeps every hook enabled');
// --- Settings-style saves must not discard recorded hook switches ---
// The HTTP /admin/profile handler builds a fresh profile from the request
// fields — hookOverrides is never among them — and persists it through this
// TypeScript saveWorkspaceProfile writer. The recorded switches must be
// carried forward (an individually disabled hook stays disabled, including
// its false value), while an explicit incoming map — the hooks writer passes
// a full map including deletions — still wins.
const settingsSaveRoot = await fixtureDir('codexpro-hooks-settings-save-');
saveWorkspaceProfile(settingsSaveRoot, { toolCards: true, hookOverrides: { [idA]: false } });
assert.equal(readWorkspaceProfile(settingsSaveRoot).hookOverrides?.[idA], false, 'the seeded switch is recorded');
const settingsPayload = { toolCards: true, connectionTest: false }; // request fields only: no hookOverrides key, exactly like the Settings save payload
saveWorkspaceProfile(settingsSaveRoot, settingsPayload, readWorkspaceProfile(settingsSaveRoot));
const afterSettingsSave = readWorkspaceProfile(settingsSaveRoot);
assert.equal(afterSettingsSave.toolCards, true, 'the settings save itself landed');
assert.equal(afterSettingsSave.hookOverrides?.[idA], false, 'a settings save without hookOverrides must not re-enable an individually disabled hook');
saveWorkspaceProfile(settingsSaveRoot, { hookOverrides: {} });
assert.deepEqual(readWorkspaceProfile(settingsSaveRoot).hookOverrides, {}, 'an explicit incoming map (including deletions) still wins');
// The carry-forward transports an already-validated map only: the save reads
// the current profile (validating it) before merging, so a profile with an
// invalid hookOverrides shape fails the save closed instead of being carried.
const invalidSeedRoot = await fixtureDir('codexpro-hooks-invalid-seed-');
const invalidSeedProfilePath = profilePathForRoot(invalidSeedRoot);
saveWorkspaceProfile(invalidSeedRoot, { toolCards: true });
updateSettingsJson(invalidSeedProfilePath, current => ({ ...current, hookOverrides: { badkey: false } }));
assert.throws(() => readWorkspaceProfile(invalidSeedRoot), /Invalid saved hook overrides/, 'invalid shapes stay rejected on read');
assert.throws(() => saveWorkspaceProfile(invalidSeedRoot, { toolCards: false }), /Invalid saved hook overrides/, 'the save path fails closed on an invalid saved map before any merge');
// Invalid hookOverrides shapes fail closed in settings and at runtime.
const overridesProfilePath = profilePathForRoot(overridesRoot);
const invalidShapes = [
  'not-an-object',
  ['not', 'an', 'object'],
  { badkey: false },
  { [idA]: 'false' },
  { [idA]: null },
  Object.fromEntries(Array.from({ length: 65 }, (_, i) => [`h${i.toString(16).padStart(16, '0')}`, true]))
];
try {
  for (const shape of invalidShapes) {
    updateSettingsJson(overridesProfilePath, current => ({ ...current, hookOverrides: shape }));
    assert.throws(() => readWorkspaceProfile(overridesRoot), /Review local settings/, `invalid shape must fail closed: ${JSON.stringify(shape).slice(0, 60)}`);
    await assert.rejects(() => runHooks('before_tool', { root: overridesRoot, trustDir: overridesTrustDir, input: { tool: 'write' } }), /Review local settings/, 'runtime gating must fail closed on invalid saved overrides');
  }
} finally {
  updateSettingsJson(overridesProfilePath, current => {
    const { hookOverrides: _repair, ...rest } = current ?? {};
    return rest;
  });
}
assert.doesNotThrow(() => readWorkspaceProfile(overridesRoot), 'repair restores a valid profile');
// Concurrency and authorization boundary: a competing settings writer conflicts honestly.
const setHookArgs = ['hooks', 'project', 'set-hook', '--root', overridesRoot, '--id', idB, '--off'];
const profileBytesBefore = await fs.readFile(overridesProfilePath);
const lockPath = `${overridesProfilePath}.lock`;
await fs.writeFile(lockPath, JSON.stringify({ pid: process.pid }), { flag: 'wx' });
try {
  assert.throws(() => saveWorkspaceProfile(overridesRoot, { ...readWorkspaceProfile(overridesRoot), toolCards: true }), /settings.*busy|already holds this settings lock/i, 'direct save must refuse while a lock claims it is held (live writer or this process)');
  const blocked = runCli(setHookArgs);
  assert.notEqual(blocked.status, 0);
  assert.match(blocked.stderr + blocked.stdout, /settings.*busy/i, 'CLI set-hook must refuse while another writer holds the lock');
  assert.deepEqual(await fs.readFile(overridesProfilePath), profileBytesBefore, 'blocked writes must not mutate the profile');
} finally { await fs.unlink(lockPath); }
const staleSnapshot = readWorkspaceProfile(overridesRoot);
saveWorkspaceProfile(overridesRoot, { ...staleSnapshot, toolCards: true }, staleSnapshot);
const winningProfile = readWorkspaceProfile(overridesRoot);
assert.equal(winningProfile.toolCards, true);
assert.throws(() => saveWorkspaceProfile(overridesRoot, { ...staleSnapshot, toolCards: false }, staleSnapshot), /settings changed elsewhere/i, 'stale compare-and-save conflicts honestly');
assert.equal(readWorkspaceProfile(overridesRoot).toolCards, true, 'loser never clobbers the winner');
saveWorkspaceProfile(overridesRoot, { ...winningProfile, toolCards: undefined }, winningProfile);
assert.equal(readWorkspaceProfile(overridesRoot).toolCards, undefined);
// Settings storage refuses targets that are not independently owned regular files.
const bogusSettingsPath = path.join(overridesHome, 'profiles', 'hook-overrides-dir.json');
await fs.mkdir(bogusSettingsPath);
assert.throws(() => readSettingsJson(bogusSettingsPath), /independently owned regular file/, 'settings storage refuses non-regular files');
// --- set-hook saves prune stale overrides and never lose concurrent updates ---
// Every trusted-file rewrite mints new hook ids. The set-hook write site keeps
// only overrides for currently configured ids, so the map stays bounded by the
// configured hooks (a hook config holds at most 4 x 16 entries, matching the
// 64-key saved-profile cap) instead of accumulating inert stale keys toward it.
const pruneRoot = await fixtureDir('codexpro-hooks-prune-');
let pruneHook = { command: process.execPath, args: ['-e', 'process.stdout.write("prune-0")'] };
await fs.writeFile(path.join(pruneRoot, '.codexpro-hooks.json'), JSON.stringify({ version: 1, hooks: { before_tool: [pruneHook] } }));
let pruneId = hookIdOf('before_tool', pruneHook);
for (let rewrite = 1; rewrite <= 6; rewrite += 1) {
  const pruned = runCli(['hooks', 'project', 'set-hook', '--root', pruneRoot, '--id', pruneId, '--off']);
  assert.equal(pruned.status, 0, pruned.stderr || pruned.stdout);
  const kept = readWorkspaceProfile(pruneRoot).hookOverrides ?? {};
  assert.deepEqual(Object.keys(kept), [pruneId], `only the live id survives set-hook save ${rewrite}`);
  pruneHook = { command: process.execPath, args: ['-e', `process.stdout.write("prune-${rewrite}")`] };
  await fs.writeFile(path.join(pruneRoot, '.codexpro-hooks.json'), JSON.stringify({ version: 1, hooks: { before_tool: [pruneHook] } }));
  pruneId = hookIdOf('before_tool', pruneHook);
}
// After the final rewrite the saved map still holds only the last toggled id;
// toggling the current live id prunes it, so nothing ever accumulated.
const finalPrune = runCli(['hooks', 'project', 'set-hook', '--root', pruneRoot, '--id', pruneId, '--off']);
assert.equal(finalPrune.status, 0, finalPrune.stderr || finalPrune.stdout);
assert.deepEqual(Object.keys(readWorkspaceProfile(pruneRoot).hookOverrides ?? {}), [pruneId], 'overrides stay bounded by the configured hooks after repeated rewrites');
// A profile that already exceeds the 64-key cap fails closed everywhere,
// including set-hook: no silent bypass exists. Operator recovery is deleting
// hookOverrides from the saved profile by hand, after which set-hook works.
const brickRoot = await fixtureDir('codexpro-hooks-brick-');
await fs.writeFile(path.join(brickRoot, '.codexpro-hooks.json'), JSON.stringify({ version: 1, hooks: { before_tool: [hookA] } }));
const brickProfilePath = profilePathForRoot(brickRoot);
updateSettingsJson(brickProfilePath, current => ({ ...current, hookOverrides: Object.fromEntries(Array.from({ length: 70 }, (_, i) => [`h${i.toString(16).padStart(16, '0')}`, false])) }));
assert.throws(() => readWorkspaceProfile(brickRoot), /Invalid saved hook overrides/, 'the pre-seeded profile is bricked for every profile reader');
const brickToggle = runCli(['hooks', 'project', 'set-hook', '--root', brickRoot, '--id', idA, '--off']);
assert.notEqual(brickToggle.status, 0, 'set-hook cannot repair an already-bricked profile and refuses honestly');
assert.match(brickToggle.stderr + brickToggle.stdout, /Invalid saved hook overrides/);
updateSettingsJson(brickProfilePath, current => { const { hookOverrides: _brickRepair, ...rest } = current ?? {}; return rest; }); // operator recovery: delete hookOverrides by hand
const recoveredToggle = runCli(['hooks', 'project', 'set-hook', '--root', brickRoot, '--id', idA, '--off']);
assert.equal(recoveredToggle.status, 0, recoveredToggle.stderr || recoveredToggle.stdout);
assert.deepEqual(Object.keys(readWorkspaceProfile(brickRoot).hookOverrides ?? {}), [idA], 'set-hook works after the hand recovery');
// Overlapping profile writers must not lose updates: each set-hook either
// persists or refuses with an honest settings conflict, and a parallel
// writer's non-hook change is preserved, not silently reverted. The
// read->save window inside one CLI process is synchronous, so the race is
// driven cross-process: two toggles and one field writer launched together,
// then honest-refusal retries that re-read the current profile and converge.
updateSettingsJson(overridesProfilePath, current => ({ ...current, toolCards: true, raceMarker: 'seeded-before-race' }));
const raceWriterCode = `import { updateSettingsJson } from ${JSON.stringify(pathToFileURL(path.join(path.resolve('.'), 'scripts', 'settings-storage.mjs')).href)};
updateSettingsJson(process.env.CODEXPRO_RACE_PROFILE, current => ({ ...current, toolCards: true, raceMarker: 'changed-by-parallel-writer' }));`;
const raceSpawn = (name) => name === 'writer'
  ? spawn(process.execPath, ['--input-type=module', '-e', raceWriterCode], { cwd: path.resolve('.'), env: { ...overridesCliEnv, CODEXPRO_RACE_PROFILE: overridesProfilePath }, windowsHide: true })
  : spawn(process.execPath, ['scripts/codexpro.mjs', 'hooks', 'project', 'set-hook', '--root', overridesRoot, '--id', name === 'a' ? idAChanged : idB, '--off'], { cwd: path.resolve('.'), env: overridesCliEnv, windowsHide: true });
const raceAttempt = async (name) => {
  const child = raceSpawn(name);
  const chunks = [];
  child.stdout.on('data', (d) => chunks.push(d));
  child.stderr.on('data', (d) => chunks.push(d));
  const code = await new Promise((resolve) => child.on('close', resolve));
  return { name, code, output: chunks.join('') };
};
// Honest refusals under contention also cover the Windows-only transient where
// creating the settings lock file itself races a concurrent cleanup (EPERM on
// the .lock path), and the ownership identity check refusing a writer whose
// snapshot raced a concurrent atomic replacement ("not an independently owned
// regular file") — every one of these is fail-closed, and the retry below
// converges once the concurrent writers are gone.
const raceRefusal = /settings (changed elsewhere|storage is busy|changed while reading)|EPERM: operation not permitted.*\.lock|not an independently owned regular file/i;
const raceHistory = { a: [], b: [], writer: [] };
let racePending = ['a', 'b', 'writer'];
for (const result of await Promise.all(racePending.map(name => raceAttempt(name).then(r => (raceHistory[r.name].push(r), r))))) {
  if (result.code !== 0) assert.match(result.output, raceRefusal, `${result.name} must refuse honestly on conflict, never exit silently: ${result.output.slice(0, 200)}`);
}
racePending = Object.values(raceHistory).flat().filter(r => r.code !== 0).map(r => r.name);
// Convergence: rerun any racer that refused, one at a time; with no concurrent
// writers left, a rerun reads the current profile and must succeed.
let raceRetries = 0;
while (racePending.length) {
  const name = racePending.shift();
  const result = await raceAttempt(name);
  raceHistory[name].push(result);
  if (result.code !== 0) {
    assert.match(result.output, raceRefusal, `${name} must refuse honestly on conflict, never exit silently: ${result.output.slice(0, 200)}`);
    raceRetries += 1;
    assert.ok(raceRetries <= 8, 'race retries must converge quickly');
    racePending.push(name);
  }
}
const raceFinal = readWorkspaceProfile(overridesRoot);
assert.deepEqual(Object.keys(raceFinal.hookOverrides ?? {}).sort(), [idAChanged, idB].sort(), 'both toggled overrides persist after the race');
assert.equal(raceFinal.hookOverrides[idAChanged], false);
assert.equal(raceFinal.hookOverrides[idB], false);
assert.equal(raceFinal.raceMarker, 'changed-by-parallel-writer', 'the parallel writer\'s change is preserved, not reverted');
assert.equal(raceFinal.toolCards, true, 'non-hook fields survive the race');
// No silent loss anywhere in the attempt history: every exit-0 attempt's
// effect is present in the final profile state.
for (const [raceName, attempts] of Object.entries(raceHistory)) {
  for (const result of attempts) {
    if (result.code !== 0) continue;
    if (raceName === 'writer') assert.equal(raceFinal.raceMarker, 'changed-by-parallel-writer', 'writer exited 0 so its change must persist');
    else assert.equal(raceFinal.hookOverrides?.[raceName === 'a' ? idAChanged : idB], false, `${raceName} exited 0 so its switch must persist`);
  }
}
// Untrusted and absent configurations are reported honestly.
const untrustedRoot = await fixtureDir('codexpro-hooks-untrusted-');
const untrustedMarker = path.join(untrustedRoot, 'untrusted-marker.txt');
await fs.writeFile(path.join(untrustedRoot, '.codexpro-hooks.json'), JSON.stringify({ version: 1, hooks: { before_tool: [{ command: process.execPath, args: ['-e', `require('fs').writeFileSync(${JSON.stringify(untrustedMarker)}, 'ran')`] }] } }));
cli = runCli(['hooks', 'project', 'list', '--root', untrustedRoot, '--json']);
assert.equal(cli.status, 0, cli.stderr || cli.stdout);
let parsed = JSON.parse(cli.stdout);
assert.equal(parsed.trusted, false, 'untrusted configuration is reported honestly');
assert.equal(parsed.hooks.length, 1);
assert.equal(parsed.fingerprintSha256, createHash('sha256').update(await fs.readFile(path.join(untrustedRoot, '.codexpro-hooks.json'))).digest('hex'));
const untrustedRun = await runHooks('before_tool', { root: untrustedRoot, trustDir: overridesTrustDir, input: { tool: 'write' } });
assert.equal(untrustedRun[0]?.status, 'skipped');
await assert.rejects(fs.access(untrustedMarker), { code: 'ENOENT' }, 'untrusted hooks never run');
const absentRoot = await fixtureDir('codexpro-hooks-absent-');
cli = runCli(['hooks', 'project', 'list', '--root', absentRoot, '--json']);
assert.equal(cli.status, 0, cli.stderr || cli.stdout);
parsed = JSON.parse(cli.stdout);
assert.equal(parsed.trusted, false);
assert.deepEqual(parsed.hooks, []);
assert.equal(parsed.fingerprintSha256, null);
assert.equal(parsed.configPath, path.join(absentRoot, '.codexpro-hooks.json'));
// Global built-in hook CLI.
cli = runCli(['hooks', 'global', 'list', '--json']);
assert.equal(cli.status, 0, cli.stderr || cli.stdout);
parsed = JSON.parse(cli.stdout);
assert.deepEqual(parsed, { hooks: [{ name: 'stagedCommitSafety', enabled: readGlobalHookSettings().stagedCommitSafety }] });
cli = runCli(['hooks', 'global', 'list']);
assert.equal(cli.status, 0, cli.stderr || cli.stdout);
assert.match(cli.stdout, /Staged-commit safety/);
assert.equal(readGlobalHookSettings().stagedCommitSafety, false);
cli = runCli(['hooks', 'global', 'set', '--staged-commit-safety', 'on']);
assert.equal(cli.status, 0, cli.stderr || cli.stdout);
assert.equal(readGlobalHookSettings().stagedCommitSafety, true);
parsed = JSON.parse(runCli(['hooks', 'global', 'list', '--json']).stdout);
assert.equal(parsed.hooks[0]?.enabled, true);
cli = runCli(['hooks', 'global', 'set', '--staged-commit-safety', 'off']);
assert.equal(cli.status, 0, cli.stderr || cli.stdout);
assert.equal(readGlobalHookSettings().stagedCommitSafety, false);
cli = runCli(['hooks', 'global', 'set', '--staged-commit-safety', 'maybe']);
assert.notEqual(cli.status, 0);
assert.match(cli.stderr + cli.stdout, /staged-commit-safety/);
assert.equal(readGlobalHookSettings().stagedCommitSafety, false, 'invalid values never flip the global hook');
assert.ok(!(await fs.readdir(path.dirname(overridesProfilePath))).some(name => name.endsWith('.lock') || name.endsWith('.tmp')), 'no settings lock or temp leftovers');
if (prevHookSmokeHome === undefined) delete process.env.CODEXPRO_HOME; else process.env.CODEXPRO_HOME = prevHookSmokeHome;
console.log('hooks smoke passed');
