import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import { PathGuard, WorkspaceManager, WorkspaceRegistry } from '../dist/guard.js';
import { applyWorkspacePolicy } from '../dist/policyOps.js';
import { listFiles } from '../dist/fsOps.js';
import { searchWorkspace, searchBackendInfo } from '../dist/searchOps.js';
import { inspectDependency } from '../dist/dependencyOps.js';
import { loadConfig } from '../dist/config.js';
import { createScratch, removeScratch, assertReceipt } from '../dist/scratchSafety.js';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const scratch = await createScratch();
const env = {...process.env, CODEXPRO_HOME:scratch.root, CODEXPRO_BASH_TRANSCRIPT:'', CODEXPRO_TOOL_CARDS:'1'};
const success = "printf 'fixture-success'";
const failure = "printf 'fixture-stdout'; printf 'fixture-stderr' >&2; exit 7";
async function test(defaultMode, testCases) {
  const args = ['dist/stdio.js','--root',scratch.root,'--allow-root',scratch.root,'--tool-mode','full','--bash','full','--write','workspace'];
  if(defaultMode) args.push('--bash-transcript',defaultMode);
  const client = new Client({name:'bash-transcript-smoke',version:'1'});
  try {
    await client.connect(new StdioClientTransport({command:process.execPath,args,env}));
    const config = (await client.callTool({name:'server_config',arguments:{}})).structuredContent;
    assert.equal(config.bashTranscript,defaultMode ?? 'auto');
    const bash = (await client.listTools()).tools.find(t=>t.name==='bash');
    assert.deepEqual(bash.inputSchema.properties.transcript.enum,['auto','compact','full']);
    // Terminal calls are data-first even when rich tool cards are enabled.
    assert.equal(config.toolCards,true);
    assert.equal(bash._meta?.ui?.resourceUri,undefined);
    assert.equal(bash._meta?.['openai/outputTemplate'],undefined);
    assert.equal(bash._meta?.['openai/toolInvocation/invoking'],undefined);
    assert.equal(bash._meta?.['openai/toolInvocation/invoked'],undefined);
    for (const [command, override, effective, code] of testCases) {
      const result = await client.callTool({name:'bash',arguments:{command,...(override?{transcript:override}:{})}});
      assert.notEqual(result.isError,true,JSON.stringify(result.structuredContent));
      const data = result.structuredContent;
      const text = result.content[0].text;
      assert.equal(data.exitCode,code);
      assert.equal(data.transcript_mode,override ?? defaultMode ?? 'auto');
      assert.equal(data.transcript_effective,effective);
      assert.match(data.stdout,/fixture-/);
      assert.equal(text.includes('## stdout'),effective==='full',text);
      if(effective==='full') {
        assert.ok(text.includes(data.stdout));
        if(code!==0) assert.ok(text.includes(data.stderr));
      } else assert.match(text,/structured tool result/);
    }
    if (!defaultMode) {
      if (process.platform === 'win32' && config.bashRuntime?.runtime === 'native-bash') {
        // Native-to-MSYS argv can silently discard the tail of a long script.
        // A syntactically valid truncated prefix can still exit successfully.
        const prefix = "printf 'fixture-prefix\\n'; #";
        const suffix = "\nprintf 'fixture-suffix\\n'";
        const commandOfLength = length => prefix + 'x'.repeat(length - prefix.length - suffix.length) + suffix;
        const boundary = await client.callTool({name:'bash',arguments:{command:commandOfLength(8000)}});
        assert.notEqual(boundary.isError,true);
        assert.equal(boundary.structuredContent.exitCode,0);
        assert.equal(boundary.structuredContent.stdout.replace(/\r\n/g,'\n'),'fixture-prefix\nfixture-suffix\n');
        for (const length of [8001, 9000, 32768, 100000]) {
          const result = await client.callTool({name:'bash',arguments:{command:commandOfLength(length)}});
          assert.notEqual(result.isError,true,JSON.stringify(result.content).slice(0,400));
          assert.equal(result.structuredContent.exitCode,0);
          assert.equal(result.structuredContent.commandTransport,'framed-stdin');
          assert.equal(result.structuredContent.stdout.replace(/\r\n/g,'\n'),'fixture-prefix\nfixture-suffix\n');
        }
        const managed = await client.callTool({name:'start_workspace_process',arguments:{command:commandOfLength(33000)}});
        assert.notEqual(managed.isError,true);
        assert.equal(managed.structuredContent.process.commandTransport,'framed-stdin');
        const processId = managed.structuredContent.process.id;
        const deadline = Date.now()+15000;
        let record;
        do {
          record=(await client.callTool({name:'workspace_process_status',arguments:{process_id:processId}})).structuredContent.process;
          if(record.state==='exited'||record.state==='failed')break;
          await new Promise(resolve=>setTimeout(resolve,75));
        } while(Date.now()<deadline);
        assert.equal(record.state,'exited');
        assert.equal(record.exitCode,0);
        const output=(await client.callTool({name:'read_workspace_process_output',arguments:{process_id:processId}})).structuredContent;
        assert.equal(output.stdout.replace(/\r\n/g,'\n'),'fixture-prefix\nfixture-suffix\n');
        const lateDenied = "printf marker > denied-prefix.txt; #" + 'x'.repeat(9000) + '\neval "$UNTRUSTED_FIXTURE"';
        for (const name of ['bash','start_workspace_process']) {
          const denied = await client.callTool({name,arguments:{command:lateDenied}});
          assert.equal(denied.isError,true);
          assert.match(denied.content[0].text,/dynamic shell evaluation/i);
          await assert.rejects(fs.stat(path.join(scratch.root,'denied-prefix.txt')), {code:'ENOENT'});
          const oversized = await client.callTool({name,arguments:{command:commandOfLength(100001)}});
          assert.equal(oversized.isError,true);
        }
      }
      const interrupted = await client.callTool({name:'bash',arguments:{command:"printf 'fixture-timeout'; sleep 5",timeout_ms:1000}});
      assert.notEqual(interrupted.isError,true);
      assert.equal(interrupted.structuredContent.terminationReason,'timeout');
      assert.equal(interrupted.structuredContent.transcript_effective,'full');
      assert.match(interrupted.content[0].text,/Termination: timeout/);
      const first = await client.callTool({name:'bash',arguments:{command:success,idempotency_key:'fixture-replay'}});
      const replay = await client.callTool({name:'bash',arguments:{command:success,idempotency_key:'fixture-replay',transcript:'full'}});
      assert.equal(replay.structuredContent.replayed,true);
      assert.equal(replay.structuredContent.operation.id,first.structuredContent.operation.id);
      assert.match(replay.content[0].text,/command not repeated/);
    }
    const invalid = await client.callTool({name:'bash',arguments:{command:success,transcript:'invalid'}});
    assert.equal(invalid.isError,true);
    const after = (await client.callTool({name:'server_config',arguments:{}})).structuredContent;
    assert.equal(after.bashTranscript,defaultMode ?? 'auto');
  } finally { await client.close(); }
}
try {
  // Discovery reports the launch grant set separately from session opens and
  // saved next-launch preferences. Never resolve a saved-only or ambiguous name.
  {
    const home=path.join(scratch.root,'workspace-discovery-home');
    const primary=path.join(scratch.root,'discovery-primary');
    const saved=path.join(scratch.root,'\u6570\u636e project;one');
    const launchOnly=path.join(scratch.root,'launch-only');
    const duplicateA=path.join(scratch.root,'group-a','duplicate');
    const duplicateB=path.join(scratch.root,'group-b','duplicate');
    const missing=path.join(scratch.root,'missing-active');
    const savedOnly=path.join(scratch.root,'saved-only');
    const roots=[primary,saved,launchOnly,duplicateA,duplicateB,missing];
    for(const dir of [...roots,savedOnly,path.join(home,'profiles')]) await fs.mkdir(dir,{recursive:true});
    const {profileIdForRoot}=await import('../dist/profileStore.js');
    const profileFile=path.join(home,'profiles',profileIdForRoot(primary)+'.json');
    await fs.writeFile(profileFile,JSON.stringify({version:1,root:await fs.realpath(primary),accessProfile:'full',allowedRoots:[saved,savedOnly]}));
    const client=new Client({name:'workspace-discovery-fixture',version:'1'});
    try {
      await client.connect(new StdioClientTransport({command:process.execPath,args:['dist/stdio.js','--root',primary,'--access-profile','full','--bash','off','--write','off','--tool-mode','full'],env:{...env,CODEXPRO_HOME:home,CODEXPRO_ALLOWED_ROOTS_JSON:JSON.stringify(roots),CODEXPRO_CODEGRAPH:'0',CODEXPRO_LSP:'0'}}));
      const call=(name,args={})=>client.callTool({name,arguments:args});
      const config=(await call('server_config')).structuredContent;
      assert.equal(config.allowedRoots.length,roots.length);
      await fs.rename(missing,path.join(scratch.root,'formerly-active'));
      const list=(await call('list_workspaces')).structuredContent;
      assert.equal(list.configured_roots?.length,roots.length,'missing configured root discovery');
      const entry=root=>list.configured_roots.find(item=>item.root===root);
      assert.equal(entry(primary).selected,true);
      assert.equal(entry(saved).opened,false);
      assert.equal(entry(saved).saved_project,true);
      assert.equal(entry(saved).availability,'accessible');
      assert.equal(entry(launchOnly).saved_project,false);
      assert.equal(entry(missing).availability,'missing');
      assert.ok(list.saved_next_launch.project_roots.includes(savedOnly));
      assert.ok(!list.configured_roots.some(item=>item.root===savedOnly));
      for(const wrapped of [false,true]){
        const invoke=args=>wrapped?call('codexpro',{action:'open_workspace',args}):call('open_workspace',args);
        const selected=await invoke({name:path.basename(saved),include_tree:false});
        assert.equal(Boolean(selected.isError),false,JSON.stringify(selected));
        assert.equal(selected.structuredContent.root,await fs.realpath(saved));
        for(const args of [{name:'duplicate'},{name:'saved-only'},{name:'missing-active'},{name:''},{name:'  '},{name:'unknown'},{name:'launch-only',root:saved},{name:'launch-only',path:saved},{root:'discovery-primary'}]){
          const invalid=await invoke({...args,include_tree:false});
          assert.equal(invalid.isError,true,JSON.stringify(args));
          assert.equal((await call('list_workspaces')).structuredContent.selected_workspace_id,selected.structuredContent.workspace_id);
        }
        if(process.platform==='win32'){
          assert.equal((await invoke({root:'C:discovery-primary',include_tree:false})).isError,true);
          assert.equal((await invoke({root:'\\discovery-primary',include_tree:false})).isError,true);
          const caseMatch=await invoke({name:path.basename(saved).toUpperCase(),include_tree:false});
          assert.equal(caseMatch.structuredContent.root,await fs.realpath(saved));
        }
        const exact=await invoke({root:duplicateA,include_tree:false});
        assert.equal(exact.structuredContent.root,await fs.realpath(duplicateA));
      }
      await fs.writeFile(profileFile,'{malformed');
      const unavailable=(await call('list_workspaces')).structuredContent;
      assert.equal(unavailable.saved_next_launch.status,'unavailable');
      assert.equal(unavailable.configured_roots.find(item=>item.root===saved).saved_project,null);
      assert.equal((await call('open_workspace',{name:'launch-only',include_tree:false})).structuredContent.root,await fs.realpath(launchOnly));
    } finally {await client.close();}
  }
  // A canonical path is not an object identity. Preserve IDs across sessions
  // while refusing a replacement object, including unopened configured grants.
  {
    const primary=path.join(scratch.root,'identity-primary');
    const replaced=path.join(scratch.root,'identity-replaced');
    const unopened=path.join(scratch.root,'identity-unopened');
    const other=path.join(scratch.root,'identity-other');
    const roots=[primary,replaced,unopened,other];
    for(const root of roots) await fs.mkdir(root);
    const full={...loadConfig(['--root',primary,'--access-profile','full','--bash','off','--write','off']),allowedRoots:roots};
    const shared=new WorkspaceRegistry();
    const first=new WorkspaceManager(full,shared);
    const opened=first.openWorkspace(replaced);
    await fs.writeFile(path.join(replaced,'ordinary.txt'),'original object');
    assert.equal(first.getWorkspace(opened.id).id,opened.id,'ordinary edits must preserve identity');
    assert.equal(new WorkspaceManager(full,shared).getWorkspace(opened.id).id,opened.id,'unchanged object must work in another session');
    await fs.rename(replaced,path.join(scratch.root,'identity-original'));
    await fs.mkdir(replaced);
    await fs.writeFile(path.join(replaced,'ordinary.txt'),'different object');
    for(const manager of [first,new WorkspaceManager(full,shared)]) {
      assert.throws(()=>manager.getWorkspace(opened.id),/workspace root identity/i);
      assert.throws(()=>manager.openWorkspace(replaced),/workspace root identity/i);
      assert.throws(()=>manager.openWorkspaceByName(path.basename(replaced)),/identity/i);
      assert.equal(manager.listConfiguredRoots().find(item=>item.root===replaced).availability,'identity_changed');
    }
    assert.throws(()=>first.getWorkspace(),/workspace root identity/i);
    assert.throws(()=>new PathGuard(full).resolve(opened,'ordinary.txt'),/workspace root identity/i);
    await fs.rename(unopened,path.join(scratch.root,'identity-unopened-original'));
    await fs.mkdir(unopened);
    assert.throws(()=>first.openWorkspace(unopened),/workspace root identity/i);
    assert.equal(first.openWorkspace(other).root,await fs.realpath(other));
    assert.equal(first.selectDefaultWorkspace().root,await fs.realpath(primary));
  }
  // Exercise actual asynchronous orientation through the stdio MCP path.
  // The preload only gates/throws in owned synthetic repoTree directories.
  {
    const base=path.join(scratch.root,'orientation-fixture');
    const home=path.join(base,'home');
    const primary=path.join(base,'primary');
    const failed=path.join(base,'failed');
    const denied=path.join(base,'denied');
    const next=path.join(base,'next');
    const direct=path.join(base,'slow-direct');
    const wrappedRoot=path.join(base,'slow-wrapped');
    const roots=[primary,failed,denied,next,direct,wrappedRoot];
    for(const root of roots){
      await fs.mkdir(root,{recursive:true});
      await fs.writeFile(path.join(root,'marker.txt'),path.basename(root));
    }
    await fs.mkdir(path.join(failed,'failed-child'));
    for(const root of [direct,wrappedRoot]) await fs.mkdir(path.join(root,'slow-child'));
    await fs.writeFile(path.join(denied,'.codexpro-policy.json'),JSON.stringify({version:2,toolRules:[{action:'open_workspace',resource:'*',effect:'deny'}]}));
    await fs.writeFile(path.join(next,'.codexpro-policy.json'),JSON.stringify({version:2,toolRules:[{action:'open_current_workspace',resource:'*',effect:'deny'}]}));
    const hook="const fs=require('node:fs');let data='';process.stdin.on('data',c=>data+=c);process.stdin.on('end',()=>{if(JSON.parse(data).tool==='open_current_workspace')fs.writeFileSync('default-hook.txt','target')})";
    await fs.writeFile(path.join(primary,'.codexpro-hooks.json'),JSON.stringify({version:1,hooks:{before_tool:[{command:process.execPath,args:['-e',hook],timeoutMs:5000}]}}));
    const trustDir=path.join(home,'trust');
    const {trustProjectHooks}=await import('../dist/projectTrust.js');
    await trustProjectHooks(primary,trustDir);
    const preload=path.join(base,'orientation-preload.mjs');
    await fs.writeFile(preload,[
      "import fs from 'node:fs/promises';",
      "import path from 'node:path';",
      "const original=fs.readdir.bind(fs);",
      "const base="+JSON.stringify(base)+";",
      "fs.readdir=async (directory,...args)=>{",
      " const dir=String(directory);",
      " if(path.relative(path.join(base,'failed','failed-child'),dir)==='')throw Object.assign(new Error('synthetic orientation failure'),{code:'EACCES'});",
      " if(['slow-direct','slow-wrapped'].some(name=>path.relative(path.join(base,name,'slow-child'),dir)==='')){",
      "  const parent=path.dirname(dir);await fs.writeFile(path.join(parent,'entered.txt'),'entered');",
      "  const end=Date.now()+6000;while(Date.now()<end){try{await fs.access(path.join(parent,'release.txt'));return original(directory,...args)}catch(e){if(e.code!=='ENOENT')throw e}await new Promise(r=>setTimeout(r,25))}",
      "  throw new Error('orientation fixture gate timed out');",
      " }return original(directory,...args);",
      "};"
    ].join('\n'));
    for(const wrapped of [false,true]){
      const client=new Client({name:'orientation-selection-fixture',version:'1'});
      try{
        await client.connect(new StdioClientTransport({command:process.execPath,args:['--import',pathToFileURL(preload).href,'dist/stdio.js','--root',primary,'--access-profile','full','--bash','off','--write','off','--tool-mode','full'],env:{...env,CODEXPRO_HOME:home,CODEXPRO_TRUST_DIR:trustDir,CODEXPRO_ALLOWED_ROOTS_JSON:JSON.stringify(roots),CODEXPRO_CODEGRAPH:'0',CODEXPRO_LSP:'0'}}));
        const call=(name,args={})=>client.callTool({name,arguments:args});
        const invoke=(name,args={})=>wrapped?call('codexpro',{action:name,args}):call(name,args);
        const initial=await invoke('open_workspace',{root:primary,include_tree:false});
        assert.equal(Boolean(initial.isError),false);
        const failedResult=await invoke('open_workspace',{root:failed,include_tree:true});
        const afterFailed=(await call('list_workspaces')).structuredContent.selected_workspace_id;
        await invoke('open_workspace',{root:primary,include_tree:false});
        const slow=wrapped?wrappedRoot:direct;
        const pending=invoke('open_workspace',{root:slow,include_tree:true});
        let beforeSwitch,newer,older;
        try{
          const deadline=Date.now()+3500;
          while(Date.now()<deadline){try{await fs.access(path.join(slow,'entered.txt'));break}catch(e){if(e.code!=='ENOENT')throw e}await new Promise(r=>setTimeout(r,25))}
          await fs.access(path.join(slow,'entered.txt'));
          beforeSwitch=await call('read',{path:'marker.txt'});
          newer=await invoke('open_workspace',{root:next,include_tree:false});
        }finally{
          await fs.writeFile(path.join(slow,'release.txt'),'release');
          older=await pending;
        }
        const afterRace=(await call('list_workspaces')).structuredContent.selected_workspace_id;
        const rejected=await invoke('open_workspace',{root:denied,include_tree:false});
        const afterDenied=(await call('list_workspaces')).structuredContent.selected_workspace_id;
        await invoke('open_workspace',{root:next,include_tree:false});
        const defaultResult=await invoke('open_current_workspace',{include_tree:false});
        assert.equal(failedResult.isError,true);
        assert.equal(afterFailed,initial.structuredContent.workspace_id,'failed orientation changed selection');
        assert.equal(beforeSwitch.structuredContent.workspace_id,initial.structuredContent.workspace_id,'pending orientation changed selection');
        assert.match(beforeSwitch.structuredContent.text.trim(),/\bprimary$/,'pending orientation read the wrong marker');
        assert.equal(Boolean(newer.isError),false);
        assert.equal(Boolean(older.isError),false);
        assert.equal(older.structuredContent.root,await fs.realpath(slow));
        assert.equal(older.structuredContent.selection_applied,false);
        assert.equal(older.structuredContent.selected_workspace_id,newer.structuredContent.workspace_id);
        assert.equal(afterRace,newer.structuredContent.workspace_id);
        assert.equal(rejected.isError,true,'target open policy not enforced');
        assert.equal(afterDenied,newer.structuredContent.workspace_id);
        assert.equal(Boolean(defaultResult.isError),false,'previous selected policy incorrectly blocked launch-root orientation');
        assert.equal(defaultResult.structuredContent.root,await fs.realpath(primary));
        assert.equal(await fs.readFile(path.join(primary,'default-hook.txt'),'utf8'),'target');
      }finally{await client.close();}
    }
  }
  // Durable recovery must not treat an identical path or file hash as object identity.
  {
    const {JobStore}=await import('../dist/jobs/store.js');
    const {validateJobRecord}=await import('../dist/jobs/types.js');
    const {launchStructuredJob,resumeJob}=await import('../dist/jobs/runner.js');
    const {BatchStore}=await import('../dist/batches/store.js');
    const {captureTaskIdentity,assessTaskFreshness,taskPolicyFingerprint}=await import('../dist/taskStateOps.js');
    const root=path.join(scratch.root,'durable-identity-project');
    const state=path.join(scratch.root,'durable-identity-state');
    await fs.mkdir(root);
    await fs.writeFile(path.join(root,'marker.txt'),'identical bytes');
    const config=loadConfig(['--root',root,'--access-profile','full','--bash','off','--write','off']);
    const workspace=new WorkspaceManager(config).defaultWorkspace();
    const guard=new PathGuard(config);
    const jobs=new JobStore({baseDir:path.join(state,'jobs')});
    const batches=new BatchStore(path.join(state,'batches'));
    const job=await jobs.create({workspace,kind:'verification'});
    for(const root of [undefined,null,'','   ',42,{},'relative','../relative','C:relative',...(process.platform==='win32'?['\\relative','\\\\server']:[])]){
      assert.throws(()=>validateJobRecord({...job,workspaceRoot:root}),/workspace root/i,JSON.stringify(root));
    }
    assert.equal(validateJobRecord(job).workspaceRoot,workspace.root);
    assert.match(job.workspaceRootIdentity,/^[a-f0-9]{64}$/);
    const batch=await batches.create({workspace,kind:'gather_context',requestFingerprint:'a'.repeat(64),sourceFingerprint:'b'.repeat(64)});
    const identity=await captureTaskIdentity(config,guard,workspace,['marker.txt']);
    const snapshot={identity};
    const same=new WorkspaceManager(config).defaultWorkspace();
    assert.equal((await batches.validateContinuation(batch.id,same,batch.requestFingerprint,batch.sourceFingerprint)).id,batch.id);
    await jobs.update(job.id,r=>({...r,state:'paused',policyFingerprint:taskPolicyFingerprint(config)}));
    await fs.rename(root,path.join(scratch.root,'durable-identity-original'));
    await fs.mkdir(root);
    await fs.writeFile(path.join(root,'marker.txt'),'identical bytes');
    const replacement=new WorkspaceManager(config).defaultWorkspace();
    assert.equal(replacement.id,workspace.id,'preserve durable lookup keys');
    assert.equal((await jobs.requireForWorkspace(job.id,replacement)).id,job.id,'historical inspection remains available');
    let spawned=0;
    const deps={spawnWorker(){spawned++;throw new Error('unexpected worker launch')}};
    await assert.rejects(()=>resumeJob(config,jobs,replacement,job.id,deps),/workspace root identity/i);
    assert.equal(spawned,0);
    assert.equal((await jobs.require(job.id)).state,'paused');
    await assert.rejects(()=>batches.validateContinuation(batch.id,replacement,batch.requestFingerprint,batch.sourceFingerprint),/workspace root identity/i);
    assert.equal(await assessTaskFreshness(snapshot,config,new PathGuard(config),replacement),'stale');
    const legacy={...snapshot,identity:{...identity,workspaceRootIdentity:undefined}};
    assert.equal(await assessTaskFreshness(legacy,config,new PathGuard(config),replacement),'unknown');
    const legacyJob={...job,workspaceRootIdentity:undefined};
    await jobs.save(legacyJob);
    assert.equal((await jobs.require(job.id)).workspaceRootIdentity,undefined);
    await assert.rejects(()=>launchStructuredJob(config,jobs,replacement,job.id,deps),/workspace root identity/i);
    assert.equal(spawned,0);
  }
  // State record filenames and embedded IDs must agree before recovery or retention.
  {
    const {JobStore}=await import('../dist/jobs/store.js');
    const {GoalStore}=await import('../dist/goals/store.js');
    const {proposeGoal}=await import('../dist/goals/runner.js');
    const {BatchStore}=await import('../dist/batches/store.js');
    const {CheckpointStore}=await import('../dist/checkpoints/store.js');
    const {OperationStore}=await import('../dist/operations/store.js');
    const root=path.join(scratch.root,'record-key-project');
    const state=path.join(scratch.root,'record-key-state');
    await fs.mkdir(root);
    const workspace=new WorkspaceManager(loadConfig(['--root',root,'--bash','off','--write','off'])).defaultWorkspace();
    const jobs=new JobStore({baseDir:path.join(state,'jobs')});
    const job=await jobs.create({workspace,kind:'verification'});
    const goals=new GoalStore({baseDir:path.join(state,'goals')});
    const goal=await proposeGoal(goals,{workspace,title:'Fixture',tasks:[{id:'a',title:'Fixture',kind:'command',command:'echo fixture'}]});
    const batches=new BatchStore(path.join(state,'batches'));
    const batch=await batches.create({workspace,kind:'gather_context',requestFingerprint:'a'.repeat(64),sourceFingerprint:'b'.repeat(64)});
    const cp=new CheckpointStore({baseDir:path.join(state,'checkpoints')});
    const ops=new OperationStore({baseDir:path.join(state,'operations')});
    const now=new Date().toISOString();
    const checkpoint=await cp.save({schemaVersion:1,id:'chk_fixture',workspaceId:workspace.id,createdAt:now,state:'captured',entries:[]});
    const op=await ops.save({schemaVersion:1,id:'op_fixture',workspaceId:workspace.id,kind:'write',state:'completed',startedAt:now,updatedAt:now});
    const fixtures=[
      [path.join(jobs.baseDir,'records',job.id+'.json'),job,()=>jobs.require(job.id),()=>jobs.list(workspace.id),256*1024],
      [path.join(goals.baseDir,'records',goal.id+'.json'),goal,()=>goals.require(goal.id),()=>goals.list(workspace.id),256*1024],
      [path.join(state,'batches',batch.id,'record.json'),batch,()=>batches.require(batch.id),()=>batches.list(workspace.id),16*1024],
      [path.join(cp.baseDir,'records',workspace.id,checkpoint.id+'.json'),checkpoint,()=>cp.get(workspace.id,checkpoint.id),null,128000],
      [path.join(ops.baseDir,workspace.id,op.id+'.json'),op,()=>ops.get(workspace.id,op.id),()=>ops.list(workspace.id),16384]
    ];
    for(const [file,record,read,list,max] of fixtures){
      assert.equal((await read()).id,record.id);
      await fs.writeFile(file,JSON.stringify({...record,id:record.id+'-other'}));
      await assert.rejects(read,/storage key/i);
      if(list) assert.equal((await list()).length,0);
      await fs.writeFile(file,JSON.stringify({...record,schemaVersion:2}));
      await assert.rejects(read,/storage key/i);
      await fs.writeFile(file,JSON.stringify({...record,padding:'x'.repeat(max)}));
      await assert.rejects(read,/oversized/i);
      await fs.writeFile(file,Buffer.concat([Buffer.from(JSON.stringify(record).slice(0,-1)+',"padding":"'),Buffer.from([0xff]),Buffer.from('"}')]));
      await assert.rejects(read,/UTF-8|encoded data/i);
      await fs.writeFile(file,JSON.stringify(record));
      assert.equal((await read()).id,record.id);
    }
    const opFile=fixtures[4][0],cpFile=fixtures[3][0];
    await fs.writeFile(opFile,JSON.stringify({...op,workspaceId:'ws_other'}));
    await assert.rejects(()=>ops.get(workspace.id,op.id),/storage key/i);
    await fs.writeFile(cpFile,JSON.stringify({...checkpoint,workspaceId:'ws_other'}));
    await assert.rejects(()=>cp.get(workspace.id,checkpoint.id),/storage key/i);
    await assert.rejects(()=>ops.list('..'),/Invalid workspace id/i);
    await assert.rejects(()=>cp.get('..',checkpoint.id),/Invalid workspace id/i);
    assert.throws(()=>cp.blobPath('..'),/Invalid blob hash/i);
    await assert.rejects(()=>jobs.update(job.id,r=>({...r,id:r.id+'-other'})),/storage key/i);
    await assert.rejects(()=>goals.update(goal.id,r=>({...r,id:r.id+'-other'})),/storage key/i);
    await assert.rejects(()=>batches.update(batch.id,r=>({...r,id:r.id+'-other'})),/storage key/i);
    // Whitespace filenames must not alias a valid job during listing/pruning.
    await fs.writeFile(path.join(jobs.baseDir,'records',job.id+' .json'),JSON.stringify(job));
    await assert.rejects(()=>jobs.require(job.id+' '),/Invalid job id/i);
    assert.equal((await jobs.list(workspace.id)).length,1);
    await jobs.savePayload(job.id,{marker:'fixture'});
    assert.equal((await jobs.readPayload(job.id)).marker,'fixture');
    await fs.writeFile(path.join(jobs.baseDir,'payload',job.id+'.json'),' '.repeat(128*1024+1));
    await assert.rejects(()=>jobs.readPayload(job.id),/oversized/i);
    await batches.savePrivate(batch.id,{marker:'fixture'});
    assert.equal((await batches.readPrivate(batch.id)).marker,'fixture');
    await fs.writeFile(path.join(state,'batches',batch.id,'state.json'),' '.repeat(4*1024*1024+2));
    await assert.rejects(()=>batches.readPrivate(batch.id),/oversized/i);
  }
  // Durable receipt/checkpoint evidence survives manager recreation, not root replacement.
  {
    const {OperationStore}=await import('../dist/operations/store.js');
    const {OperationManager}=await import('../dist/operations/manager.js');
    const {CheckpointStore}=await import('../dist/checkpoints/store.js');
    const {createMutationCheckpoint,finalizeMutationCheckpoint,restoreCheckpoint}=await import('../dist/checkpoints/ops.js');
    const root=path.join(scratch.root,'durable-mutation-project');
    const state=path.join(scratch.root,'durable-mutation-state');
    await fs.mkdir(root);
    await fs.writeFile(path.join(root,'marker.txt'),'before');
    const config=loadConfig(['--root',root,'--access-profile','full','--bash','off','--write','workspace']);
    const workspace=new WorkspaceManager(config).defaultWorkspace();
    const guard=new PathGuard(config);
    const store=new CheckpointStore({baseDir:path.join(state,'checkpoints'),maxCheckpoints:32,maxBytes:100000});
    const operations=new OperationStore({baseDir:path.join(state,'operations'),maxReceipts:32});
    const manager=new OperationManager(operations,workspace);
    const ctx={config,guard,workspace,store};
    const checkpoint=await createMutationCheckpoint({...ctx,paths:['marker.txt']});
    const request={kind:'write',idempotencyKey:'owned-retry',intent:{path:'marker.txt',content:'after'}};
    let runs=0;
    const first=await manager.execute(request,async()=>{runs++;await fs.writeFile(path.join(root,'marker.txt'),'after');});
    await finalizeMutationCheckpoint({...ctx,checkpointId:checkpoint.id});
    const same=new WorkspaceManager(config).defaultWorkspace();
    const resumed=new OperationManager(operations,same);
    assert.equal((await resumed.execute(request,async()=>{runs++;})).receipt.id,first.receipt.id);
    assert.equal(runs,1);
    const good=await createMutationCheckpoint({...ctx,paths:['marker.txt']});
    await fs.writeFile(path.join(root,'marker.txt'),'third');
    await finalizeMutationCheckpoint({...ctx,checkpointId:good.id});
    await restoreCheckpoint({...ctx,workspace:same,operationManager:resumed,checkpointId:good.id});
    assert.equal(await fs.readFile(path.join(root,'marker.txt'),'utf8'),'after');
    const unfinished=await createMutationCheckpoint({...ctx,paths:['marker.txt']});
    await fs.rename(root,path.join(scratch.root,'durable-mutation-original'));
    await assert.rejects(()=>finalizeMutationCheckpoint({...ctx,checkpointId:unfinished.id}),/workspace root identity/i);
    await assert.rejects(fs.stat(root),{code:'ENOENT'});
    await fs.mkdir(root);
    await fs.writeFile(path.join(root,'marker.txt'),'after');
    const replacement=new WorkspaceManager(config).defaultWorkspace();
    const newManager=new OperationManager(operations,replacement);
    assert.equal(replacement.id,workspace.id);
    assert.equal((await newManager.status(first.receipt.id)).id,first.receipt.id);
    await assert.rejects(()=>newManager.execute(request,async()=>{runs++;}),/workspace root identity/i);
    assert.equal(runs,1);
    await assert.rejects(()=>restoreCheckpoint({...ctx,workspace:replacement,operationManager:newManager,checkpointId:checkpoint.id}),/workspace root identity/i);
    assert.equal(await fs.readFile(path.join(root,'marker.txt'),'utf8'),'after');
    await operations.save({...first.receipt,workspaceRootIdentity:undefined});
    await assert.rejects(()=>newManager.execute(request,async()=>{runs++;}),/workspace root identity/i);
    await store.save({...checkpoint,state:'finalized',workspaceRootIdentity:undefined});
    await assert.rejects(()=>restoreCheckpoint({...ctx,workspace:replacement,operationManager:newManager,checkpointId:checkpoint.id}),/workspace root identity/i);
    assert.equal(runs,1);
  }
  // Git must not prune the selected directory when deleting its final file.
  {
    const repo=path.join(scratch.root,'nested-patch-repo');
    const nested=path.join(repo,'nested');
    await fs.mkdir(nested,{recursive:true});
    const init=spawnSync('git',['init'],{cwd:repo,encoding:'utf8'});
    assert.equal(init.status,0,init.stderr);
    await fs.writeFile(path.join(nested,'sole.txt'),'sole\n');
    const before=await fs.stat(nested,{bigint:true});
    const client=new Client({name:'nested-patch-fixture',version:'1'});
    try {
      await client.connect(new StdioClientTransport({command:process.execPath,args:['dist/stdio.js','--root',nested,'--access-profile','full','--bash','off','--write','workspace','--tool-mode','full'],env:{...env,CODEXPRO_ALLOWED_ROOTS_JSON:JSON.stringify([nested]),CODEXPRO_CHECKPOINT_DIR:path.join(scratch.root,'nested-checkpoints'),CODEXPRO_OPERATION_DIR:path.join(scratch.root,'nested-operations')}}));
      const patch=['diff --git a/sole.txt b/sole.txt','deleted file mode 100644','--- a/sole.txt','+++ /dev/null','@@ -1 +0,0 @@','-sole',''].join('\n');
      const call=await client.callTool({name:'apply_patch',arguments:{patch}});
      assert.notEqual(call.isError,true,JSON.stringify(call));
      assert.match(call.structuredContent.checkpoint_id,/^chk_/);
      const after=await fs.stat(nested,{bigint:true});
      assert.deepEqual([after.dev,after.ino,after.birthtimeNs],[before.dev,before.ino,before.birthtimeNs]);
      await assert.rejects(fs.stat(path.join(nested,'sole.txt')),{code:'ENOENT'});
      const restored=await client.callTool({name:'restore_checkpoint',arguments:{checkpoint_id:call.structuredContent.checkpoint_id}});
      assert.notEqual(restored.isError,true,JSON.stringify(restored));
      assert.equal(await fs.readFile(path.join(nested,'sole.txt'),'utf8'),'sole\n');
    } finally {await client.close();}
  }
  // Explicit mode typos and missing values must not silently select a different authority.
  const rootArgs = ['--root', scratch.root];
  for (const [flag, allowed] of [['bash', ['off','safe','full']], ['write', ['off','handoff','workspace']], ['tool-mode', ['minimal','standard','full']]]) {
    for (const invalid of [[`--${flag}`, 'typo'], [`--${flag}`], [`--${flag}=`]]) {
      assert.throws(() => loadConfig([...rootArgs, ...invalid]), new RegExp(flag, 'i'));
    }
    for (const valid of allowed) {
      const key = flag === 'tool-mode' ? 'toolMode' : `${flag}Mode`;
      assert.equal(loadConfig([...rootArgs, `--${flag}`, valid])[key], valid);
    }
  }
  const modeEnv = ['CODEXPRO_BASH_MODE','CODEXPRO_WRITE_MODE','CODEXPRO_TOOL_MODE','CODEXPRO_MAX_OUTPUT_BYTES','CODEXPRO_MAX_BASH_OBSERVED_OUTPUT_BYTES','CODEXPRO_ACCESS_PROFILE','CODEXPRO_ALLOWED_ROOTS_JSON','CODEXPRO_ALLOWED_ROOTS','CODEBASE_BRIDGE_ALLOWED_ROOTS','CODEXPRO_ALLOW_HOME'];
  const prior = Object.fromEntries(modeEnv.map(key => [key, process.env[key]]));
  try {
    for (const key of modeEnv) delete process.env[key];
    assert.equal(loadConfig(rootArgs).bashMode,'safe');
    assert.equal(loadConfig(rootArgs).accessProfile,'safe');
    const {isFullyQualifiedNativePath,isUnambiguousDirectoryInput}=await import('./native-path.mjs');
    for(const valid of ['C:\\','D:/project with spaces','\\\\server\\share','\\\\server\\share\\project','//server/share/path']){
      assert.equal(isFullyQualifiedNativePath(valid,'win32'),true,valid);
    }
    for(const invalid of ['',' ',null,42,'C:relative','\\relative','/relative','\\\\server','\\\\?\\C:\\project','\\\\.\\C:\\project','\\\\server\\bad?share','C:\\bad.\\project','C:\\CON.txt','C:\\file:stream']){
      assert.equal(isFullyQualifiedNativePath(invalid,'win32'),false,JSON.stringify(invalid));
    }
    for(const invalid of ['C:relative','\\relative','/relative','\\\\server','\\\\?\\C:\\project','CON.txt','file:stream']){
      assert.equal(isUnambiguousDirectoryInput(invalid,'win32'),false,invalid);
    }
    assert.equal(isUnambiguousDirectoryInput('../project','win32'),true);
    assert.equal(isFullyQualifiedNativePath('/project; literal','linux'),true);
    assert.equal(isFullyQualifiedNativePath('relative','linux'),false);
    if(process.platform==='win32'){
      const rootRelative=scratch.root.slice(2);
      const driveRelative=scratch.root.slice(0,2)+scratch.root.slice(3);
      for(const invalid of [rootRelative,driveRelative]){
        assert.throws(()=>loadConfig([...rootArgs,'--allow-root',invalid]),/unambiguous native path/i);
        assert.throws(()=>loadConfig(['--root',invalid]),/unambiguous native path/i);
        process.env.CODEXPRO_ALLOWED_ROOTS_JSON=JSON.stringify([invalid]);
        assert.throws(()=>loadConfig(rootArgs),/CODEXPRO_ALLOWED_ROOTS_JSON/);
        delete process.env.CODEXPRO_ALLOWED_ROOTS_JSON;
      }
    }
    const priorRoot=process.env.CODEXPRO_ROOT;
    try{process.env.CODEXPRO_ROOT='';assert.throws(()=>loadConfig([]),/explicit path/i);}
    finally{if(priorRoot===undefined)delete process.env.CODEXPRO_ROOT;else process.env.CODEXPRO_ROOT=priorRoot;}
    const staleRoot=path.join(scratch.root,'stale-root');await fs.mkdir(staleRoot);
    process.env.CODEXPRO_ALLOWED_ROOTS_JSON=JSON.stringify([scratch.root]);
    process.env.CODEXPRO_ALLOWED_ROOTS=staleRoot;
    process.env.CODEBASE_BRIDGE_ALLOWED_ROOTS=staleRoot;
    process.env.CODEXPRO_ALLOW_HOME='1';
    assert.deepEqual(loadConfig([...rootArgs,'--access-profile','full']).allowedRoots,[scratch.root]);
    delete process.env.CODEXPRO_ALLOWED_ROOTS_JSON;
    process.env.CODEXPRO_ALLOW_HOME='0';
    assert.deepEqual(loadConfig(rootArgs).allowedRoots,[scratch.root,await fs.realpath(staleRoot)]);
    delete process.env.CODEXPRO_ALLOWED_ROOTS;
    delete process.env.CODEBASE_BRIDGE_ALLOWED_ROOTS;
    delete process.env.CODEXPRO_ALLOW_HOME;
    assert.equal(loadConfig([...rootArgs,'--bash','full']).accessProfile,'legacy-full');
    const selected = loadConfig([...rootArgs,'--access-profile','full','--bash','off','--write','off','--tool-mode','minimal']);
    assert.equal(selected.accessProfile,'full');
    assert.equal(selected.bashMode,'off');
    assert.equal(selected.writeMode,'off');
    assert.equal(selected.toolMode,'minimal');
    assert.equal(loadConfig([...rootArgs,'--access-profile','full']).bashMode,'full');
    assert.throws(() => loadConfig([...rootArgs,'--access-profile','safe','--bash','full']), /access.profile|safe/i);
    for (const invalid of [['--access-profile'],['--access-profile='],['--access-profile','typo']]) {
      assert.throws(() => loadConfig([...rootArgs,...invalid]), /access.profile|unrestricted/i);
    }
    assert.throws(()=>loadConfig(['--access-profile','unrestricted']),/explicit.*root/i);
    assert.throws(()=>loadConfig([...rootArgs,'--access-profile','unrestricted','--allow-root=']),/allow-root/i);
    assert.throws(()=>loadConfig(['--root=','--access-profile','full']),/root.*explicit directory/i);
    assert.throws(()=>loadConfig(['--root','--access-profile','full']),/root.*explicit directory/i);
    assert.throws(()=>loadConfig([...rootArgs,'--access-profile','unrestricted','--allow-home=false']),/allow-home/i);
    const unrestricted=loadConfig([...rootArgs,'--access-profile','unrestricted','--bash','off','--write','off','--tool-mode','minimal']);
    assert.equal(unrestricted.accessProfile,'unrestricted');
    assert.equal(unrestricted.bashMode,'off');
    assert.equal(unrestricted.writeMode,'off');
    assert.equal(unrestricted.toolMode,'minimal');
    assert.equal(unrestricted.requireHttpToken,true);
    process.env.CODEXPRO_ACCESS_PROFILE = 'unrestricted';
    try { assert.equal(loadConfig(rootArgs).accessProfile,'safe','environment must not opt into a broader profile'); }
    finally { delete process.env.CODEXPRO_ACCESS_PROFILE; }
    for (const key of modeEnv.slice(0,3)) {
      process.env[key] = 'typo';
      assert.throws(() => loadConfig(rootArgs), new RegExp(key, 'i'));
      delete process.env[key];
    }
    process.env.CODEXPRO_MAX_OUTPUT_BYTES = '120000';
    process.env.CODEXPRO_MAX_BASH_OBSERVED_OUTPUT_BYTES = '64000';
    assert.throws(() => loadConfig(rootArgs), /CODEXPRO_MAX_BASH_OBSERVED_OUTPUT_BYTES/);
    process.env.CODEXPRO_MAX_BASH_OBSERVED_OUTPUT_BYTES = '120001';
    assert.equal(loadConfig(rootArgs).maxBashObservedOutputBytes,120001);
  } finally {
    for (const key of modeEnv) { if (prior[key] === undefined) delete process.env[key]; else process.env[key] = prior[key]; }
  }
  const project = path.join(scratch.root, 'profile-project');
  const secondProject = path.join(scratch.root,'second-profile-project');
  await fs.mkdir(secondProject);
  await fs.writeFile(path.join(secondProject,'second.txt'),'fixture-second-root');
  const ordinary = 'node_modules/demo/index.js';
  await fs.mkdir(path.join(project, 'node_modules', 'demo'), { recursive: true });
  await fs.mkdir(path.join(project, 'dist'));
  await fs.mkdir(path.join(project, '.codexpro'));
  await fs.writeFile(path.join(project, ordinary), 'fixture-generated-needle\n');
  await fs.writeFile(path.join(project, 'node_modules/demo/.env'), 'fixture-protected-needle\n');
  await fs.writeFile(path.join(project, '.codexpro/state.json'), '{}');
  await fs.writeFile(path.join(project, 'dist/bundle.js'), 'fixture-generated-needle\n');
  await fs.mkdir(path.join(project, 'dist/private-state'));
  await fs.writeFile(path.join(project, 'dist/private-state/receipt.json'), '{}');
  await fs.writeFile(path.join(project, 'source.js'), 'fixture-source-needle\n');
  await fs.writeFile(path.join(scratch.root, 'outside-profile.txt'), 'outside fixture');
  const isolatedEnv = {...env, CODEXPRO_ALLOWED_ROOTS:project, CODEBASE_BRIDGE_ALLOWED_ROOTS:'', CODEXPRO_ALLOW_HOME:'0', CODEXPRO_CONNECTION_TEST:'0', CODEXPRO_CODEGRAPH:'0', CODEXPRO_LSP:'0', CODEXPRO_OPERATION_DIR:path.join(scratch.root,'profile-ops'), CODEXPRO_CHECKPOINT_DIR:path.join(scratch.root,'profile-checkpoints'), CODEXPRO_ACTIVITY_DIR:path.join(project,'dist/private-state')};
  const profileArgs = ['--root',project,'--allow-root',project,'--allow-root',secondProject,'--tool-mode','full','--write','off'];
  for (const [mode,flags] of [['safe',['--bash','safe']],['legacy-full',['--bash','full']],['full',['--access-profile','full','--bash','off']]]) {
    const client = new Client({name:'access-profile-fixture',version:'1'});
    try {
      await client.connect(new StdioClientTransport({command:process.execPath,args:['dist/stdio.js',...profileArgs,...flags],env:isolatedEnv}));
      const call = (name,args={}) => client.callTool({name,arguments:args});
      const info = (await call('server_config')).structuredContent;
      assert.equal(info.accessProfile,mode);
      assert.equal(info.writeMode,'off');
      const read = await call('read',{path:ordinary});
      assert.equal(Boolean(read.isError),mode!=='full',JSON.stringify(read.structuredContent));
      if (mode==='full') {
        assert.match(read.structuredContent.text,/fixture-generated-needle/);
        const names = (await client.listTools()).tools.map(t=>t.name);
        assert.ok(!names.includes('bash') && !names.includes('write') && !names.includes('edit'));
        const broad = await call('tree',{include_hidden:true});
        assert.ok(!broad.structuredContent.text.includes('node_modules'));
        const targeted = await call('tree',{path:'node_modules',include_hidden:true});
        assert.match(targeted.structuredContent.text,/index\.js/);
        assert.ok(!targeted.structuredContent.text.includes('.env'));
        const search = await call('search',{query:'fixture-generated-needle',path:'node_modules',include_hidden:true});
        assert.equal(search.structuredContent.matches.length,1,JSON.stringify(search.structuredContent));
        assert.equal(search.structuredContent.matches[0].path,ordinary);
        const defaultSearch = await call('search',{query:'fixture-generated-needle'});
        assert.equal(defaultSearch.structuredContent.matches.length,0);
      }
      for (const blocked of ['node_modules/demo/.env','../outside-profile.txt',path.join(scratch.root,'outside-profile.txt')]) {
        assert.equal((await call('read',{path:blocked})).isError,true,blocked);
      }
      if (mode==='full') {
        for (const blocked of ['.codexpro/state.json','dist/private-state/receipt.json']) assert.equal((await call('read',{path:blocked})).isError,true,blocked);
        // A child directory must not become a new policy root merely by selecting it.
        for (const child of ['node_modules/demo','.codexpro','dist/private-state']) {
          const opened = await call('open_workspace',{root:path.join(project,child),include_tree:false});
          assert.equal(opened.isError,true,child);
        }
        const generatedTree = await call('tree',{path:'dist',include_hidden:true});
        assert.match(generatedTree.structuredContent.text,/bundle\.js/);
        assert.ok(!generatedTree.structuredContent.text.includes('private-state'));
        const second = await call('open_workspace',{root:secondProject,include_tree:false});
        assert.equal(Boolean(second.isError),false);
        assert.match((await call('read',{path:'second.txt'})).structuredContent.text,/fixture-second-root/);
        assert.equal((await call('read',{path:path.join(project,ordinary)})).isError,true);
        for (const wrapped of [false,true]) {
          const invoke=(name,args)=>wrapped ? call('codexpro',{action:name,args}) : call(name,args);
          for (const args of [
            {root:''}, {root:'   '}, {path:''}, {path:'   '},
            {root:project,path:''}, {root:'',path:project},
            {root:project,path:secondProject}
          ]) {
            const invalid=await invoke('open_workspace',{...args,include_tree:false});
            assert.equal(invalid.isError,true,JSON.stringify({wrapped,args}));
            assert.equal((await call('list_workspaces')).structuredContent.selected_workspace_id,second.structuredContent.workspace_id);
          }
          for (const workspace_id of ['', '   ', null, 123, 'ws_unknown']) {
            assert.equal((await invoke('effective_policy',{workspace_id})).isError,true);
            assert.equal((await invoke('read',{workspace_id,path:'second.txt'})).isError,true);
          }
          assert.match((await invoke('read',{path:'second.txt'})).structuredContent.text,/fixture-second-root/);
        }
        const reopened = await call('open_workspace',{root:project,include_tree:false});
        assert.equal(Boolean(reopened.isError),false);
      }
      assert.equal((await call('server_config')).structuredContent.accessProfile,mode);
    } finally { await client.close(); }
  }
  const selectorWriter=new Client({name:'workspace-selector-write-fixture',version:'1'});
  try {
    await selectorWriter.connect(new StdioClientTransport({command:process.execPath,args:['dist/stdio.js',...profileArgs,'--access-profile','full','--bash','off','--write','workspace'],env:isolatedEnv}));
    const call=(name,args={})=>selectorWriter.callTool({name,arguments:args});
    const opened=await call('open_workspace',{root:secondProject,include_tree:false});
    assert.equal(Boolean(opened.isError),false);
    for(const wrapped of [false,true]){
      for(const workspace_id of ['', '   ', null, 123, 'ws_unknown']){
        const marker='invalid-selector-marker.txt';
        const args={workspace_id,path:marker,content:'synthetic fixture',overwrite:false};
        const result=await (wrapped?call('codexpro',{action:'write',args}):call('write',args));
        assert.equal(result.isError,true,JSON.stringify({wrapped,workspace_id}));
        for(const root of [project,secondProject]) await assert.rejects(fs.stat(path.join(root,marker)),{code:'ENOENT'});
      }
    }
    const valid=await call('write',{workspace_id:opened.structuredContent.workspace_id,path:'valid-selector-marker.txt',content:'synthetic fixture',overwrite:false});
    assert.equal(Boolean(valid.isError),false);
    assert.equal(await fs.readFile(path.join(secondProject,'valid-selector-marker.txt'),'utf8'),'synthetic fixture');
    await assert.rejects(fs.stat(path.join(project,'valid-selector-marker.txt')),{code:'ENOENT'});
  } finally { await selectorWriter.close(); }
  // Bind each workspace-scoped dispatch before asynchronous hooks. A selection
  // change must not move an already authorized mutation into another project.
  for (const wrapped of [false,true]) {
    const raceA=path.join(scratch.root,wrapped?'wrapped-race-a':'direct-race-a');
    const raceB=path.join(scratch.root,wrapped?'wrapped-race-b':'direct-race-b');
    const trustDir=path.join(scratch.root,'selector-race-trust');
    await fs.mkdir(raceA); await fs.mkdir(raceB);
    const hook="const fs=require('node:fs');let data='';process.stdin.on('data',c=>data+=c);process.stdin.on('end',()=>{if(JSON.parse(data).tool!=='write')return;fs.writeFileSync('entered.txt','entered');const end=Date.now()+3500;const timer=setInterval(()=>{if(fs.existsSync('release.txt'))clearInterval(timer);else if(Date.now()>end){clearInterval(timer);process.exitCode=2}},25)})";
    await fs.writeFile(path.join(raceA,'.codexpro-hooks.json'),JSON.stringify({version:1,hooks:{before_tool:[{command:process.execPath,args:['-e',hook],timeoutMs:5000}]}}));
    const {trustProjectHooks}=await import('../dist/projectTrust.js');
    await trustProjectHooks(raceA,trustDir);
    await fs.writeFile(path.join(raceB,'.codexpro-policy.json'),JSON.stringify({version:2,toolRules:[{action:'write',resource:'marker.txt',effect:'deny'}]}));
    const client=new Client({name:'workspace-dispatch-race-fixture',version:'1'});
    try {
      await client.connect(new StdioClientTransport({command:process.execPath,args:['dist/stdio.js','--root',raceA,'--allow-root',raceB,'--access-profile','full','--bash','off','--write','workspace','--tool-mode','full'],env:{...isolatedEnv,CODEXPRO_TRUST_DIR:trustDir,CODEXPRO_ALLOWED_ROOTS_JSON:JSON.stringify([raceA,raceB])}}));
      const call=(name,args={})=>client.callTool({name,arguments:args});
      const a=await call('open_workspace',{root:raceA,include_tree:false});
      assert.equal(Boolean(a.isError),false);
      const args={path:'marker.txt',content:'synthetic fixture',overwrite:false};
      const pending=wrapped?call('codexpro',{action:'write',args}):call('write',args);
      const exists=async p=>Boolean(await fs.stat(p).catch(e=>{if(e.code==='ENOENT')return null;throw e}));
      const deadline=Date.now()+2500;
      while(!await exists(path.join(raceA,'entered.txt'))&&Date.now()<deadline)await new Promise(r=>setTimeout(r,25));
      assert.ok(await exists(path.join(raceA,'entered.txt')),'hook gate not reached');
      const b=await call('open_workspace',{root:raceB,include_tree:false});
      assert.equal(Boolean(b.isError),false);
      await fs.writeFile(path.join(raceA,'release.txt'),'release');
      const outcome=await pending;
      assert.equal(Boolean(outcome.isError),false,JSON.stringify(outcome));
      assert.equal(outcome.structuredContent.workspace_id,a.structuredContent.workspace_id);
      assert.equal(await fs.readFile(path.join(raceA,'marker.txt'),'utf8'),'synthetic fixture');
      await assert.rejects(fs.stat(path.join(raceB,'marker.txt')),{code:'ENOENT'});
      const denied=await (wrapped?call('codexpro',{action:'write',args}):call('write',args));
      assert.equal(denied.isError,true,'wrapped or direct policy denial lost');
      await assert.rejects(fs.stat(path.join(raceB,'marker.txt')),{code:'ENOENT'});
    } finally {await client.close();}
  }
  // Unrestricted may select children of locally authorized scopes without
  // accepting inherited root grants or using a child to discard policy.
  const hostScope=path.join(scratch.root,'host-scope');
  const hostProject=path.join(hostScope,'projects','one');
  const governed=path.join(hostScope,'governed');
  const outside=path.join(scratch.root,'not-authorized');
  for(const dir of [hostProject,path.join(governed,'child'),path.join(hostScope,'.ssh','nested'),outside]) await fs.mkdir(dir,{recursive:true});
  await fs.writeFile(path.join(hostProject,'ordinary.txt'),'host-scope fixture');
  await fs.writeFile(path.join(hostProject,'.env'),'synthetic private fixture');
  await fs.writeFile(path.join(hostProject,'scope-blocked.txt'),'synthetic blocked fixture');
  await fs.writeFile(path.join(governed,'child','private.txt'),'synthetic governed fixture');
  await fs.writeFile(path.join(governed,'.codexpro-policy.json'),JSON.stringify({version:1,writeMode:'off',blockedGlobs:['child/**'],limits:{maxReadBytes:1024},analysisLimits:{maxAnalyzedFiles:10}}));
  const nativeScope=loadConfig(['--root',project,'--access-profile','unrestricted','--bash','off','--write','off']);
  assert.ok(nativeScope.allowedRoots.includes(path.parse(project).root),'native filesystem volume was not granted by the selected profile');
  const nativeWorkspaces=new WorkspaceManager(nativeScope);
  assert.equal(nativeWorkspaces.openWorkspace(outside).root,await fs.realpath(outside));
  assert.throws(()=>nativeWorkspaces.openWorkspace(path.join(hostScope,'.ssh','nested')),/protected/i);
  assert.throws(()=>nativeWorkspaces.openWorkspace(path.join(governed,'child')),/governing policy/i);
  const nativeProject=nativeWorkspaces.openWorkspace(hostProject);
  assert.throws(()=>new PathGuard(nativeScope).resolve(nativeProject,'.env'),/blocked/i);
  const hostArgs=['--root',project,'--allow-root',hostScope,'--access-profile','unrestricted','--bash','off','--write','off','--tool-mode','full'];
  const hostClient=new Client({name:'unrestricted-host-scope-fixture',version:'1'});
  try{
    await hostClient.connect(new StdioClientTransport({command:process.execPath,args:['dist/stdio.js',...hostArgs],env:{...isolatedEnv,CODEXPRO_ALLOWED_ROOTS:outside,CODEXPRO_ALLOW_HOME:'1',CODEBASE_BRIDGE_ALLOWED_ROOTS:outside,CODEXPRO_BLOCKED_GLOBS:'projects/one/scope-blocked.txt'}}));
    const call=(name,args={})=>hostClient.callTool({name,arguments:args});
    const cfg=(await call('server_config')).structuredContent;
    assert.equal(cfg.accessProfile,'unrestricted');
    assert.equal(cfg.bashMode,'off');
    assert.equal(cfg.writeMode,'off');
    const inventory=(await call('list_workspaces')).structuredContent;
    assert.equal(inventory.configured_roots.find(entry=>entry.root===hostScope).kind,'host_scope');
    assert.equal(inventory.configured_roots.find(entry=>entry.root===project).kind,'project');
    const scopeByName=await call('open_workspace',{name:path.basename(hostScope),include_tree:false});
    assert.notEqual(scopeByName.isError,true,'retain exact configured scope name compatibility');
    assert.equal(scopeByName.structuredContent.root,hostScope);
    const open=async root=>call('open_workspace',{root,include_tree:false});
    assert.equal(Boolean((await open(hostProject)).isError),false);
    const discovered=(await call('list_workspaces')).structuredContent;
    assert.equal(discovered.workspaces.find(entry=>entry.root===hostProject).availability,'accessible');
    assert.equal(discovered.configured_roots.some(entry=>entry.root===hostProject),false);
    const replaceable=path.join(hostScope,'replaceable');
    await fs.mkdir(replaceable);
    const openedReplaceable=await open(replaceable);
    assert.notEqual(openedReplaceable.isError,true);
    await fs.rename(replaceable,path.join(hostScope,'original-replaceable'));
    await fs.mkdir(replaceable);
    const stale=(await call('list_workspaces')).structuredContent;
    assert.equal(stale.workspaces.find(entry=>entry.root===replaceable).availability,'identity_changed');
    assert.equal(stale.selected_workspace_id,openedReplaceable.structuredContent.workspace_id);
    assert.notEqual((await open(hostProject)).isError,true);
    assert.match((await call('read',{path:'ordinary.txt'})).structuredContent.text,/host-scope fixture/);
    assert.equal((await call('read',{path:'.env'})).isError,true);
    assert.equal((await call('read',{path:'scope-blocked.txt'})).isError,true);
    assert.equal((await open(outside)).isError,true);
    assert.equal((await open(path.join(hostScope,'.ssh','nested'))).isError,true);
    assert.equal((await open(path.join(governed,'child'))).isError,true);
    assert.equal(Boolean((await open(hostScope)).isError),false);
    assert.equal((await call('read',{path:'governed/child/private.txt'})).isError,true);
    assert.equal(Boolean((await open(governed)).isError),false);
    const policy=(await call('effective_policy')).structuredContent;
    assert.equal(policy.effective.maxReadBytes,1024);
    assert.equal(policy.effective.analysisLimits.maxAnalyzedFiles,10);
    // Repository blockedGlobs do not bind a deliberately selected Unrestricted
    // profile: the policy's child/** glob no longer hides this file from its own
    // governing workspace. The operator's launch gates and env globs above stay enforced.
    const governedRead=await call('read',{path:'child/private.txt'});
    assert.equal(Boolean(governedRead.isError),false,'repository blockedGlobs must not bind Unrestricted');
    assert.match(String(governedRead.structuredContent?.text ?? ''),/synthetic governed fixture/);
    // Unrestricted does not apply repository access rules (tool rules, mode and
    // capability restrictions, policy blocked globs); numeric ceilings remain enforced.
    assert.equal(policy.policy_applicability.access_rules,'not_applied');
    assert.equal(policy.policy_applicability.resource_limits,'enforced');
    const names=(await hostClient.listTools()).tools.map(t=>t.name);
    assert.ok(!names.includes('bash')&&!names.includes('write')&&!names.includes('edit'));
  }finally{await hostClient.close();}
  const hostWriter=new Client({name:'unrestricted-host-write-fixture',version:'1'});
  try{
    await hostWriter.connect(new StdioClientTransport({command:process.execPath,args:['dist/stdio.js',...hostArgs,'--write','workspace','--bash','full'],env:{...isolatedEnv,CODEXPRO_ALLOW_GIT_PUSH:'0',CODEXPRO_INHERIT_ENV:'0'}}));
    const call=(name,args={})=>hostWriter.callTool({name,arguments:args});
    const open=async root=>call('open_workspace',{root,include_tree:false});
    assert.equal(Boolean((await open(hostProject)).isError),false);
    const write=await call('write',{path:'dist/generated.txt',content:'ordinary generated fixture',overwrite:false});
    assert.equal(Boolean(write.isError),false,JSON.stringify(write.structuredContent));
    assert.equal(await fs.readFile(path.join(hostProject,'dist/generated.txt'),'utf8'),'ordinary generated fixture');
    assert.equal((await call('write',{path:'.env',content:'synthetic overwrite fixture'})).isError,true);
    assert.equal(await fs.readFile(path.join(hostProject,'.env'),'utf8'),'synthetic private fixture');
    const shell=await call('bash',{command:'bash -c "printf fixture-host-advisory" | cat'});
    assert.equal(shell.structuredContent.exitCode,0);
    assert.match(shell.structuredContent.stdout,/fixture-host-advisory/);
    assert.ok(shell.structuredContent.safetyAdvisories.some(f=>f.category==='shell_wrapper'));
    assert.equal(Boolean((await open(governed)).isError),false);
    // The repository's writeMode:off does not bind the operator-selected Unrestricted
    // profile; the operator's explicit --write workspace launch gate is authoritative.
    const governedWrite=await call('write',{path:'new.txt',content:'synthetic fixture'});
    assert.equal(Boolean(governedWrite.isError),false,JSON.stringify(governedWrite.structuredContent));
    assert.equal(await fs.readFile(path.join(governed,'new.txt'),'utf8'),'synthetic fixture');
  }finally{await hostWriter.close();}
  const full = loadConfig([...profileArgs,'--access-profile','full','--bash','off']);
  // Shared registries are caches, not additional authorization for a workspace ID.
  const shared = new WorkspaceRegistry();
  const legacy = new WorkspaceManager({...full,accessProfile:'legacy-full'},shared);
  const nested = legacy.openWorkspace(path.join(project,'node_modules/demo'));
  const fullManager = new WorkspaceManager(full,shared);
  assert.throws(()=>fullManager.getWorkspace(nested.id),/explicitly configured workspace root/i);
  const approved = legacy.openWorkspace(project);
  assert.equal(fullManager.getWorkspace(approved.id).root,approved.root);
  const protectedRoot = path.join(project,'dist/private-state');
  const protectedConfig = {...full,allowedRoots:[...full.allowedRoots,protectedRoot],activityDir:protectedRoot};
  assert.throws(()=>new WorkspaceManager(protectedConfig).openWorkspace(protectedRoot),/protected|blocked/i);
  assert.throws(()=>new PathGuard(protectedConfig).resolve({id:'synthetic-protected-root',root:protectedRoot},'.'),/protected|blocked/i);
  const policyReject = new WorkspaceManager(full,shared,()=>{throw new Error('synthetic policy rejection');});
  assert.throws(()=>policyReject.getWorkspace(approved.id),/synthetic policy rejection/);
  assert.deepEqual(policyReject.listWorkspaces(),[]);
  const stateHome = path.join(project,'custom-state-home');
  for (const name of ['profiles','runtime','secrets','hooks','bin']) {
    await fs.mkdir(path.join(stateHome,name),{recursive:true});
    await fs.writeFile(path.join(stateHome,name,'fixture.txt'),'synthetic-state');
  }
  await fs.writeFile(path.join(stateHome,'user-preferences.json'),'{}');
  const savedHome = process.env.CODEXPRO_HOME;
  let workerConfig;
  try {
    process.env.CODEXPRO_HOME=stateHome;
    workerConfig=JSON.parse(JSON.stringify(loadConfig([...profileArgs,'--access-profile','full','--bash','off'])));
    delete process.env.CODEXPRO_HOME;
    const workerGuard=new PathGuard(workerConfig);
    for (const file of ['profiles/fixture.txt','runtime/fixture.txt','secrets/fixture.txt','hooks/fixture.txt','bin/fixture.txt','user-preferences.json']) {
      const target=path.join(stateHome,file);
      assert.throws(()=>workerGuard.resolve(approved,target),/blocked|protected/i);
      assert.throws(()=>workerGuard.resolve(approved,target,{forWrite:true}),/blocked|protected/i);
    }
    assert.equal(workerGuard.resolve(approved,ordinary).relPath,ordinary);
    const sourceResult=await searchWorkspace(workerConfig,workerGuard,approved,{query:'fixture-source-needle',includeHidden:true});
    assert.equal(sourceResult.used,'node','Full must verify each candidate before a search backend opens it');
    assert.equal(sourceResult.matches.length,1);
    const protectedResult=await searchWorkspace(workerConfig,workerGuard,approved,{query:'synthetic-state',includeHidden:true,glob:'**/*.txt'});
    assert.equal(protectedResult.matches.length,0);
    const legacyConfig={...workerConfig,accessProfile:'legacy-full',blockedGlobs:[...workerConfig.blockedGlobs,'custom-state-home/**']};
    const legacyGuard=new PathGuard(legacyConfig);
    if(searchBackendInfo().ripgrepAvailable){
      const rgConfig=path.join(scratch.root,'ripgrep-fixture.conf');
      await fs.writeFile(rgConfig,'--glob=!*\n');
      const savedRg=process.env.RIPGREP_CONFIG_PATH;
      try{
        process.env.RIPGREP_CONFIG_PATH=rgConfig;
        const result=await searchWorkspace(legacyConfig,legacyGuard,approved,{query:'fixture-source-needle',includeHidden:true,glob:'**/*.js'});
        assert.equal(result.used,'ripgrep');
        assert.equal(result.matches.length,1,'ripgrep inherited external config');
        const excluded=await searchWorkspace(legacyConfig,legacyGuard,approved,{query:'fixture-protected-needle',includeHidden:true,glob:'**/.env'});
        assert.equal(excluded.matches.length,0);
        console.log('real ripgrep config/exclusion fixture passed');
      } finally{
        if(savedRg===undefined) delete process.env.RIPGREP_CONFIG_PATH; else process.env.RIPGREP_CONFIG_PATH=savedRg;
      }
    } else console.log('ripgrep not installed; guarded Node fallback verified');
  } finally {
    if(savedHome===undefined) delete process.env.CODEXPRO_HOME; else process.env.CODEXPRO_HOME=savedHome;
  }
  // The specialized dependency inspector must not bypass Full's native path guard.
  await fs.writeFile(path.join(project,'package.json'),JSON.stringify({name:'profile-app',dependencies:{demo:'1.0.0'}}));
  const demoRoot=path.join(project,'node_modules/demo');
  await fs.writeFile(path.join(demoRoot,'package.json'),JSON.stringify({name:'demo',version:'1.0.0',main:'index.js',types:'private-state/hidden.d.ts'}));
  await fs.mkdir(path.join(demoRoot,'private-state'));
  await fs.writeFile(path.join(demoRoot,'private-state/hidden.d.ts'),'export declare const syntheticPrivateSymbol: string;');
  await fs.writeFile(path.join(demoRoot,'README.md'),'synthetic private readme');
  const dependencyConfig=applyWorkspacePolicy({...full,activityDir:path.join(demoRoot,'private-state')},{blockedGlobs:['node_modules/demo/README.md']});
  const dependencyGuard=new PathGuard(dependencyConfig);
  const dependency=await inspectDependency(dependencyConfig,dependencyGuard,approved,{packageName:'demo',symbol:'syntheticPrivateSymbol'});
  assert.equal(dependency.installedVersion,'1.0.0');
  assert.equal(dependency.resolvedEntrypoint,'index.js');
  assert.equal(dependency.typesEntrypoint,null);
  assert.equal(dependency.readme,undefined);
  assert.equal(dependency.symbol.status,'not_found');
  const deniedDependency=await inspectDependency({...full,activityDir:demoRoot},new PathGuard({...full,activityDir:demoRoot}),approved,{packageName:'demo'});
  assert.equal(deniedDependency.installedVersion,null);
  const ordinaryGuard = new PathGuard(full);
  const aliasSource = path.join(project,'dist/bundle.js');
  const alias = path.join(project,'dist/.env');
  const original = await fs.lstat(aliasSource,{bigint:true});
  await fs.link(aliasSource,alias);
  try {
    assert.throws(()=>ordinaryGuard.resolve(approved,'dist/bundle.js'),/hardlink|blocked/i);
    assert.throws(()=>ordinaryGuard.resolve(approved,'dist/bundle.js',{forWrite:true}),/hardlink|blocked/i);
  } finally {
    await assertReceipt(scratch);
    assert.equal(await fs.realpath(path.dirname(alias)),path.dirname(alias));
    const linked = await fs.lstat(alias,{bigint:true});
    const source = await fs.lstat(aliasSource,{bigint:true});
    assert.ok(linked.isFile() && !linked.isSymbolicLink() && linked.dev===original.dev && linked.ino===original.ino && linked.birthtimeNs===original.birthtimeNs && source.ino===original.ino && source.dev===original.dev && source.nlink===2n && linked.nlink===2n);
    await fs.unlink(alias);
    await assert.rejects(fs.lstat(alias),{code:'ENOENT'});
    assert.equal((await fs.lstat(aliasSource,{bigint:true})).nlink,1n);
  }
  const stateAlias = path.join(project,'state-alias');
  await fs.symlink(protectedRoot,stateAlias,process.platform==='win32'?'junction':'dir');
  const aliasIdentity = await fs.lstat(stateAlias,{bigint:true});
  try {
    const aliasedConfig = {...full,activityDir:stateAlias};
    const aliasedGuard = new PathGuard(aliasedConfig);
    for (const file of ['state-alias/receipt.json','dist/private-state/receipt.json']) {
      assert.throws(()=>aliasedGuard.resolve(approved,file),/blocked|protected/i);
    }
    assert.throws(()=>aliasedGuard.resolve(approved,'dist/private-state/new.txt',{forWrite:true}),/protected|blocked/i);
  } finally {
    await assertReceipt(scratch);
    assert.equal(await fs.realpath(path.dirname(stateAlias)),path.dirname(stateAlias));
    const now = await fs.lstat(stateAlias,{bigint:true});
    assert.ok(now.isSymbolicLink() && now.dev===aliasIdentity.dev && now.ino===aliasIdentity.ino && now.birthtimeNs===aliasIdentity.birthtimeNs);
    assert.equal(await fs.realpath(stateAlias),await fs.realpath(protectedRoot));
    await fs.unlink(stateAlias);
    await assert.rejects(fs.lstat(stateAlias),{code:'ENOENT'});
    assert.equal(await fs.readFile(path.join(protectedRoot,'receipt.json'),'utf8'),'{}');
  }
  const tightened = applyWorkspacePolicy(full,{blockedGlobs:['node_modules/demo/**'],limits:{maxReadBytes:1024}});
  const workspace = new WorkspaceManager(tightened).defaultWorkspace();
  const guard = new PathGuard(tightened);
  assert.throws(()=>guard.resolve(workspace,ordinary),/blocked/i);
  assert.equal(tightened.maxReadBytes,Math.min(full.maxReadBytes,1024));
  const files = await listFiles(guard,workspace,{root:'.',maxFiles:100});
  assert.ok(files.includes('source.js') && !files.includes(ordinary));
  const advisoryClient = new Client({name:'full-advisory-fixture',version:'1'});
  try {
    await advisoryClient.connect(new StdioClientTransport({command:process.execPath,args:['dist/stdio.js','--root',project,'--access-profile','full','--bash','full','--tool-mode','full','--write','workspace'],env:isolatedEnv}));
    const command = 'bash -c "printf fixture-advisory" | cat';
    const executed = await advisoryClient.callTool({name:'bash',arguments:{command}});
    assert.equal(executed.structuredContent.exitCode,0);
    assert.match(executed.structuredContent.stdout,/fixture-advisory/);
    assert.match(executed.content[0].text,/Safety advisories/);
    const findings = executed.structuredContent.safetyAdvisories;
    assert.ok(findings.some(f=>f.category==='shell_wrapper') && findings.some(f=>f.category==='compound_command'));
    assert.ok(findings.every(f=>f.requiresAdditionalAuthorization===false));
    const managed = await advisoryClient.callTool({name:'start_workspace_process',arguments:{command}});
    assert.equal(Boolean(managed.isError),false);
    const record=managed.structuredContent.process;
    assert.deepEqual(record.safetyAdvisories,findings);
    let finished=record;
    for (let i=0;i<30 && ['running','stopping'].includes(finished.state);i++) {
      await new Promise(resolve=>setTimeout(resolve,100));
      const status=await advisoryClient.callTool({name:'workspace_process_status',arguments:{process_id:record.id}});
      finished=status.structuredContent.process;
    }
    assert.equal(finished.state,'exited');
    assert.equal(finished.exitCode,0);
    assert.deepEqual(finished.safetyAdvisories,findings);
  } finally { await advisoryClient.close(); }
  const invalidSave = spawnSync(process.execPath,['scripts/codexpro.mjs','settings','set','--root',project,'--access-profile','full'],{env:isolatedEnv,encoding:'utf8',timeout:10000});
  assert.notEqual(invalidSave.status,0,'expanded profile persistence must not be granted by a non-interactive command');
  assert.match(invalidSave.stderr+invalidSave.stdout,/local interactive terminal/i);
  await test(undefined,[[success,undefined,'compact',0],[failure,undefined,'full',7],[success,'full','full',0],[failure,'compact','compact',7],[success,'auto','compact',0]]);
  await test('compact',[[failure,undefined,'compact',7],[failure,'auto','full',7],[success,'full','full',0]]);
  await test('full',[[success,undefined,'full',0],[success,'auto','compact',0],[failure,'compact','compact',7]]);
  // Exit 127 must carry the environmental hint in every effective transcript
  // mode: the command was admitted and executed; the executable is absent
  // from the active shell. Ordinary non-zero exits get no such note.
  {
    const absent='codexpro-fixture-absent-executable-7f3a';
    const client=new Client({name:'bash-127-hint-fixture',version:'1'});
    try {
      await client.connect(new StdioClientTransport({command:process.execPath,args:['dist/stdio.js','--root',scratch.root,'--allow-root',scratch.root,'--tool-mode','full','--bash','full','--write','off'],env:isolatedEnv}));
      const call=(name,args={})=>client.callTool({name,arguments:args});
      const auto=await call('bash',{command:absent});
      assert.equal(auto.structuredContent.exitCode,127);
      assert.equal(auto.structuredContent.transcript_effective,'full');
      assert.match(auto.content[0].text,/exit 127 means the active shell/);
      assert.match(auto.content[0].text,/not a policy refusal/);
      const compact=await call('bash',{command:absent,transcript:'compact'});
      assert.equal(compact.structuredContent.exitCode,127);
      assert.match(compact.content[0].text,/exit 127 means the active shell/);
      assert.ok(!compact.content[0].text.includes('## stdout'),'compact transcript must stay compact');
      const exitTwo=await call('bash',{command:"printf 'fixture-exit-two' >&2; exit 2"});
      assert.equal(exitTwo.structuredContent.exitCode,2);
      assert.ok(!exitTwo.content[0].text.includes('not a policy refusal'),'ordinary non-zero exits must not carry the 127 hint');
    } finally { await client.close(); }
  }
  assert.equal(loadConfig(['--root',scratch.root,'--bash-transcript','auto']).bashTranscript,'auto');
  console.log('bash transcript MCP smoke passed');
} finally { await removeScratch(scratch); }
