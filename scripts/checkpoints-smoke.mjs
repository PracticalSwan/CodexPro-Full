import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { loadConfig } from '../dist/config.js';
import { WorkspaceManager, PathGuard } from '../dist/guard.js';
import { OperationStore } from '../dist/operations/store.js';
import { OperationManager } from '../dist/operations/manager.js';
import { CheckpointStore } from '../dist/checkpoints/store.js';
import { createMutationCheckpoint, finalizeMutationCheckpoint, restoreCheckpoint } from '../dist/checkpoints/ops.js';
import { fixtureDir } from './smoke-fixtures.mjs';

const root = await fixtureDir('codexpro-checkpoint-');
const checkpointDir = await fixtureDir('codexpro-checkpoint-store-');
const operationDir = await fixtureDir('codexpro-checkpoint-ops-');
const config = { ...loadConfig(['--root', root, '--allow-root', root, '--write', 'workspace']), checkpointDir, operationDir };
const workspace = new WorkspaceManager(config).defaultWorkspace();
const guard = new PathGuard(config);
const operationManager = new OperationManager(new OperationStore({ baseDir: operationDir, maxReceipts: 32 }), workspace);
const store = new CheckpointStore({ baseDir: checkpointDir, maxCheckpoints: 32, maxBytes: 1_000_000 });

await fs.writeFile(path.join(root, 'a.txt'), 'before\n');
await fs.mkdir(path.join(root,'nested'));
await fs.writeFile(path.join(root,'nested','b.txt'),'second');
const oneFileConfig={...config,maxOperationFiles:1};
await assert.rejects(createMutationCheckpoint({config:oneFileConfig,guard,workspace,store,paths:['a.txt','nested/b.txt']}),/file.*limit|maxOperationFiles/i);
assert.equal(await fs.readdir(checkpointDir).catch(()=>[]).then(x=>x.length),0,'oversized scope captured partial recovery evidence');
const duplicateStore=new CheckpointStore({baseDir:path.join(checkpointDir,'duplicates'),maxBytes:1_000_000});
const duplicate=await createMutationCheckpoint({config:oneFileConfig,guard,workspace,store:duplicateStore,paths:['a.txt','./a.txt','a.txt']});
assert.equal(duplicate.entries.length,1,'normalized duplicate scope counted twice');
if(process.platform==='win32'){
  const same=await fs.realpath(path.join(root,'A.TXT')).catch(()=>null);
  if(same===await fs.realpath(path.join(root,'a.txt'))) await assert.rejects(createMutationCheckpoint({config,guard,workspace,store:duplicateStore,paths:['a.txt','A.TXT']}),/ambiguous file aliases/i);
}

const checkpoint = await createMutationCheckpoint({ config, guard, workspace, store, paths: ['a.txt'] });
assert.match(checkpoint.id, /^chk_/);
assert.equal(checkpoint.entries.length, 1);
assert.equal(checkpoint.entries[0].path, 'a.txt');
await fs.writeFile(path.join(root, 'a.txt'), 'after\n');
const finalized = await finalizeMutationCheckpoint({ config, guard, workspace, store, checkpointId: checkpoint.id });
assert.ok(finalized.entries[0].afterSha256);
const blobFiles = await fs.readdir(path.join(checkpointDir, 'blobs'));
assert.equal(blobFiles.length, 1, 'preimage should be content-addressed once');
await restoreCheckpoint({ config, guard, workspace, store, operationManager, checkpointId: checkpoint.id });
assert.equal(await fs.readFile(path.join(root, 'a.txt'), 'utf8'), 'before\n');

const created = await createMutationCheckpoint({ config, guard, workspace, store, paths: ['new.txt'] });
await fs.writeFile(path.join(root, 'new.txt'), 'created\n');
await finalizeMutationCheckpoint({ config, guard, workspace, store, checkpointId: created.id });
await restoreCheckpoint({ config, guard, workspace, store, operationManager, checkpointId: created.id });
await assert.rejects(fs.access(path.join(root, 'new.txt')));

const stale = await createMutationCheckpoint({ config, guard, workspace, store, paths: ['a.txt'] });
await fs.writeFile(path.join(root, 'a.txt'), 'mutation\n');
await finalizeMutationCheckpoint({ config, guard, workspace, store, checkpointId: stale.id });
await fs.writeFile(path.join(root, 'a.txt'), 'later-user-edit\n');
await assert.rejects(
  restoreCheckpoint({ config, guard, workspace, store, operationManager, checkpointId: stale.id }),
  /changed after|stale|hash/i
);
assert.equal(await fs.readFile(path.join(root, 'a.txt'), 'utf8'), 'later-user-edit\n');


// A corrupt later preimage must not partially restore an earlier file.
await fs.writeFile(path.join(root,'first.txt'),'first-before');
await fs.writeFile(path.join(root,'second.txt'),'second-before');
const pair=await createMutationCheckpoint({config,guard,workspace,store,paths:['first.txt','second.txt']});
await fs.writeFile(path.join(root,'first.txt'),'first-after');
await fs.writeFile(path.join(root,'second.txt'),'second-after');
await finalizeMutationCheckpoint({config,guard,workspace,store,checkpointId:pair.id});
const secondBlob=store.blobPath(pair.entries[1].beforeBlobSha256);
await fs.writeFile(secondBlob,'corrupt');
await assert.rejects(restoreCheckpoint({config,guard,workspace,store,operationManager,checkpointId:pair.id}),/blob|integrity/i);
assert.equal(await fs.readFile(path.join(root,'first.txt'),'utf8'),'first-after','restore changed first file before validating all preimages');
assert.equal(await fs.readFile(path.join(root,'second.txt'),'utf8'),'second-after');
await fs.writeFile(secondBlob,'second-before');

// All required blobs are checked before any write, including absence.
await fs.rename(secondBlob,secondBlob+'.held');
await assert.rejects(restoreCheckpoint({config,guard,workspace,store,operationManager,checkpointId:pair.id}),/blob/i);
assert.equal(await fs.readFile(path.join(root,'second.txt'),'utf8'),'second-after');
await fs.rename(secondBlob+'.held',secondBlob);

const replaced=await createMutationCheckpoint({config,guard,workspace,store,paths:['first.txt']});
await fs.writeFile(path.join(root,'first.txt'),'replacement-post');
await finalizeMutationCheckpoint({config,guard,workspace,store,checkpointId:replaced.id});
await fs.rename(path.join(root,'first.txt'),path.join(root,'first-original.txt'));
await fs.writeFile(path.join(root,'first.txt'),'replacement-post');
await assert.rejects(restoreCheckpoint({config,guard,workspace,store,operationManager,checkpointId:replaced.id}),/identity|changed after/i);
assert.equal(await fs.readFile(path.join(root,'first.txt'),'utf8'),'replacement-post');
await fs.writeFile(path.join(root,'oversized.txt'),Buffer.alloc(2049));
await assert.rejects(createMutationCheckpoint({config:{...config,maxOperationBytes:1024},guard,workspace,store,paths:['oversized.txt']}),/oversized|byte.*limit|maxOperationBytes/i);

await fs.mkdir(path.join(root,'parent'));
await fs.writeFile(path.join(root,'parent','a.txt'),'parent-before');
const moved=await createMutationCheckpoint({config,guard,workspace,store,paths:['parent/a.txt']});
await fs.writeFile(path.join(root,'parent','a.txt'),'parent-after');
await finalizeMutationCheckpoint({config,guard,workspace,store,checkpointId:moved.id});
await fs.rename(path.join(root,'parent'),path.join(root,'parent-original'));
await fs.mkdir(path.join(root,'parent'));
await fs.rename(path.join(root,'parent-original','a.txt'),path.join(root,'parent','a.txt'));
await assert.rejects(restoreCheckpoint({config,guard,workspace,store,operationManager,checkpointId:moved.id}),/identity|changed after/i);
assert.equal(await fs.readFile(path.join(root,'parent','a.txt'),'utf8'),'parent-after');

// Multiple deleted files under one removed parent must be recreated safely.
await fs.mkdir(path.join(root,'deleted','nested'),{recursive:true});
await fs.writeFile(path.join(root,'deleted','nested','one.txt'),'one');
await fs.writeFile(path.join(root,'deleted','nested','two.txt'),'two');
const removed=await createMutationCheckpoint({config,guard,workspace,store,paths:['deleted/nested/one.txt','deleted/nested/two.txt']});
await fs.unlink(path.join(root,'deleted','nested','one.txt'));
await fs.unlink(path.join(root,'deleted','nested','two.txt'));
await fs.rmdir(path.join(root,'deleted','nested'));
await fs.rmdir(path.join(root,'deleted'));
await finalizeMutationCheckpoint({config,guard,workspace,store,checkpointId:removed.id});
await restoreCheckpoint({config,guard,workspace,store,operationManager,checkpointId:removed.id});
assert.equal(await fs.readFile(path.join(root,'deleted','nested','one.txt'),'utf8'),'one');
assert.equal(await fs.readFile(path.join(root,'deleted','nested','two.txt'),'utf8'),'two');

// Two independent managers/stores must not restore the same record twice.
await fs.writeFile(path.join(root,'race.txt'),'before');
const race=await createMutationCheckpoint({config,guard,workspace,store,paths:['race.txt']});
await fs.writeFile(path.join(root,'race.txt'),'after');
await finalizeMutationCheckpoint({config,guard,workspace,store,checkpointId:race.id});
const otherStore=new CheckpointStore({baseDir:checkpointDir,maxCheckpoints:32,maxBytes:1_000_000});
const otherManager=new OperationManager(new OperationStore({baseDir:operationDir,maxReceipts:32}),workspace);
const results=await Promise.allSettled([
  restoreCheckpoint({config,guard,workspace,store,operationManager,checkpointId:race.id}),
  restoreCheckpoint({config,guard,workspace,store:otherStore,operationManager:otherManager,checkpointId:race.id})
]);
assert.equal(results.filter(r=>r.status==='fulfilled').length,1);
assert.equal(await fs.readFile(path.join(root,'race.txt'),'utf8'),'before');

// A fault after the first unlink must expose the exact partial recovery state.
const partial=await createMutationCheckpoint({config,guard,workspace,store,paths:['partial-a.txt','partial-b.txt']});
await fs.writeFile(path.join(root,'partial-a.txt'),'a');
await fs.writeFile(path.join(root,'partial-b.txt'),'b');
await finalizeMutationCheckpoint({config,guard,workspace,store,checkpointId:partial.id});
const realUnlink=fs.unlink;
let failedRestoreId;
try {
  fs.unlink=async (file,...args)=>{
    if(file===path.join(root,'partial-b.txt')) throw Object.assign(new Error('synthetic sharing violation'),{code:'EBUSY'});
    return realUnlink.call(fs,file,...args);
  };
  await assert.rejects(restoreCheckpoint({config,guard,workspace,store,operationManager,checkpointId:partial.id}),error=>{
    failedRestoreId=/op_[a-f0-9-]+/.exec(error.message)?.[0];
    return /partial or uncertain/.test(error.message)&&!!failedRestoreId;
  });
} finally { fs.unlink=realUnlink; }
await assert.rejects(fs.access(path.join(root,'partial-a.txt')));
assert.equal(await fs.readFile(path.join(root,'partial-b.txt'),'utf8'),'b');
const failedRestore=await operationManager.status(failedRestoreId);
assert.equal(failedRestore.state,'failed');
assert.equal(failedRestore.summary.reason,'restore_partial_or_uncertain');
assert.equal(failedRestore.summary.items,1);
assert.deepEqual(failedRestore.summary.paths,['partial-a.txt','partial-b.txt']);
assert.equal((await store.get(workspace.id,partial.id)).state,'finalized');

// Record churn must not leave unbounded unreferenced preimages, and
// another workspace's retained capture must keep its shared blob alive.
const retentionDir=await fixtureDir('codexpro-checkpoint-retention-');
const retention=new CheckpointStore({baseDir:retentionDir,maxCheckpoints:8,maxBytes:1_000_000});
const sharedRoot=await fixtureDir('codexpro-checkpoint-shared-');
const sharedConfig={...loadConfig(['--root',sharedRoot,'--allow-root',sharedRoot,'--write','workspace'])};
const sharedWorkspace=new WorkspaceManager(sharedConfig).defaultWorkspace();
const sharedGuard=new PathGuard(sharedConfig);
await fs.writeFile(path.join(sharedRoot,'shared.txt'),'retained-0');
const shared=await createMutationCheckpoint({config:sharedConfig,guard:sharedGuard,workspace:sharedWorkspace,store:retention,paths:['shared.txt']});
const captured=await createMutationCheckpoint({config,guard,workspace,store:retention,paths:['a.txt']});
for(let i=0;i<12;i++){
  await fs.writeFile(path.join(root,'churn.txt'),'retained-'+i);
  const next=await createMutationCheckpoint({config,guard,workspace,store:retention,paths:['churn.txt']});
  await fs.writeFile(path.join(root,'churn.txt'),'after-'+i);
  await finalizeMutationCheckpoint({config,guard,workspace,store:retention,checkpointId:next.id});
}
assert.equal((await retention.get(workspace.id,captured.id)).state,'captured');
assert.equal((await retention.get(sharedWorkspace.id,shared.id)).state,'captured');
assert.equal((await retention.readBlob(shared.entries[0].beforeBlobSha256)).toString(),'retained-0');
const blobNames=await fs.readdir(path.join(retentionDir,'blobs'));
console.log('checkpoint retention fixture:',blobNames.length,'blobs; expected 10');
assert.equal(blobNames.length,10,'unreferenced blobs survived metadata churn');

// A failed record publication must not leak a newly created, unreferenced
// blob. Reusing a corrupt existing blob must refuse the capture.
const orphanDir=await fixtureDir('codexpro-checkpoint-orphan-');
const orphanStore=new CheckpointStore({baseDir:orphanDir,maxCheckpoints:8,maxBytes:1_000_000});
await fs.writeFile(path.join(root,'orphan.txt'),'unique-orphan');
const orphanHash=createHash('sha256').update('unique-orphan').digest('hex');
const rename=fs.rename;
try {
  fs.rename=async (from,to,...args)=>{
    if(path.dirname(to)===path.join(orphanDir,'records',workspace.id)&&to.endsWith('.json')) throw new Error('synthetic publication failure');
    return rename.call(fs,from,to,...args);
  };
  await assert.rejects(createMutationCheckpoint({config,guard,workspace,store:orphanStore,paths:['orphan.txt']}),/publication failure/);
} finally {fs.rename=rename;}
await assert.rejects(fs.access(orphanStore.blobPath(orphanHash)),{code:'ENOENT'});
const protectedCapture=await createMutationCheckpoint({config,guard,workspace,store:orphanStore,paths:['orphan.txt']});
await fs.writeFile(orphanStore.blobPath(orphanHash),'corrupt');
await assert.rejects(createMutationCheckpoint({config,guard,workspace,store:orphanStore,paths:['orphan.txt']}),/integrity/i);
assert.equal((await orphanStore.get(workspace.id,protectedCapture.id)).state,'captured');
assert.equal(await fs.readFile(orphanStore.blobPath(orphanHash),'utf8'),'corrupt');
await fs.writeFile(orphanStore.blobPath(orphanHash),'unique-orphan');

// Incomplete cross-workspace reference evidence must prevent blob deletion.
const sharedRecord=path.join(retentionDir,'records',sharedWorkspace.id,shared.id+'.json');
const sharedRecordText=await fs.readFile(sharedRecord,'utf8');
await fs.writeFile(sharedRecord,'{malformed');
try {
  await fs.writeFile(path.join(root,'churn.txt'),'retained-12');
  const next=await createMutationCheckpoint({config,guard,workspace,store:retention,paths:['churn.txt']});
  await fs.writeFile(path.join(root,'churn.txt'),'after-12');
  await finalizeMutationCheckpoint({config,guard,workspace,store:retention,checkpointId:next.id});
  const candidateHash=createHash('sha256').update('retained-4').digest('hex');
  assert.equal((await retention.readBlob(candidateHash)).toString(),'retained-4','incomplete inventory deleted a candidate');
} finally {await fs.writeFile(sharedRecord,sharedRecordText);}

const mcpRoot = await fixtureDir('codexpro-checkpoint-mcp-');
const mcpCheckpointDir = await fixtureDir('codexpro-checkpoint-mcp-store-');
const mcpOperationDir = await fixtureDir('codexpro-checkpoint-mcp-ops-');
const gitInit = spawnSync('git', ['init'], { cwd: mcpRoot, encoding: 'utf8' });
assert.equal(gitInit.status, 0, gitInit.stderr || gitInit.stdout);
await fs.writeFile(path.join(mcpRoot, 'edit.txt'), 'before-edit\n');
await fs.writeFile(path.join(mcpRoot, 'patch.txt'), 'before-patch\n');
await fs.writeFile(path.join(mcpRoot, 'change.txt'), 'before-change\n');
const transport = new StdioClientTransport({
  command: process.execPath,
  args: ['dist/stdio.js', '--root', mcpRoot, '--bash', 'off', '--write', 'workspace', '--tool-mode', 'full'],
  env: {
    ...process.env,
    CODEXPRO_ALLOW_NO_HTTP_TOKEN: '1',
    CODEXPRO_CHECKPOINT_DIR: mcpCheckpointDir,
    CODEXPRO_OPERATION_DIR: mcpOperationDir,
    CODEXPRO_MAX_OPERATION_FILES: '1'
  }
});
const client = new Client({ name: 'checkpoints-mcp-smoke', version: '0.1.0' });
await client.connect(transport);
try {
const twoFilePatch = [
  'diff --git a/edit.txt b/edit.txt','--- a/edit.txt','+++ b/edit.txt','@@ -1 +1 @@','-before-edit','+unsafe-edit',
  'diff --git a/patch.txt b/patch.txt','--- a/patch.txt','+++ b/patch.txt','@@ -1 +1 @@','-before-patch','+unsafe-patch',''
].join('\n');
const overLimit=await client.callTool({name:'apply_patch',arguments:{patch:twoFilePatch}});
assert.equal(overLimit.isError,true,'oversized multi-file patch was accepted');
assert.match(JSON.stringify(overLimit),/maxOperationFiles/);
assert.equal(await fs.readFile(path.join(mcpRoot,'edit.txt'),'utf8'),'before-edit\n');
assert.equal(await fs.readFile(path.join(mcpRoot,'patch.txt'),'utf8'),'before-patch\n');
const mixedMode=[
  'diff --git a/edit.txt b/edit.txt','--- a/edit.txt','+++ b/edit.txt','@@ -1 +1 @@','-before-edit','+unsafe-edit',
  'diff --git a/patch.txt b/patch.txt','old mode 100644','new mode 100755',''
].join('\n');
const untrackedScope=await client.callTool({name:'apply_patch',arguments:{patch:mixedMode}});
assert.equal(untrackedScope.isError,true,'mixed patch with uncheckpointed mode change was accepted');
assert.match(JSON.stringify(untrackedScope),/checkpoint scope|file mode/);
assert.equal(await fs.readFile(path.join(mcpRoot,'edit.txt'),'utf8'),'before-edit\n');


let call = await client.callTool({ name: 'write', arguments: { path: 'created.txt', content: 'created-by-mcp\n' } });
assert.match(call.structuredContent.checkpoint_id, /^chk_/);
let restore = await client.callTool({ name: 'restore_checkpoint', arguments: { checkpoint_id: call.structuredContent.checkpoint_id } });
assert.equal(restore.isError, undefined);
await assert.rejects(fs.access(path.join(mcpRoot, 'created.txt')));

call = await client.callTool({ name: 'edit', arguments: { path: 'edit.txt', old_text: 'before-edit', new_text: 'after-edit' } });
assert.match(call.structuredContent.checkpoint_id, /^chk_/);
await client.callTool({ name: 'restore_checkpoint', arguments: { checkpoint_id: call.structuredContent.checkpoint_id } });
assert.equal(await fs.readFile(path.join(mcpRoot, 'edit.txt'), 'utf8'), 'before-edit\n');

const patch = ['diff --git a/patch.txt b/patch.txt','--- a/patch.txt','+++ b/patch.txt','@@ -1 +1 @@','-before-patch','+after-patch',''].join('\n');
call = await client.callTool({ name: 'apply_patch', arguments: { patch } });
assert.match(call.structuredContent.checkpoint_id, /^chk_/);
await client.callTool({ name: 'restore_checkpoint', arguments: { checkpoint_id: call.structuredContent.checkpoint_id } });
assert.equal(await fs.readFile(path.join(mcpRoot, 'patch.txt'), 'utf8'), 'before-patch\n');

// Preserve verified in-workspace hardlinks for edits and refuse Git patch
// operations whose replacement semantics cannot restore the link topology.
const linkedFile=path.join(mcpRoot,'linked.txt');
const linkedAlias=path.join(mcpRoot,'linked-alias.txt');
await fs.writeFile(linkedFile,'linked-before'+'\n');
await fs.link(linkedFile,linkedAlias);
const linkedIdentity=await fs.lstat(linkedFile,{bigint:true});
try {
  const linkedPatch=['diff --git a/linked.txt b/linked.txt','--- a/linked.txt','+++ b/linked.txt','@@ -1 +1 @@','-linked-before','+linked-after',''].join('\n');
  const refused=await client.callTool({name:'apply_patch',arguments:{patch:linkedPatch}});
  assert.equal(refused.isError,true);
  assert.match(JSON.stringify(refused),/hard-linked|hardlink/i);
  assert.equal(await fs.readFile(linkedAlias,'utf8'),'linked-before\n');
  const edited=await client.callTool({name:'edit',arguments:{path:'linked.txt',old_text:'linked-before',new_text:'linked-after'}});
  assert.match(edited.structuredContent?.checkpoint_id??'',/^chk_/);
  assert.equal(await fs.readFile(linkedAlias,'utf8'),'linked-after\n');
  const restored=await client.callTool({name:'restore_checkpoint',arguments:{checkpoint_id:edited.structuredContent.checkpoint_id}});
  assert.equal(restored.isError,undefined,JSON.stringify(restored));
  assert.equal(await fs.readFile(linkedAlias,'utf8'),'linked-before\n');
} finally {
  const a=await fs.lstat(linkedFile,{bigint:true}), b=await fs.lstat(linkedAlias,{bigint:true});
  assert.ok(a.isFile()&&b.isFile()&&a.ino!==0n&&a.ino===linkedIdentity.ino&&a.dev===linkedIdentity.dev&&a.birthtimeNs===linkedIdentity.birthtimeNs&&b.ino===a.ino&&b.dev===a.dev&&b.birthtimeNs===a.birthtimeNs&&a.nlink===2n&&b.nlink===2n,'fixture hardlink ownership changed; retain');
  await fs.unlink(linkedAlias);
  assert.equal((await fs.lstat(linkedFile,{bigint:true})).nlink,1n);
}

const changeBeforeSha = createHash('sha256').update('before-change\n').digest('hex');
const changeArgs = { changes: [{ path: 'change.txt', content: 'after-change\n', expected_sha256: changeBeforeSha }], idempotency_key: 'checkpoint-replay' };
const prepared = await client.callTool({ name: 'prepare_change_set', arguments: changeArgs });
const equivalent = await client.callTool({ name: 'prepare_change_set', arguments: changeArgs });
if (!prepared.structuredContent?.change_set?.id) throw new Error(`prepare_change_set response: ${JSON.stringify(prepared)}`);
const changeSetId = prepared.structuredContent.change_set.id;
call = await client.callTool({ name: 'apply_change_set', arguments: { change_set_id: changeSetId } });
assert.match(call.structuredContent.checkpoint_id, /^chk_/);
const originalReceipt = call.structuredContent.operation.id;
const replay = await client.callTool({ name: 'apply_change_set', arguments: { change_set_id: equivalent.structuredContent.change_set.id } });
const replaySame = await client.callTool({ name: 'apply_change_set', arguments: { change_set_id: changeSetId } });
await client.callTool({ name: 'restore_checkpoint', arguments: { checkpoint_id: call.structuredContent.checkpoint_id } });
assert.equal(await fs.readFile(path.join(mcpRoot, 'change.txt'), 'utf8'), 'before-change\n');

for (const result of [replay, replaySame]) {
  assert.equal(result.structuredContent.operation.id, originalReceipt);
  assert.equal(result.structuredContent.checkpoint_id, undefined, 'replayed mutation created a new finalized checkpoint');
  assert.equal(result.structuredContent.replayed, true, 'replayed mutation not explicitly reported');
}

} finally { await client.close(); }
for(const afterSave of [false,true]){
  const file='restore-receipt-'+afterSave+'.txt';
  await fs.writeFile(path.join(root,file),'before\n');
  const captured=await createMutationCheckpoint({config,guard,workspace,store,paths:[file]});
  await fs.writeFile(path.join(root,file),'after\n');
  await finalizeMutationCheckpoint({config,guard,workspace,store,checkpointId:captured.id});
  const complete=operationManager.complete.bind(operationManager);
  let id;
  try{
    operationManager.complete=async(operationId,summary)=>{
      id=operationId;
      if(afterSave)await complete(operationId,summary);
      throw new Error('fixture receipt save interrupted');
    };
    await assert.rejects(()=>restoreCheckpoint({config,guard,workspace,store,operationManager,checkpointId:captured.id}),/was applied, but its receipt could not be completed/i);
  }finally{operationManager.complete=complete;}
  assert.equal(await fs.readFile(path.join(root,file),'utf8'),'before\n');
  assert.equal((await operationManager.status(id)).state,afterSave?'completed':'started');
  assert.equal((await store.get(workspace.id,captured.id)).state,'restored');
  if(!afterSave)await complete(id,{note:'fixture reconciliation'});
}
console.log('[checkpoints] verified restore survives pre/post receipt-save interruption');
console.log('checkpoints smoke passed');
