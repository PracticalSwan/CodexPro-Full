import { spawn } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fixtureDir } from './smoke-fixtures.mjs';
import { loadConfig } from '../dist/config.js';
import { PathGuard, WorkspaceManager } from '../dist/guard.js';
import { sha256, editTextFile } from '../dist/fsOps.js';
import { OperationStore } from '../dist/operations/store.js';
import { OperationManager, assertCompletedReplay } from '../dist/operations/manager.js';
import { ResourceBudget, OperationBudgetError } from '../dist/operations/budget.js';
import { withWorkspaceLease } from '../dist/operations/locks.js';
import { prepareChangeSet, applyChangeSet, revertOperation } from '../dist/operations/changesets.js';

function assert(condition, message) {
  if (!condition) throw new Error(message);
}
async function rejects(fn, pattern, label) {
  try { await fn(); }
  catch (error) {
    if (pattern.test(String(error?.message ?? error))) return;
    throw new Error(`${label} failed for wrong reason: ${error?.message ?? error}`);
  }
  throw new Error(`${label} was accepted`);
}

class McpClient {
  constructor(args, env) {
    this.child = spawn('node', args, { cwd: path.resolve('.'), env });
    this.buffer = ''; this.nextId = 1; this.pending = new Map();
    this.child.stdout.on('data', (chunk) => this.onData(String(chunk)));
    this.child.stderr.on('data', (chunk) => process.stderr.write(chunk));
  }
  onData(chunk) {
    this.buffer += chunk;
    while (true) {
      const index = this.buffer.indexOf('\n'); if (index < 0) return;
      const line = this.buffer.slice(0,index).replace(/\r$/,''); this.buffer=this.buffer.slice(index+1); if(!line.trim()) continue;
      const msg=JSON.parse(line); const pending=this.pending.get(msg.id); if(!pending) continue;
      clearTimeout(pending.timer); this.pending.delete(msg.id); msg.error ? pending.reject(new Error(msg.error.message)) : pending.resolve(msg.result);
    }
  }
  request(method, params) {
    const id=this.nextId++; this.child.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n');
    return new Promise((resolve,reject)=>{ const timer=setTimeout(()=>reject(new Error(`timeout waiting for ${method}`)),15000); timer.unref(); this.pending.set(id,{resolve,reject,timer}); });
  }
  notify(method,params={}) { this.child.stdin.write(JSON.stringify({jsonrpc:'2.0',method,params})+'\n'); }
  async close(){ if(this.child.exitCode!==null||this.child.signalCode!==null) return; const exited=once(this.child,'exit'); this.child.kill('SIGTERM'); await exited; }
}

const root = await fixtureDir('codexpro-operation-');
const stateDir = await fixtureDir('codexpro-operation-state-');
const config = loadConfig(['--root', root, '--allow-root', root, '--write', 'workspace', '--tool-mode', 'full']);
const workspaces = new WorkspaceManager(config);
const workspace = workspaces.selectDefaultWorkspace();
const guard = new PathGuard(config);
const store = new OperationStore({ baseDir: stateDir, maxReceipts: 32 });
const manager = new OperationManager(store, workspace);
const intent = { path: 'demo.txt', content: 'first' };
const started = await manager.start({ kind: 'write', idempotencyKey: 'lost-response-1', intent });
assert(started.state === 'started' && !started.reused, 'new operation did not start');
const completed = await manager.complete(started.id, { paths: ['demo.txt'], bytes: 12, note: 'completed safely' });
assert(completed.state === 'completed', 'operation did not complete');
const recoveredManager = new OperationManager(new OperationStore({ baseDir: stateDir, maxReceipts: 32 }), workspace);
const replayed = await recoveredManager.start({ kind: 'write', idempotencyKey: 'lost-response-1', intent: {content:'first',path:'demo.txt'} });
assert(replayed.id === completed.id && replayed.state === 'completed' && replayed.reused, 'idempotency did not recover completed operation');
const recoveredStatus = await recoveredManager.status(completed.id);
assert(recoveredStatus?.state === 'completed', 'completed operation was not durable across manager recreation');
assert(/^[a-f0-9]{64}$/.test(recoveredStatus.intentHash), 'intent hash was not durable');
let mismatchRuns=0;
for(const conflicting of [{path:'demo.txt',content:'other'},{path:'other.txt',content:'first'}]){
  await rejects(()=>recoveredManager.execute({kind:'write',idempotencyKey:'lost-response-1',intent:conflicting},async()=>{mismatchRuns++;}),/idempotency key conflict/i,'conflicting retry');
}
assert(mismatchRuns===0,'conflicting retry executed');
let runs=0;
const same={kind:'write',idempotencyKey:'concurrent-retry',intent:{path:'concurrent.txt',content:'once'}};
const concurrent=await Promise.all([manager,recoveredManager].map(m=>m.execute(same,async()=>{runs++;await new Promise(r=>setTimeout(r,25));return 'once'})));
assert(runs===1 && concurrent[0].receipt.id===concurrent[1].receipt.id,'concurrent retry executed twice');
const failedRequest={kind:'write',idempotencyKey:'failed-retry',intent:{path:'failed.txt'}};
await rejects(()=>manager.execute(failedRequest,async()=>{throw Error('fixture failure')}),/fixture failure/,'first failure');
const failedReplay=await recoveredManager.execute(failedRequest,async()=>{throw Error('failed operation repeated')});
assert(failedReplay.replayed&&failedReplay.receipt.state==='failed','failed retry must preserve original failure');
assert(failedReplay.receipt.error?.message==='fixture failure','failed replay lost its recorded error summary');
await store.save({...completed,intentHash:undefined});
await rejects(()=>recoveredManager.start({kind:'write',idempotencyKey:'lost-response-1',intent}),/historical intent is unverified/i,'unbound legacy retry');
await store.save(completed);
// Honest replay gate: only a completed receipt may surface as an ordinary
// replay. A failed receipt must expose its recorded error and an unfinished
// (started) receipt must demand reconciliation; neither may look like success.
assertCompletedReplay(completed);
await rejects(()=>assertCompletedReplay(failedReplay.receipt),/recorded as failed.*fixture failure/i,'failed replay honesty');
await rejects(()=>assertCompletedReplay({...started,reused:true}),/still started.*reconcil/i,'started replay honesty');

const secretMarker = 'sk-test-secret-operation-marker-1234567890';
const sensitive = await manager.start({ kind: 'diagnostic' });
await manager.complete(sensitive.id, { note: `OPENAI_API_KEY=${secretMarker}`, paths: ['safe.txt'] });
const journalText = await readAllFiles(stateDir);
assert(!journalText.includes(secretMarker), 'operation journal persisted a raw secret');
assert(!journalText.includes('OPENAI_API_KEY='), 'operation journal persisted secret-bearing detail');

// Retention must never discard an unfinished operation under terminal churn.
const retentionStore=new OperationStore({baseDir:path.join(stateDir,'retention'),maxReceipts:8});
const retentionManager=new OperationManager(retentionStore,workspace);
const pending=await retentionManager.start({kind:'write',idempotencyKey:'pending',intent:{path:'pending.txt'}});
for(let i=0;i<12;i++){
  const receipt=await retentionManager.start({kind:'write',idempotencyKey:'churn-'+i,intent:{i}});
  await retentionManager.complete(receipt.id);
  await new Promise(r=>setTimeout(r,2));
}
assert((await retentionManager.status(pending.id))?.state==='started','retention pruned unfinished operation');
const pendingReplay=await retentionManager.start({kind:'write',idempotencyKey:'pending',intent:{path:'pending.txt'}});
assert(pendingReplay.id===pending.id&&pendingReplay.reused,'unfinished retry lost its original receipt');
await retentionManager.complete(pending.id);
await rejects(()=>retentionManager.start({kind:'write',idempotencyKey:'churn-0',intent:{i:0}}),/expired|retired/i,'expired retry evidence');
const restartedRetention=new OperationManager(new OperationStore({baseDir:retentionStore.baseDir,maxReceipts:8}),workspace);
await rejects(()=>restartedRetention.start({kind:'write',idempotencyKey:'churn-0',intent:{i:0}}),/expired|retired/i,'expired retry after restart');

// Two separate runtimes share a store. Widen the lookup-to-save interval
// deliberately so process-local leases alone cannot satisfy this test.
const crossBase=path.join(stateDir,'cross-process');
const marker=path.join(root,'cross-process.marker');
const childSource=[
  'import fs from "node:fs/promises";',
  'import {OperationStore} from "./dist/operations/store.js";',
  'import {OperationManager} from "./dist/operations/manager.js";',
  'const [base,root,id,marker]=process.argv.slice(1);',
  'const store=new OperationStore({baseDir:base,maxReceipts:8});',
  'const find=store.findByIdempotencyHash.bind(store);',
  'store.findByIdempotencyHash=async(...args)=>{const result=await find(...args);await new Promise(r=>setTimeout(r,500));return result;};',
  'const manager=new OperationManager(store,{id,root});',
  'const result=await manager.execute({kind:"write",idempotencyKey:"cross-process",intent:{path:"marker"}},async()=>{await fs.appendFile(marker,"once;");});',
  'console.log(JSON.stringify({id:result.receipt.id,replayed:result.replayed}));'
].join(' ');
async function runCrossProcess(){
  const child=spawn(process.execPath,['--input-type=module','-e',childSource,crossBase,root,workspace.id,marker],{stdio:['ignore','pipe','pipe']});
  let out='',err='';
  child.stdout.on('data',d=>out+=d);
  child.stderr.on('data',d=>err+=d);
  const [code]=await once(child,'close');
  assert(code===0,'cross-process worker failed: '+err);
  return JSON.parse(out);
}
const cross=await Promise.all([runCrossProcess(),runCrossProcess()]);
assert(cross[0].id===cross[1].id&&cross.filter(x=>x.replayed).length===1,'cross-process admission executed twice');
assert(await fs.readFile(marker,'utf8')==='once;','cross-process mutation marker duplicated');
const unfinished=[];
const capacityStore=new OperationStore({baseDir:path.join(stateDir,'capacity'),maxReceipts:8});
const capacityManager=new OperationManager(capacityStore,workspace);
for(let i=0;i<8;i++) unfinished.push(await capacityManager.start({kind:'write',idempotencyKey:'capacity-'+i,intent:{i}}));
await rejects(()=>capacityManager.start({kind:'write'}),/unfinished operation receipt capacity/i,'unfinished capacity');
assert((await capacityManager.start({kind:'write',idempotencyKey:'capacity-0',intent:{i:0}})).id===unfinished[0].id,'capacity blocked recovery');
await capacityManager.complete(unfinished[0].id);
assert((await capacityManager.start({kind:'write'})).state==='started','terminal transition did not release capacity');
const corruptDir=path.join(stateDir,'corrupt');
const corruptStore=new OperationStore({baseDir:corruptDir,maxReceipts:8});
const corruptManager=new OperationManager(corruptStore,workspace);
const corrupt=await corruptManager.start({kind:'write',idempotencyKey:'corrupt',intent:{i:1}});
await fs.writeFile(path.join(corruptDir,workspace.id,corrupt.id+'.json'),'broken');
await rejects(()=>corruptManager.start({kind:'write',idempotencyKey:'corrupt',intent:{i:1}}),/JSON|Unexpected token/i,'malformed receipt retry');
await corruptStore.save(corrupt);
await corruptStore.save({...corrupt,id:corrupt.id+'-duplicate'});
await rejects(()=>corruptManager.start({kind:'write',idempotencyKey:'corrupt',intent:{i:1}}),/Conflicting idempotency receipts/i,'duplicate receipt retry');
await fs.writeFile(path.join(retentionStore.baseDir,workspace.id,'.retired-keys'),'{}');
await rejects(()=>restartedRetention.start({kind:'write',idempotencyKey:'unseen',intent:{i:0}}),/malformed retired/i,'malformed retired evidence');

const budget = new ResourceBudget({ maxBytes: 10, maxItems: 2, maxDurationMs: 1000 });
budget.consumeBytes(8);
let budgetReason = '';
try { budget.consumeBytes(3); }
catch (error) {
  assert(error instanceof OperationBudgetError, 'budget exhaustion used wrong error type');
  budgetReason = error.reason;
}
assert(budgetReason === 'bytes_exhausted', `unexpected budget reason: ${budgetReason}`);

let active = 0;
let peak = 0;
const locked = (resources, delay) => withWorkspaceLease(workspace.id, resources, async () => {
  active += 1;
  peak = Math.max(peak, active);
  await new Promise((resolve) => setTimeout(resolve, delay));
  active -= 1;
});
await Promise.race([
  Promise.all([locked(['b', 'a'], 40), locked(['a', 'b'], 10)]),
  new Promise((_, reject) => setTimeout(() => reject(new Error('workspace leases deadlocked')), 2000))
]);
assert(peak === 1, `overlapping workspace leases ran concurrently (peak=${peak})`);
await fs.writeFile(path.join(root, 'a.txt'), 'alpha\n');
await fs.writeFile(path.join(root, 'b.txt'), 'bravo\n');
// Nested calls borrow the parent's complete lock set. Sibling critical
// sections must not run concurrently under that inherited ownership.
active=0;peak=0;
await withWorkspaceLease(workspace.id,['nested'],async()=>{
  await Promise.all([locked(['nested'],30),locked(['nested'],10)]);
});
assert(peak===1,'parallel nested lease siblings overlapped');
let unblockDetached,detached;
const detachedGate=new Promise(r=>unblockDetached=r);
await withWorkspaceLease(workspace.id,['expired'],async()=>{
  detached=(async()=>{await detachedGate;return locked(['expired'],15);})();
});
let activeEntered,releaseActive;
const entered=new Promise(r=>activeEntered=r);
const activeGate=new Promise(r=>releaseActive=r);
active=0;peak=0;
const competitor=withWorkspaceLease(workspace.id,['expired'],async()=>{
  active++;peak=Math.max(peak,active);activeEntered();
  await activeGate;active--;
});
await entered;unblockDetached();
await new Promise(r=>setTimeout(r,35));releaseActive();
await Promise.all([competitor,detached]);
assert(peak===1,'expired inherited lease bypassed current owner');
await withWorkspaceLease(workspace.id,['nested'],async()=>{
  await withWorkspaceLease(workspace.id,['nested'],async()=>{});
  await rejects(()=>withWorkspaceLease(workspace.id,['aaa'],async()=>{}),/ordering/i,'nested lower resource');
  await rejects(()=>withWorkspaceLease(workspace.id,['nested'],async()=>{throw Error('nested failure');}),/nested failure/,'nested failure');
  await withWorkspaceLease(workspace.id,['nested'],async()=>{});
});
active=0;peak=0;
await Promise.all([locked(['independent-a'],30),locked(['independent-b'],30)]);
assert(peak===2,'independent top-level resources serialized');
let childFinished=false;
await withWorkspaceLease(workspace.id,['drain'],async()=>{
  void withWorkspaceLease(workspace.id,['drain'],async()=>{await new Promise(r=>setTimeout(r,30));childFinished=true;});
});
assert(childFinished,'parent released borrowed ownership before admitted child settled');

const alphaSha = sha256('alpha\n');
const bravoSha = sha256('bravo\n');
const stalePrepared = await prepareChangeSet({
  operationManager: manager,
  config,
  guard,
  workspace,
  idempotencyKey: 'changeset-stale',
  changes: [
    { path: 'a.txt', content: 'alpha-2\n', expectedSha256: alphaSha },
    { path: 'b.txt', content: 'bravo-2\n', expectedSha256: bravoSha }
  ]
});
assert(stalePrepared.paths.length === 2, 'change set did not prepare both files');
await fs.writeFile(path.join(root, 'b.txt'), 'user-edit\n');
await rejects(() => applyChangeSet(stalePrepared.id), /stale|changed|sha/i, 'stale change set');
assert(await fs.readFile(path.join(root, 'a.txt'), 'utf8') === 'alpha\n', 'stale transaction partially modified first file');
assert(await fs.readFile(path.join(root, 'b.txt'), 'utf8') === 'user-edit\n', 'stale transaction overwrote user edit');

const currentBSha = sha256('user-edit\n');
const appliedPrepared = await prepareChangeSet({
  operationManager: manager,
  config,
  guard,
  workspace,
  idempotencyKey: 'changeset-apply',
  changes: [
    { path: 'a.txt', content: 'alpha-3\n', expectedSha256: alphaSha },
    { path: 'b.txt', content: 'bravo-3\n', expectedSha256: currentBSha }
  ]
});
const identicalPrepared=await prepareChangeSet({operationManager:manager,config,guard,workspace,idempotencyKey:'changeset-apply',changes:[
  {path:'a.txt',content:'alpha-3\n',expectedSha256:alphaSha},{path:'b.txt',content:'bravo-3\n',expectedSha256:currentBSha}
]});
const conflictPrepared=await prepareChangeSet({operationManager:manager,config,guard,workspace,idempotencyKey:'changeset-apply',changes:[{path:'a.txt',content:'different\n',expectedSha256:alphaSha}]});
const applied = await applyChangeSet(appliedPrepared.id);
const identicalReplay=await applyChangeSet(identicalPrepared.id);
assert(identicalReplay.id===applied.id&&identicalReplay.reused,'equivalent prepared change did not replay');
const {getPreparedChangeSet:preparedStatus,workspaceForRevertOperation}=await import('../dist/operations/changesets.js');
assert(preparedStatus(identicalPrepared.id)?.state==='prepared','historical receipt falsely marked another prepared object applied');
assert(preparedStatus(identicalPrepared.id)?.operationId===undefined,'historical receipt was rebound');
await rejects(()=>applyChangeSet(conflictPrepared.id),/idempotency key conflict/i,'conflicting prepared change');
assert(workspaceForRevertOperation(applied.id)===workspace.id,'authoritative revert association lost');
assert(applied.state === 'completed', 'change set did not complete');
assert(await fs.readFile(path.join(root, 'a.txt'), 'utf8') === 'alpha-3\n', 'change set did not update a.txt');
assert(await fs.readFile(path.join(root, 'b.txt'), 'utf8') === 'bravo-3\n', 'change set did not update b.txt');
const appliedReplay = await applyChangeSet(appliedPrepared.id);
assert(appliedReplay.id === applied.id && appliedReplay.reused, 'change set retry did not return existing receipt');
await fs.writeFile(path.join(root, 'a.txt'), 'later-user-edit\n');
await rejects(() => revertOperation(applied.id), /stale|changed|hash/i, 'revert over later user edit');
assert(await fs.readFile(path.join(root, 'a.txt'), 'utf8') === 'later-user-edit\n', 'failed revert overwrote later user edit');

await fs.writeFile(path.join(root, 'a.txt'), 'revert-base\n');
const revertPrepared = await prepareChangeSet({
  operationManager: manager,
  config,
  guard,
  workspace,
  idempotencyKey: 'changeset-revert',
  changes: [{ path: 'a.txt', content: 'revert-after\n', expectedSha256: sha256('revert-base\n') }]
});
const revertApplied = await applyChangeSet(revertPrepared.id);
const reverted = await revertOperation(revertApplied.id);
assert(reverted.state === 'completed' && reverted.kind === 'revert', 'revert did not produce a completed receipt');
assert(await fs.readFile(path.join(root, 'a.txt'), 'utf8') === 'revert-base\n', 'revert did not restore prior file text');

// A redirected parent with matching bytes is not the target that was applied.
const redirectParent = path.join(root, 'revert-parent');
const savedParent = path.join(root, 'revert-parent-original');
const otherParent = path.join(root, 'revert-parent-other');
await fs.mkdir(redirectParent);
await fs.mkdir(otherParent);
await fs.writeFile(path.join(redirectParent, 'same.txt'), 'original\n');
await fs.writeFile(path.join(otherParent, 'same.txt'), 'applied\n');
const redirectPrepared = await prepareChangeSet({
  operationManager: manager, config, guard, workspace,
  changes: [{ path: 'revert-parent/same.txt', content: 'applied\n', expectedSha256: sha256('original\n') }]
});
const redirectApplied = await applyChangeSet(redirectPrepared.id);
await fs.rename(redirectParent, savedParent);
let redirectLinked = false;
try {
  await fs.symlink(otherParent, redirectParent, process.platform === 'win32' ? 'junction' : 'dir');
  redirectLinked = true;
  await rejects(() => revertOperation(redirectApplied.id), /stale|changed|identity|target|symlink/i, 'revert through redirected parent');
  assert(await fs.readFile(path.join(otherParent, 'same.txt'), 'utf8') === 'applied\n', 'revert modified a different file with matching bytes');
} finally {
  if (redirectLinked) {
    assert((await fs.lstat(redirectParent)).isSymbolicLink(), 'redirect fixture identity changed');
    await fs.unlink(redirectParent);
  }
  await fs.rename(savedParent, redirectParent);
}
assert(await fs.readFile(path.join(redirectParent, 'same.txt'), 'utf8') === 'applied\n', 'revert unexpectedly modified original target');

// Reject aliases of one canonical destination rather than preparing conflicting edits.
const duplicateAlias = path.join(root, 'duplicate-alias');
await fs.symlink(redirectParent, duplicateAlias, process.platform === 'win32' ? 'junction' : 'dir');
try {
  await rejects(() => prepareChangeSet({
    operationManager: manager, config, guard, workspace,
    changes: [
      { path: 'revert-parent/same.txt', content: 'one\n', expectedSha256: sha256('applied\n') },
      { path: 'duplicate-alias/same.txt', content: 'two\n', expectedSha256: sha256('applied\n') }
    ]
  }), /duplicate|alias|symlink/i, 'duplicate canonical target');
} finally {
  assert((await fs.lstat(duplicateAlias)).isSymbolicLink(), 'duplicate alias fixture identity changed');
  await fs.unlink(duplicateAlias);
}

// Preserve verified sibling aliases, but refuse protected or unaccounted-for aliases.
const hardlinkDir = path.join(root, 'hardlink-fixture');
await fs.mkdir(hardlinkDir);
const hardlinkDirIdentity=await fs.lstat(hardlinkDir,{bigint:true});
const linkedFile = path.join(hardlinkDir, 'source.txt');
const siblingFile = path.join(hardlinkDir, 'alias.txt');
await fs.writeFile(linkedFile, 'base\n');
await fs.link(linkedFile, siblingFile);
const race = await Promise.allSettled([
  editTextFile(config, guard, workspace, 'hardlink-fixture/source.txt', 'base', 'first', {expectedSha256: sha256('base\n')}),
  editTextFile(config, guard, workspace, 'hardlink-fixture/alias.txt', 'base', 'second', {expectedSha256: sha256('base\n')})
]);
assert(race.filter(x => x.status === 'fulfilled').length === 1, 'verified hardlink alias edits did not serialize');
const linkedText = await fs.readFile(linkedFile, 'utf8');
assert(linkedText === await fs.readFile(siblingFile, 'utf8') && linkedText !== 'base\n', 'hardlink identity not preserved');
const blockedAlias = path.join(hardlinkDir, '.env');
await fs.link(linkedFile, blockedAlias);
await rejects(() => editTextFile(config, guard, workspace, 'hardlink-fixture/source.txt', linkedText, 'denied\n'), /blocked|hardlink/i, 'protected hardlink alias');
await fs.unlink(blockedAlias);
const externalAlias = path.join(stateDir, 'external-hardlink.txt');
await fs.link(linkedFile, externalAlias);
await rejects(() => editTextFile(config, guard, workspace, 'hardlink-fixture/source.txt', linkedText, 'denied\n'), /hardlink/i, 'external hardlink alias');
assert(await fs.readFile(externalAlias, 'utf8') === linkedText, 'external hardlink content changed');
await fs.unlink(externalAlias);
await rejects(() => prepareChangeSet({operationManager: manager, config, guard, workspace, changes: [{path: 'hardlink-fixture/source.txt', content: 'denied\n', expectedSha256: sha256(linkedText)}]}), /unsafe|hardlink/i, 'transaction with hardlinks');

// Remove only the deliberately created sibling hardlink after verifying its
// exact fixture identity. The generic scratch remover must still reject links.
const hardlinkParentNow=await fs.lstat(hardlinkDir,{bigint:true});
const linkSourceNow=await fs.lstat(linkedFile,{bigint:true});
const linkAliasNow=await fs.lstat(siblingFile,{bigint:true});
const sameObject=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.birthtimeNs===b.birthtimeNs;
assert(hardlinkParentNow.isDirectory()&&!hardlinkParentNow.isSymbolicLink()&&sameObject(hardlinkDirIdentity,hardlinkParentNow),'hardlink fixture parent changed');
assert(await fs.realpath(hardlinkDir)===path.join(await fs.realpath(root),'hardlink-fixture'),'hardlink fixture parent redirected');
assert(linkSourceNow.isFile()&&linkAliasNow.isFile()&&sameObject(linkSourceNow,linkAliasNow)&&linkSourceNow.nlink===2n&&linkAliasNow.nlink===2n,'hardlink fixture ownership changed');
await fs.unlink(siblingFile);
assert(await fs.lstat(siblingFile).catch(e=>e.code==='ENOENT'?null:Promise.reject(e))===null,'fixture alias retained');
assert((await fs.lstat(linkedFile,{bigint:true})).nlink===1n,'fixture source link count unexpected');

const sourceMarker = 'UNIQUE_SOURCE_CONTENT_MUST_NOT_PERSIST_93842';
await fs.writeFile(path.join(root, 'c.txt'), 'c-before\n');
const privacyPrepared = await prepareChangeSet({
  operationManager: manager,
  config,
  guard,
  workspace,
  idempotencyKey: 'changeset-privacy',
  changes: [{ path: 'c.txt', content: `${sourceMarker}\n`, expectedSha256: sha256('c-before\n') }]
});
await applyChangeSet(privacyPrepared.id);
const postJournal = await readAllFiles(stateDir);
assert(!postJournal.includes(sourceMarker), 'journal persisted change-set source content');
assert(Buffer.byteLength(postJournal, 'utf8') < 200_000, 'bounded journal exceeded expected test ceiling');

// Admission is exclusive even before the receipt is persisted. Cache pressure
// must not discard the winning object's preimages during apply or revert.
const gatedManager = new OperationManager(store,workspace);
const realStart = gatedManager.start.bind(gatedManager);
const boundedConfig = { ...config, maxOperationReceipts: 8 };
const gatedPrepared = await prepareChangeSet({operationManager:gatedManager,config:boundedConfig,guard,workspace,changes:[{path:'gated.txt',content:'gated\n'}]});
const holdAdmission = () => {
  let entered, release;
  const ready=new Promise(r=>{entered=r});
  const gate=new Promise(r=>{release=r});
  gatedManager.start=async input=>{entered();await gate;return realStart(input)};
  return {ready,release};
};
const fillCache=async prefix=>{
  for(let i=0;i<12;i++) await prepareChangeSet({operationManager:manager,config:boundedConfig,guard,workspace,changes:[{path:prefix+i+'.txt',content:'fixture'}]});
};
const applyGate=holdAdmission();
const applying=applyChangeSet(gatedPrepared.id);
await applyGate.ready;
try {
  await rejects(()=>applyChangeSet(gatedPrepared.id),/admission is in progress/i,'simultaneous admission');
  await fillCache('apply-pressure-');
  assert(preparedStatus(gatedPrepared.id)!==null,'active apply lost rollback data');
} finally {applyGate.release();}
const gatedApplied=await applying;
assert(gatedApplied.state==='completed','gated apply failed');
const revertGate=holdAdmission();
const reverting=revertOperation(gatedApplied.id);
await revertGate.ready;
try {
  await rejects(()=>revertOperation(gatedApplied.id),/operation is in progress/i,'simultaneous revert admission');
  await fillCache('revert-pressure-');
  assert(preparedStatus(gatedPrepared.id)!==null,'active revert lost rollback data');
} finally {revertGate.release();}
const gatedReverted=await reverting;
const gatedReplayed=await revertOperation(gatedApplied.id);
assert(gatedReverted.state==='completed'&&gatedReplayed.reused&&gatedReplayed.id===gatedReverted.id,'completed revert retry did not replay');
assert(await fs.stat(path.join(root,'gated.txt')).catch(e=>e.code==='ENOENT'?null:Promise.reject(e))===null,'gated revert left created file');
const interruptedPrepared=await prepareChangeSet({operationManager:manager,config,guard,workspace,changes:[{path:'interrupted.txt',content:'never'}]});
await rejects(()=>applyChangeSet(interruptedPrepared.id,{capture:async()=>{throw Error('capture interrupted')},finalize:async()=>{throw Error('unexpected finalize')}}),/capture interrupted/,'interrupted checkpoint capture');
const interruptedReplay=await applyChangeSet(interruptedPrepared.id);
assert(interruptedReplay.reused&&interruptedReplay.state==='failed','interrupted apply was repeated');
assert(await fs.stat(path.join(root,'interrupted.txt')).catch(e=>e.code==='ENOENT'?null:Promise.reject(e))===null,'failed capture mutated target');
let firstBoundedId = '';
for (let i = 0; i < 9; i += 1) {
  const prepared = await prepareChangeSet({
    operationManager: manager, config: boundedConfig, guard, workspace,
    changes: [{ path: `bounded-${i}.txt`, content: `value-${i}\n` }]
  });
  if (i === 0) firstBoundedId = prepared.id;
}
const { getPreparedChangeSet } = await import('../dist/operations/changesets.js');
assert(getPreparedChangeSet(firstBoundedId) === null, 'prepared change-set cache was not bounded');

const mcpStateDir = await fixtureDir('codexpro-operation-mcp-state-');
const mcpClient = new McpClient(['dist/stdio.js','--root',root,'--allow-root',root,'--write','workspace','--tool-mode','full'], {
  ...process.env, CODEXPRO_ROOT: root, CODEXPRO_ALLOWED_ROOTS: root, CODEXPRO_OPERATION_DIR: mcpStateDir, CODEXPRO_ALLOW_NO_HTTP_TOKEN: '1'
});
await mcpClient.request('initialize',{protocolVersion:'2024-11-05',capabilities:{},clientInfo:{name:'operation-smoke',version:'0.1.0'}});
mcpClient.notify('notifications/initialized');
const listed=await mcpClient.request('tools/list',{});
for (const name of ['operation_status','prepare_change_set','apply_change_set','revert_operation']) assert(listed.tools.some((tool)=>tool.name===name), `missing operation tool ${name}`);
const firstWrite=await mcpClient.request('tools/call',{name:'write',arguments:{path:'mcp-operation.txt',content:'one\n',idempotency_key:'mcp-write-1'}});
assert(firstWrite.structuredContent.operation?.state==='completed','write did not return completed operation receipt');
const secondWrite=await mcpClient.request('tools/call',{name:'write',arguments:{path:'./mcp-operation.txt',content:'one\n',overwrite:true,create_dirs:true,idempotency_key:'mcp-write-1'}});
assert(secondWrite.structuredContent.replayed===true,'identical write retry did not report replay');
const wrongWrite=await mcpClient.request('tools/call',{name:'write',arguments:{path:'mcp-operation.txt',content:'two\n',idempotency_key:'mcp-write-1'}});
assert(wrongWrite.isError===true && /idempotency key conflict/i.test(JSON.stringify(wrongWrite)),'different content was silently replayed');
const wrongPath=await mcpClient.request('tools/call',{name:'write',arguments:{path:'wrong-target.txt',content:'one\n',idempotency_key:'mcp-write-1'}});
assert(wrongPath.isError===true,'different target was silently replayed');
assert(await fs.stat(path.join(root,'wrong-target.txt')).catch(()=>null)===null,'conflicting retry created another file');
assert(await fs.readFile(path.join(root,'mcp-operation.txt'),'utf8')==='one\n','write retry duplicated mutation');
const opStatus=await mcpClient.request('tools/call',{name:'operation_status',arguments:{operation_id:firstWrite.structuredContent.operation.id}});
assert(opStatus.structuredContent.operation?.state==='completed','operation_status did not return durable receipt');
// Honest replay through a real tool: a reused key whose receipt is failed must
// surface the recorded failure as an error result instead of a success-shaped replay.
await mcpClient.request('tools/call',{name:'create_directory',arguments:{path:'mcp-operation.txt',idempotency_key:'mcp-create-failed'}});
const failedCreateReplay=await mcpClient.request('tools/call',{name:'create_directory',arguments:{path:'mcp-operation.txt',idempotency_key:'mcp-create-failed'}});
assert(failedCreateReplay.isError===true,'a replayed failed create_directory looked like success');
assert(/recorded as failed/.test(JSON.stringify(failedCreateReplay.structuredContent)),'a replayed failed create_directory lost its failure marker');
assert(/already exists and is not a directory/.test(JSON.stringify(failedCreateReplay.structuredContent)),'a replayed failed create_directory lost its recorded error');
await fs.writeFile(path.join(root,'mcp-tx.txt'),'base\n','utf8');
const txPrepared=await mcpClient.request('tools/call',{name:'prepare_change_set',arguments:{changes:[{path:'mcp-tx.txt',content:'changed\n',expected_sha256:sha256('base\n')}],idempotency_key:'mcp-tx-1'}});
const txId=txPrepared.structuredContent.change_set?.id;
assert(txId,'prepare_change_set did not return an id');
const txApplied=await mcpClient.request('tools/call',{name:'apply_change_set',arguments:{change_set_id:txId}});
assert(txApplied.structuredContent.operation?.state==='completed','apply_change_set did not complete through MCP');
assert(await fs.readFile(path.join(root,'mcp-tx.txt'),'utf8')==='changed\n','MCP transaction did not change file');
// Disk policy changes cannot silently authorize mutations under a stale snapshot.
const policyPath=path.join(root,'.codexpro-policy.json');
const revertPolicy=JSON.stringify({version:2,toolRules:[{action:'revert_operation',resource:'mcp-tx.txt',effect:'deny'}]});
const policyPrepared=await mcpClient.request('tools/call',{name:'prepare_change_set',arguments:{changes:[{path:'stale-policy-apply.txt',content:'never'}]}});
assert(policyPrepared.structuredContent.change_set?.id,'policy-change fixture preparation failed');
await fs.writeFile(policyPath,revertPolicy);
const policyApply=await mcpClient.request('tools/call',{name:'apply_change_set',arguments:{change_set_id:policyPrepared.structuredContent.change_set.id}});
assert(policyApply.isError===true && /policy snapshot.*changed/i.test(JSON.stringify(policyApply)),'stale prepared change set was admitted');
assert(await fs.stat(path.join(root,'stale-policy-apply.txt')).catch(()=>null)===null,'stale prepared change set mutated target');
const deniedRevert=await mcpClient.request('tools/call',{name:'revert_operation',arguments:{operation_id:txApplied.structuredContent.operation.id}});
const contentAfterDenied=await fs.readFile(path.join(root,'mcp-tx.txt'),'utf8');
assert(deniedRevert.isError===true && /policy snapshot.*changed/i.test(JSON.stringify(deniedRevert)), 'stale revert admission was not refused');
assert(contentAfterDenied==='changed\n','stale revert altered the target');
const stalePolicy=await mcpClient.request('tools/call',{name:'effective_policy',arguments:{}});
assert(stalePolicy.structuredContent.policy_snapshot.freshness==='changed','stale policy diagnostics unavailable');
const staleReceipt=await mcpClient.request('tools/call',{name:'operation_status',arguments:{operation_id:txApplied.structuredContent.operation.id}});
assert(staleReceipt.structuredContent.operation.state==='completed','historical receipt unavailable under stale policy');
const staleWrite=await mcpClient.request('tools/call',{name:'write',arguments:{path:'stale-policy.txt',content:'never'}});
assert(staleWrite.isError===true && await fs.stat(path.join(root,'stale-policy.txt')).catch(()=>null)===null,'stale policy permitted new write');
await fs.writeFile(policyPath,'{malformed');
const malformedWrite=await mcpClient.request('tools/call',{name:'write',arguments:{path:'stale-policy.txt',content:'never'}});
assert(malformedWrite.isError===true && /policy snapshot.*unavailable/i.test(JSON.stringify(malformedWrite)),'malformed current policy permitted write');
await fs.unlink(policyPath);
const failedWriteArgs={path:'mcp-operation.txt',content:'never\n',overwrite:false,idempotency_key:'mcp-failed-write'};
const failedWrite=await mcpClient.request('tools/call',{name:'write',arguments:failedWriteArgs});
const failedWriteReplay=await mcpClient.request('tools/call',{name:'write',arguments:failedWriteArgs});
const mcpStalePrepared=await mcpClient.request('tools/call',{name:'prepare_change_set',arguments:{changes:[{path:'mcp-operation.txt',content:'never\n',expected_sha256:sha256('one\n')}]}});
await fs.writeFile(path.join(root,'mcp-operation.txt'),'external\n');
const mcpStaleArgs={change_set_id:mcpStalePrepared.structuredContent.change_set.id};
const mcpStaleApply=await mcpClient.request('tools/call',{name:'apply_change_set',arguments:mcpStaleArgs});
const mcpStaleReplay=await mcpClient.request('tools/call',{name:'apply_change_set',arguments:mcpStaleArgs});
const txReverted=await mcpClient.request('tools/call',{name:'revert_operation',arguments:{operation_id:txApplied.structuredContent.operation.id}});
assert(txReverted.structuredContent.operation?.state==='completed','revert_operation did not complete through MCP');
assert(await fs.readFile(path.join(root,'mcp-tx.txt'),'utf8')==='base\n','MCP revert did not restore file');
await mcpClient.close();

// Independently prove exact rollback resource authorization under a current
// policy loaded at initialization, rather than relying on stale admission.
await fs.writeFile(policyPath,revertPolicy);
const exactPolicyClient = new McpClient(['dist/stdio.js','--root',root,'--allow-root',root,'--write','workspace','--tool-mode','full'], {
  ...process.env, CODEXPRO_ROOT: root, CODEXPRO_ALLOWED_ROOTS: root, CODEXPRO_OPERATION_DIR: mcpStateDir, CODEXPRO_ALLOW_NO_HTTP_TOKEN: '1'
});
try {
  await exactPolicyClient.request('initialize',{protocolVersion:'2024-11-05',capabilities:{},clientInfo:{name:'operation-policy-smoke',version:'0.1.0'}});
  exactPolicyClient.notify('notifications/initialized');
  const prepared=await exactPolicyClient.request('tools/call',{name:'prepare_change_set',arguments:{changes:[{path:'mcp-tx.txt',content:'exact-policy-after\n',expected_sha256:sha256('base\n')}]}});
  const applied=await exactPolicyClient.request('tools/call',{name:'apply_change_set',arguments:{change_set_id:prepared.structuredContent.change_set.id}});
  assert(applied.structuredContent.operation.state==='completed','current policy fixture apply failed');
  const denied=await exactPolicyClient.request('tools/call',{name:'revert_operation',arguments:{operation_id:applied.structuredContent.operation.id}});
  assert(denied.isError===true && /denied by workspace policy for resource mcp-tx.txt/i.test(JSON.stringify(denied)),'exact revert target authorization was not enforced');
  assert(await fs.readFile(path.join(root,'mcp-tx.txt'),'utf8')==='exact-policy-after\n','denied exact revert changed target');
  await fs.unlink(policyPath);
  try {
    const removed=await exactPolicyClient.request('tools/call',{name:'write',arguments:{path:'removed-policy.txt',content:'never'}});
    assert(removed.isError===true && /policy snapshot.*changed/i.test(JSON.stringify(removed)),'removed policy silently granted mutation admission');
    assert(await fs.stat(path.join(root,'removed-policy.txt')).catch(()=>null)===null,'removed policy permitted mutation');
  } finally {await fs.writeFile(policyPath,revertPolicy);}
  console.log('[operation] prepared change set and removed policy refused under stale snapshot');
} finally {
  await exactPolicyClient.close();
  await fs.unlink(policyPath);
}

const mutationBoundaryResults={revertDenied:deniedRevert.isError===true&&contentAfterDenied==='changed\n',writeReplayDenied:failedWrite.isError===true&&failedWriteReplay.isError===true,applyReplayDenied:mcpStaleApply.isError===true&&mcpStaleReplay.isError===true};
console.log('[operation] mutation boundaries',JSON.stringify(mutationBoundaryResults));
assert(Object.values(mutationBoundaryResults).every(Boolean),'structured mutation admission or replay boundary failed');
assert(await fs.readFile(path.join(root,'mcp-operation.txt'),'utf8')==='external\n','failed operation retry changed target');
console.log('[operation] path-specific revert authorization and failed mutation replay passed');

// A receipt-bookkeeping failure after an applied change must not record the change as failed.
{
  const bookkeeping = new OperationManager(store, workspace);
  const originalComplete = bookkeeping.complete.bind(bookkeeping);
  let refusedOnce = false;
  bookkeeping.complete = async (...args) => {
    if (!refusedOnce) { refusedOnce = true; throw new Error('fixture receipt store is busy'); }
    return originalComplete(...args);
  };
  const applied = { kind: 'fixture_applied', idempotencyKey: 'applied-unconfirmed-1', intent: { path: 'applied.txt' } };
  let unconfirmed;
  try {
    await bookkeeping.execute(applied, async () => ({ applied: true }));
    assert(false, 'an operation whose receipt could not be completed was reported as a plain success');
  } catch (error) { unconfirmed = error; }
  assert(/was applied, but its receipt could not be completed/i.test(String(unconfirmed?.message ?? unconfirmed)),
    `an applied operation reported the wrong failure: ${unconfirmed?.message ?? unconfirmed}`);
  assert((await bookkeeping.status(unconfirmed.operationId))?.state === 'started', 'an applied operation was recorded as failed');
  const retried = await bookkeeping.execute(applied, async () => { throw new Error('the change must not repeat'); });
  assert(retried.replayed && retried.receipt.id === unconfirmed.operationId && retried.receipt.state === 'started',
    'a retry must surface the unconfirmed receipt instead of repeating the change');
  await originalComplete(unconfirmed.operationId, { reconciled: true });
}

// A bookkeeping outage after native apply/revert must not undo verified effects
// or label them failed. Both pre-save and post-save receipt failures are tested.
for (const afterSave of [false,true]) {
  for (const action of ['apply','revert']) {
    const file='receipt-'+action+'-'+afterSave+'.txt';
    await fs.writeFile(path.join(root,file),'prior\n');
    const bookkeeping=new OperationManager(store,workspace);
    const prepared=await prepareChangeSet({operationManager:bookkeeping,config,guard,workspace,changes:[{path:file,content:'applied\n',expectedSha256:sha256('prior\n')}]});
    const originalApplied=action==='revert'?await applyChangeSet(prepared.id):null;
    const complete=bookkeeping.complete.bind(bookkeeping);
    let operationId;
    bookkeeping.complete=async(id,summary)=>{
      operationId=id;
      if(afterSave) await complete(id,summary);
      throw new Error('fixture receipt completion interrupted');
    };
    const run=()=>action==='apply'?applyChangeSet(prepared.id):revertOperation(originalApplied.id);
    await rejects(run,/was applied, but its receipt could not be completed/i,action+' uncertain receipt');
    const expected=action==='apply'?'applied\n':'prior\n';
    assert(await fs.readFile(path.join(root,file),'utf8')===expected,action+' receipt failure reversed verified native effects');
    const receipt=await bookkeeping.status(operationId);
    assert(receipt.state===(afterSave?'completed':'started'),action+' receipt failure falsely recorded failed state');
    const replay=await run();
    assert(replay.reused && replay.id===operationId && replay.state===receipt.state,action+' uncertain receipt repeated mutation');
    assert(await fs.readFile(path.join(root,file),'utf8')===expected,action+' retry changed target');
    if(!afterSave) await complete(operationId,{note:'fixture reconciliation'});
  }
}
console.log('[operation] apply/revert receipt uncertainty preserves verified native effects');
{
  const files=['partial-revert-a.txt','partial-revert-b.txt'];
  for(const file of files)await fs.writeFile(path.join(root,file),'before\n');
  const p=await prepareChangeSet({operationManager:manager,config,guard,workspace,changes:files.map(path=>({path,content:'after\n',expectedSha256:sha256('before\n')}))});
  const applied=await applyChangeSet(p.id);
  const open=fs.open;
  try {
    fs.open=async(file,flags,...args)=>{
      if(file===path.join(root,files[0]) && flags==='r+')throw new Error('fixture second restore interrupted');
      return open(file,flags,...args);
    };
    await rejects(()=>revertOperation(applied.id),/1 of 2 targets were verified restored before failure/,'partial revert evidence');
  } finally {fs.open=open;}
  assert(await fs.readFile(path.join(root,files[0]),'utf8')==='after\n','failed restore changed first target');
  assert(await fs.readFile(path.join(root,files[1]),'utf8')==='before\n','verified first restoration was lost');
  const replay=await revertOperation(applied.id);
  assert(replay.state==='failed'&&replay.reused,'partial revert was repeated or reported as completed');
}
console.log('[operation] partial revert preserves and reports actual verified effects');

console.log('✓ operation core smoke test passed');

async function readAllFiles(dir) {
  let out = '';
  for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out += await readAllFiles(full);
    else out += await fs.readFile(full, 'utf8');
  }
  return out;
}
