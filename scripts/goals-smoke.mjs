import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { createScratch, removeScratch } from "../dist/scratchSafety.js";
import path from "node:path";
import { GoalStore } from "../dist/goals/store.js";
import { proposeGoal, approveGoal, createGoalTaskExecutor, resumeGoal, startGoal, cancelGoal, pauseGoal } from "../dist/goals/runner.js";
import { taskPolicyFingerprint } from "../dist/taskStateOps.js";
import { loadConfig } from "../dist/config.js";
import { PathGuard } from "../dist/guard.js";
import { discoverTrustedChecks } from "../dist/checksOps.js";
import { OperationManager } from "../dist/operations/manager.js";
import { OperationStore } from "../dist/operations/store.js";
import { GoalScheduler } from "../dist/goals/scheduler.js";

const scratch = await createScratch();
const base = scratch.root;
const store = new GoalStore({ baseDir: base, maxGoals: 32 });
const workspace = { id: "ws_goal_smoke", root: base, openedAt: new Date().toISOString() };
try {
  const proposed = await proposeGoal(store, {
    workspace,
    title: "Build safely",
    summary: "deterministic smoke goal",
    maxWorkers: 2,
    tasks: [
      { id: "a", title: "first", kind: "command", command: "node -e \"process.exit(0)\"", dependsOn: [] },
      { id: "b", title: "second", kind: "command", command: "node -e \"process.exit(0)\"", dependsOn: ["a"] },
      { id: "c", title: "third", kind: "command", command: "node -e \"process.exit(0)\"", dependsOn: ["a"] }
    ]
  });
  assert.equal(proposed.state, "proposed");
  await assert.rejects(() => approveGoal(store, proposed.id, "bad"), /fingerprint/i);
  const approved = await approveGoal(store, proposed.id, proposed.fingerprint);
  assert.equal(approved.state, "approved");

  let active = 0; let maxActive = 0; const order = [];
  const scheduler = new GoalScheduler(store, async (goal, task) => {
    active += 1; maxActive = Math.max(maxActive, active); order.push(`start:${task.id}`);
    await new Promise((resolve) => setTimeout(resolve, task.id === "a" ? 30 : 10));
    active -= 1; order.push(`end:${task.id}`);
    return { ok: true, summary: `${task.id} ok` };
  }, { maxWorkers: 2 });
  const completed = await scheduler.runUntilBoundary(approved.id);
  assert.equal(completed.state, "awaiting_review");
  assert(maxActive <= 2);
  assert(order.indexOf("end:a") < order.indexOf("start:b"));
  assert(order.indexOf("end:a") < order.indexOf("start:c"));
  assert(completed.tasks.every((task) => task.state === "succeeded"));

  await assert.rejects(() => proposeGoal(store, {
    workspace, title: "cycle", tasks: [
      { id: "x", title: "x", kind: "command", command: "echo x", dependsOn: ["y"] },
      { id: "y", title: "y", kind: "command", command: "echo y", dependsOn: ["x"] }
    ]
  }), /cycle/i);
  await assert.rejects(() => proposeGoal(store, {
    workspace, title: "secret", tasks: [{ id: "s", title: "s", kind: "command", command: "OPENAI_API_KEY=sk-realSecretValue123456789", dependsOn: [] }]
  }), /secret/i);
  // Completed receipts mean the operation returned, not that its verification passed.
  const replayRoot = path.join(base, "replay-workspace");
  await fs.mkdir(replayRoot);
  await fs.writeFile(path.join(replayRoot,"package.json"),JSON.stringify({scripts:{test:"node -e \"process.exit(7)\""}}));
  const replayConfig = {...loadConfig(["--root",replayRoot,"--bash","full","--write","workspace"]),operationDir:path.join(base,"replay-operations")};
  const {captureWorkspaceRootIdentity}=await import("../dist/guard.js");
  const replayGoal = {...approved,workspaceRootIdentity:captureWorkspaceRootIdentity(workspace),isolation:{root:replayRoot,rootIdentity:captureWorkspaceRootIdentity({root:replayRoot}),createdAt:new Date().toISOString(),sourceHead:"fixture"}};
  const originalIsolation=path.join(base,"original-replay-workspace");
  await fs.rename(replayRoot,originalIsolation);
  await fs.mkdir(replayRoot);
  assert.throws(()=>createGoalTaskExecutor(replayConfig,store,replayGoal),/workspace root identity/i);
  assert.throws(()=>createGoalTaskExecutor(replayConfig,store,{...replayGoal,isolation:{...replayGoal.isolation,rootIdentity:undefined}}),/workspace root identity/i);
  await fs.rename(replayRoot,path.join(base,"replacement-replay-workspace"));
  await fs.rename(originalIsolation,replayRoot);
  const execute = createGoalTaskExecutor(replayConfig,store,replayGoal);
  const command = {id:"failed-command",kind:"command",command:"exit 7",state:"pending",title:"failure",dependsOn:[]};
  const failed = await execute(replayGoal,command);
  const repeated = await execute(replayGoal,command);
  assert.equal(failed.ok,false);
  assert.equal(repeated.ok,false,"failed command receipt must not replay as success");
  assert.equal(repeated.operationId,failed.operationId);
  assert.equal(repeated.exitCode,7);
  const successful = {...command,id:"successful-command",command:"printf replay-fixture"};
  const success = await execute(replayGoal,successful);
  assert.equal(success.ok,true);
  const successReplay = await execute(replayGoal,successful);
  assert.equal(successReplay.ok,true);
  assert.equal(successReplay.operationId,success.operationId);
  const checks = await discoverTrustedChecks(replayConfig,new PathGuard(replayConfig),{id:replayGoal.id,root:replayRoot});
  const discovered = checks.find(c=>c.command==="npm test"||c.command==="npm run test");
  assert(discovered,"fixture test check missing");
  const check = {id:"failed-check",kind:"check",checkId:discovered.id,state:"pending",title:"check failure",dependsOn:[]};
  const firstCheck = await execute(replayGoal,check);
  const repeatedCheck = await execute(replayGoal,check);
  assert.equal(firstCheck.ok,false);
  assert.equal(repeatedCheck.ok,false,"failed check receipt must not replay as success");
  assert.equal(repeatedCheck.operationId,firstCheck.operationId);
  const ops = new OperationManager(new OperationStore({baseDir:replayConfig.operationDir}),{id:replayGoal.id,root:replayRoot});
  const legacy = await ops.start({kind:"goal_task_command",idempotencyKey:replayGoal.id+":legacy",intent:{command:command.command,timeoutMs:replayConfig.maxOperationDurationMs}});
  const legacyCompleted=await ops.complete(legacy.id,{exitCode:0,durationMs:1});
  const oldReplay = await execute(replayGoal,{...command,id:"legacy"});
  assert.equal(oldReplay.ok,false,"legacy receipt without termination evidence cannot prove success");
  await new OperationStore({baseDir:replayConfig.operationDir}).save({...legacyCompleted,intentHash:undefined});
  await assert.rejects(()=>execute(replayGoal,{...command,id:"legacy"}),/historical intent is unverified/i);
  for (const [suffix, evidence] of [
    ["legacy-normal", {exitCode:0,reason:"normal"}],
    ["cleanup-unknown", {exitCode:0,reason:"normal",exitObserved:true,cleanupUnverified:true}]
  ]) {
    const task={...command,id:suffix};
    const prior=await ops.start({kind:"goal_task_command",idempotencyKey:replayGoal.id+":"+suffix,intent:{command:task.command,timeoutMs:replayConfig.maxOperationDurationMs}});
    await ops.complete(prior.id,evidence);
    const replay=await execute(replayGoal,task);
    assert.equal(replay.ok,false,"unverified exit or cleanup cannot replay as Goal success");
    assert.equal(replay.operationId,prior.id);
  }
  const dockerGoal=await proposeGoal(store,{workspace,title:"Host-only Goal",tasks:[{id:"one",title:"one",kind:"command",command:"printf fixture",dependsOn:[]}]});
  await approveGoal(store,dockerGoal.id,dockerGoal.fingerprint);
  await assert.rejects(()=>startGoal({...replayConfig,executionBackend:"docker"},store,workspace,dockerGoal.id),/host.only|Docker.*not supported/i);
  assert.equal((await store.require(dockerGoal.id)).state,"approved");
  assert.equal((await store.require(dockerGoal.id)).isolation,undefined);
  const policySha = "a".repeat(64);
  const paused = await proposeGoal(store,{workspace,title:"Policy continuity",tasks:[{id:"one",title:"one",kind:"command",command:"printf fixture",dependsOn:[]}]});
  const releaseOwner = await store.acquireScheduler(paused.id);
  try {
    await store.update(paused.id,r=>({...r,state:"paused",control:"pause"}));
    await assert.rejects(()=>resumeGoal(store,paused.id,replayConfig,workspace,policySha),/policy|authorization/i);
    assert.equal((await store.require(paused.id)).state,"paused");
    await store.update(paused.id,r=>({...r,policyFingerprint:taskPolicyFingerprint(replayConfig,policySha),isolation:replayGoal.isolation}));
    for(const [config,ws,sha] of [
      [{...replayConfig,maxReadBytes:1024},workspace,policySha],
      [{...replayConfig,accessProfile:"full"},workspace,policySha],
      [replayConfig,workspace,"b".repeat(64)],
      [replayConfig,{...workspace,id:"ws_other"},policySha]
    ]) {
      await assert.rejects(()=>resumeGoal(store,paused.id,config,ws,sha),/policy|authorization|workspace/i);
      assert.equal((await store.require(paused.id)).state,"paused");
    }
    const resumed=await resumeGoal(store,paused.id,replayConfig,workspace,policySha);
    assert.equal(resumed.state,"running");
  } finally {
    await releaseOwner();
  }
  const racing=await proposeGoal(store,{workspace,title:"Claim boundary",tasks:[{id:"one",title:"one",kind:"command",command:"printf fixture",dependsOn:[]}]});
  await approveGoal(store,racing.id,racing.fingerprint);
  let updates=0, executions=0;
  const raceStore={
    acquireScheduler:store.acquireScheduler.bind(store),
    require:store.require.bind(store),
    update:async(id,mutate)=>{
      // Cancel under the actual record lock after readiness is read, before claim.
      if(++updates===2) await store.update(id,r=>({...r,control:"cancel",state:"canceled"}));
      return store.update(id,mutate);
    }
  };
  const canceled=await new GoalScheduler(raceStore,async()=>{executions++;return {ok:true,summary:"fixture"};}).runUntilBoundary(racing.id);
  assert.equal(canceled.state,"canceled");
  assert.equal(executions,0,"scheduler executed a task that never acquired its running claim");

  console.log("[goals] pending Goals survive prune; claims distinguish a reused PID; only the owner releases or writes");
  // prune must bound the store with terminal records only; a proposal awaiting approval is never evidence to evict.
  const bounded = new GoalStore({ baseDir: path.join(base, "bounded-goals"), maxGoals: 2 });
  const pendingRecord = (index, state, at) => ({ schemaVersion: 1, id: `goal_prune-${index}`, workspaceId: workspace.id, workspaceRoot: workspace.root,
    workspaceRootIdentity: captureWorkspaceRootIdentity(workspace), title: `prune ${index}`, state, control: "pause", fingerprint: "c".repeat(64), maxWorkers: 1, tasks: [],
    createdAt: at, updatedAt: at });
  const oldest = Date.now() - 60_000;
  for (const [index, state] of ["proposed", "proposed", "proposed", "canceled", "canceled", "canceled"].entries()) {
    await bounded.save(pendingRecord(index, state, new Date(oldest + index * 1_000).toISOString()));
  }
  for (const index of [0, 1, 2]) assert.equal((await bounded.require(`goal_prune-${index}`)).state, "proposed", "prune evicted a pending Goal");
  await assert.rejects(() => bounded.require("goal_prune-3"), /unknown goal id/i);
  for (const index of [4, 5]) assert.equal((await bounded.require(`goal_prune-${index}`)).state, "canceled");
  await assert.rejects(() => proposeGoal(bounded, { workspace, title: "Over capacity", tasks: [{ id: "one", title: "one", kind: "command", command: "printf fixture", dependsOn: [] }] }), /pending Goals/i);

  // A crashed owner's PID can be reused by an unrelated process; only the process start identity
  // tells an abandoned claim from a live one. The fixture process stands in for that reuser.
  const { spawn: spawnProcess } = await import("node:child_process");
  const { processStartIdentity } = await import("../dist/jobs/runner.js");
  const reused = spawnProcess(process.execPath, ["-e", "process.stdout.write('ready'); setTimeout(() => {}, 60000)"], { stdio: ["ignore", "pipe", "ignore"], windowsHide: true });
  try {
    await new Promise((resolve, reject) => {
      reused.stdout.once("data", resolve);
      reused.once("error", reject);
      reused.once("exit", () => reject(new Error("fixture process exited before it was ready")));
    });
    const identityRoot = path.join(base, "identity-goals");
    const identityStore = new GoalStore({ baseDir: identityRoot, maxGoals: 32, lockTimeoutMs: 300 });
    const staleGoal = await proposeGoal(identityStore, { workspace, title: "Reused PID", tasks: [{ id: "one", title: "one", kind: "command", command: "printf fixture", dependsOn: [] }] });
    const staleAt = new Date(Date.now() - 60_000).toISOString();
    const schedulerPath = identityStore.schedulerLockPath(staleGoal.id);
    const editLock = path.join(identityRoot, "locks", `${staleGoal.id}.edit.lock`);
    const abandoned = { pid: reused.pid, at: staleAt, startKey: "fixture:previous-process" };
    await fs.writeFile(schedulerPath, JSON.stringify(abandoned) + "\n");
    assert.equal(await identityStore.schedulerOwnerAlive(staleGoal.id), false, "a reused PID must not look like a live Goal scheduler");
    const reclaimed = await identityStore.acquireScheduler(staleGoal.id);
    await reclaimed();
    await fs.mkdir(editLock);
    await fs.writeFile(path.join(editLock, "owner.json"), JSON.stringify(abandoned));
    assert.equal((await identityStore.update(staleGoal.id, record => record)).id, staleGoal.id, "an abandoned record lock with a reused PID must be recoverable");
    // A live owner is never stolen, with or without a recorded identity.
    const liveIdentity = processStartIdentity(reused.pid);
    assert(liveIdentity, "fixture process start identity must be available");
    for (const owner of [{ pid: reused.pid, at: staleAt, startKey: liveIdentity }, { pid: reused.pid, at: staleAt }]) {
      await fs.mkdir(editLock, { recursive: true });
      await fs.writeFile(path.join(editLock, "owner.json"), JSON.stringify(owner));
      await assert.rejects(() => identityStore.update(staleGoal.id, record => record), /lock is busy/i);
      assert.equal(JSON.parse(await fs.readFile(path.join(editLock, "owner.json"), "utf8")).pid, reused.pid, "a live owner's record lock must not be stolen");
    }
    await fs.rm(editLock, { recursive: true, force: true });
    await fs.writeFile(schedulerPath, JSON.stringify({ pid: reused.pid, at: staleAt, startKey: liveIdentity }) + "\n");
    await assert.rejects(() => identityStore.acquireScheduler(staleGoal.id), /live owner/i);
    await fs.rm(schedulerPath, { force: true });
    // Only the owner removes its claim; a replaced claim belongs to the execution that now holds it.
    const claim = await identityStore.acquireScheduler(staleGoal.id);
    await fs.writeFile(schedulerPath, JSON.stringify({ pid: reused.pid, at: staleAt, startKey: "fixture:replacement" }) + "\n");
    await claim();
    assert.equal(JSON.parse(await fs.readFile(schedulerPath, "utf8")).pid, reused.pid, "release must not remove a replaced scheduler claim");
    await fs.rm(schedulerPath, { force: true });
    // A worker whose claim was replaced while its task ran must not write Goal state afterwards.
    const replaced = await proposeGoal(identityStore, { workspace, title: "Replaced worker", tasks: [{ id: "one", title: "one", kind: "command", command: "printf fixture", dependsOn: [] }] });
    await approveGoal(identityStore, replaced.id, replaced.fingerprint);
    let markStarted;
    const started = new Promise((resolve) => { markStarted = resolve; });
    const ghost = new GoalScheduler(identityStore, async () => {
      markStarted();
      await new Promise((resolve) => setTimeout(resolve, 500));
      return { ok: true, summary: "late result" };
    }).runUntilBoundary(replaced.id);
    await started;
    await fs.unlink(identityStore.schedulerLockPath(replaced.id));
    const successor = await identityStore.acquireScheduler(replaced.id);
    try {
      await assert.rejects(() => ghost, /ownership changed/i);
      const after = await identityStore.require(replaced.id);
      assert.equal(after.state, "running");
      assert.equal(after.tasks[0].state, "running", "a replaced worker recorded its late result");
    } finally { await successor(); }
  } finally { reused.kill(); }

  // A paused Goal keeps its worker for resume; polling must back off and must not rewrite the record.
  const waiting = await proposeGoal(store, { workspace, title: "Paused poll", tasks: [{ id: "one", title: "one", kind: "command", command: "printf fixture", dependsOn: [] }] });
  await approveGoal(store, waiting.id, waiting.fingerprint);
  await store.update(waiting.id, record => ({ ...record, state: "paused", control: "pause" }));
  let pausedWrites = 0;
  const countingStore = Object.create(store);
  countingStore.update = async (id, mutate, owned) => {
    const saved = await store.update(id, mutate, owned);
    if (saved.state === "paused" && saved.control === "pause") pausedWrites += 1;
    return saved;
  };
  const waits = [];
  // The timer only ends the loop if polling never backs off; it must not outlive the assertion.
  const resumeTimer = setTimeout(() => store.update(waiting.id, record => ({ ...record, state: "running", control: "run" })).catch(() => undefined), 1500);
  try {
    const resumed = await new GoalScheduler(countingStore, async () => ({ ok: true, summary: "resumed" }), {
      sleep: async (ms) => {
        waits.push(ms);
        if (waits.length === 4) await store.update(waiting.id, record => ({ ...record, state: "running", control: "run" }));
      }
    }).runUntilBoundary(waiting.id);
    assert.equal(resumed.state, "awaiting_review");
  } finally { clearTimeout(resumeTimer); }
  assert.deepEqual(waits, [100, 200, 400, 800], "paused polling must back off instead of spinning");
  assert.equal(pausedWrites, 1, "a paused Goal must not be rewritten on every poll");
  // A stored proposal must still match the immutable reviewed definition.
  const altered = await proposeGoal(store,{workspace,title:"Tampered proposal",tasks:[{id:"one",title:"one",kind:"command",command:"printf original"}]});
  await store.update(altered.id,r=>{r.tasks[0].command="printf different";return r;});
  const alteredDecision = await Promise.allSettled([approveGoal(store,altered.id,altered.fingerprint)]);

  // Cancel is cooperative at the active-task boundary, not proof of exit.
  const draining = await proposeGoal(store,{workspace,title:"Drain active task",tasks:[
    {id:"one",title:"one",kind:"command",command:"printf fixture"},
    {id:"two",title:"two",kind:"command",command:"printf never",dependsOn:["one"]}]});
  await approveGoal(store,draining.id,draining.fingerprint);
  let enter,release; const entered=new Promise(resolve=>{enter=resolve;});
  const gate=new Promise(resolve=>{release=resolve;});
  let ran=0;
  const running=new GoalScheduler(store,async()=>{ran++;enter();await gate;return {ok:true,summary:"observed fixture result",exitCode:0};}).runUntilBoundary(draining.id);
  let cancelState, pauseRefused;
  try {
    await Promise.race([entered,running.then(()=>{throw new Error("Goal settled before active fixture");})]);
    cancelState=await cancelGoal(store,draining.id);
    const pauseAttempt=await Promise.allSettled([pauseGoal(store,draining.id)]);
    pauseRefused=pauseAttempt[0].status==='rejected';
    if(!pauseRefused) await cancelGoal(store,draining.id);
  } finally {release();}
  const canceledAfterDrain=await running;

  // Old/unreadable claim content is not proof of abandoned ownership.
  const unknown = await proposeGoal(store,{workspace,title:"Unknown claim",tasks:[{id:"one",title:"one",kind:"command",command:"printf fixture"}]});
  const claimPath=store.schedulerLockPath(unknown.id);
  await fs.writeFile(claimPath,"", {flag:"wx"});
  const old=new Date(Date.now()-60000);await fs.utimes(claimPath,old,old);
  const unknownOwner=await store.schedulerOwnerAlive(unknown.id);
  const claimAttempt=await Promise.allSettled([store.acquireScheduler(unknown.id)]);
  if(claimAttempt[0].status==="fulfilled") await claimAttempt[0].value();
  assert.deepEqual({
    proposalRefused:alteredDecision[0].status==="rejected",
    cancelState:cancelState.state, cancelControl:cancelState.control,
    active:cancelState.tasks[0].state, pauseRefused, settled:canceledAfterDrain.state,
    evidence:canceledAfterDrain.tasks[0].verification?.summary,
    pending:canceledAfterDrain.tasks[1].state, ran, unknownOwner,
    claimRefused:claimAttempt[0].status==="rejected"
  },{
    proposalRefused:true,cancelState:"running",cancelControl:"cancel",active:"running",
    pauseRefused:true,settled:"canceled",evidence:"observed fixture result",pending:"canceled",ran:1,unknownOwner:true,claimRefused:true
  });
  // Replace a stale claim during its identity probe; the replacement must
  // never be removed based on the earlier owner's identity.
  const replacementGoal=await proposeGoal(store,{workspace,title:"Claim replacement race",tasks:[{id:"one",title:"one",kind:"command",command:"printf fixture"}]});
  const replacementPath=store.schedulerLockPath(replacementGoal.id);
  const ownKey=processStartIdentity(process.pid);
  assert(ownKey);
  const staleClaim={pid:2147483647,at:new Date(Date.now()-60000).toISOString(),startKey:"fixture:old-owner"};
  const newClaim={pid:process.pid,at:new Date().toISOString(),startKey:ownKey};
  await fs.writeFile(replacementPath,JSON.stringify(staleClaim));
  const fsSync=await import("node:fs");
  const contender=new GoalStore({baseDir:base,probe:{
    alive:pid=>{if(pid===staleClaim.pid){fsSync.writeFileSync(replacementPath,JSON.stringify(newClaim));return false;}return true;},
    startIdentity:pid=>pid===process.pid?ownKey:null
  }});
  const raced=await Promise.allSettled([contender.acquireScheduler(replacementGoal.id)]);
  if(raced[0].status==="fulfilled")await raced[0].value();
  const preservedClaim=await fs.readFile(replacementPath,"utf8").then(JSON.parse,()=>null);

  // A duplicate detached worker cannot mark the incumbent's record failed.
  const duplicate=await proposeGoal(store,{workspace,title:"Duplicate worker",tasks:[{id:"one",title:"one",kind:"command",command:"printf fixture"}]});
  await approveGoal(store,duplicate.id,duplicate.fingerprint);
  await store.update(duplicate.id,r=>({...r,state:"running",control:"run",isolation:replayGoal.isolation}));
  await store.saveRuntime(duplicate.id,{...replayConfig,accessProfile:"safe"});
  const incumbent=await store.acquireScheduler(duplicate.id);
  let duplicateState;
  try {
    const {spawnSync}=await import("node:child_process");
    const child=spawnSync(process.execPath,["dist/goals/worker.js","--goal-dir",base,"--goal-id",duplicate.id],{encoding:"utf8",timeout:12000,windowsHide:true});
    assert.equal(child.error,undefined);
    assert.equal(child.status,1);
    await incumbent.assertOwned();
    duplicateState=(await store.require(duplicate.id)).state;
  } finally {await incumbent();}
  assert.deepEqual({raceRefused:raced[0].status==="rejected",claim:preservedClaim,duplicateState},
    {raceRefused:true,claim:newClaim,duplicateState:"running"});
  console.log("[goals] replaced stale claim and duplicate detached worker refused without modifying the incumbent");
  // Reproduce replacement during record-lock recovery and a same-PID
  // successor appearing while the original mutation is in flight.
  const editGoal=await proposeGoal(store,{workspace,title:"Record lock replacement",tasks:[{id:"one",title:"one",kind:"command",command:"printf fixture"}]});
  const editPath=path.join(base,"locks",editGoal.id+".edit.lock");
  const ownerPath=path.join(editPath,"owner.json");
  await fs.mkdir(editPath);
  await fs.writeFile(ownerPath,JSON.stringify(staleClaim));
  const editContender=new GoalStore({baseDir:base,lockTimeoutMs:300,probe:{
    alive:pid=>{if(pid===staleClaim.pid){fsSync.writeFileSync(ownerPath,JSON.stringify(newClaim));return false;}return true;},
    startIdentity:pid=>pid===process.pid?ownKey:null
  }});
  const editRace=await Promise.allSettled([editContender.update(editGoal.id,r=>({...r,title:"unexpected recovered mutation"}))]);
  const editPreserved=await fs.readFile(ownerPath,"utf8").then(JSON.parse,()=>null);
  const editTitle=(await store.require(editGoal.id)).title;
  // This is our synthetic claim inside the receipt-owned fixture.
  if(editPreserved) {await fs.unlink(ownerPath);await fs.rmdir(editPath);}
  const replacementDuringUpdate=await Promise.allSettled([store.update(editGoal.id,async r=>{
    await fs.writeFile(ownerPath,JSON.stringify({...newClaim,nonce:"replacement-fixture"}));
    return {...r,title:"unexpected late mutation"};
  })]);
  const successorOwner=await fs.readFile(ownerPath,"utf8").then(JSON.parse,()=>null);
  assert.deepEqual({refused:editRace[0].status==="rejected",preserved:editPreserved,title:editTitle,
    lateRefused:replacementDuringUpdate[0].status==="rejected",successor:successorOwner?.nonce,
    finalTitle:(await store.require(editGoal.id)).title},
    {refused:true,preserved:newClaim,title:editGoal.title,lateRefused:true,successor:"replacement-fixture",finalTitle:editGoal.title});
  console.log("[goals] record-lock recovery and late-write replacement refused");
  // Actual separate Node processes contend for one confirmed dead owner's claim.
  const {execFile}=await import("node:child_process");
  const {promisify}=await import("node:util");
  const runChild=promisify(execFile);
  const nativeRoot=path.join(base,"native-edit-contention");
  const nativeStore=new GoalStore({baseDir:nativeRoot,lockTimeoutMs:4000});
  const nativeGoal=await proposeGoal(nativeStore,{workspace,title:"native",tasks:[{id:"one",title:"one",kind:"command",command:"printf fixture"}]});
  const nativeLock=path.join(nativeRoot,"locks",nativeGoal.id+".edit.lock");
  const identityUrl=new URL("../dist/processIdentity.js",import.meta.url).href;
  const storeUrl=new URL("../dist/goals/store.js",import.meta.url).href;
  const dead=await runChild(process.execPath,["--input-type=module","-e",`import {processStartIdentity} from ${JSON.stringify(identityUrl)}; console.log(JSON.stringify({pid:process.pid,startKey:processStartIdentity(process.pid)}));`],{timeout:15000,windowsHide:true});
  const deadOwner=JSON.parse(dead.stdout);
  assert(deadOwner.startKey);
  assert.throws(()=>process.kill(deadOwner.pid,0),{code:"ESRCH"});
  await fs.mkdir(nativeLock);
  await fs.writeFile(path.join(nativeLock,"owner.json"),JSON.stringify({...deadOwner,at:staleClaim.at}));
  const children=await Promise.allSettled(["A","B"].map(suffix=>runChild(process.execPath,["--input-type=module","-e",`import {GoalStore} from ${JSON.stringify(storeUrl)}; const store=new GoalStore({baseDir:${JSON.stringify(nativeRoot)},lockTimeoutMs:8000}); await store.update(${JSON.stringify(nativeGoal.id)},async r=>{await new Promise(resolve=>setTimeout(resolve,150));return {...r,title:r.title+${JSON.stringify(suffix)}}});`],{timeout:20000,windowsHide:true})));
  assert(children.every(result=>result.status==="fulfilled"),JSON.stringify(children));
  assert.match((await nativeStore.require(nativeGoal.id)).title,/^native(?:AB|BA)$/);
  await assert.rejects(fs.lstat(nativeLock),{code:"ENOENT"});
  // Unknown extra material makes stale claim recovery unsafe.
  await fs.mkdir(nativeLock);
  const nativeOwnerPath=path.join(nativeLock,"owner.json");
  await fs.writeFile(nativeOwnerPath,JSON.stringify({...deadOwner,at:staleClaim.at}));
  const extra=path.join(nativeLock,"unexpected.txt");
  await fs.writeFile(extra,"retain");
  await assert.rejects(()=>nativeStore.update(nativeGoal.id,r=>({...r,title:"unexpected"})),/ownership changed/i);
  assert.equal(await fs.readFile(extra,"utf8"),"retain");
  assert.equal(JSON.parse(await fs.readFile(nativeOwnerPath,"utf8")).pid,deadOwner.pid);
  assert.match((await nativeStore.require(nativeGoal.id)).title,/^native(?:AB|BA)$/);
  // These exact files were created above in the receipt-owned scratch directory.
  await fs.unlink(extra);await fs.unlink(nativeOwnerPath);await fs.rmdir(nativeLock);
  const cautiousStore=new GoalStore({baseDir:nativeRoot,lockTimeoutMs:250});
  for(const claim of ['{malformed',JSON.stringify({pid:deadOwner.pid,at:staleClaim.at}),JSON.stringify({...deadOwner,at:'invalid'}),JSON.stringify({...deadOwner,startKey:42,at:staleClaim.at})]){
    await fs.mkdir(nativeLock);
    await fs.writeFile(nativeOwnerPath,claim);
    await assert.rejects(()=>cautiousStore.update(nativeGoal.id,r=>({...r,title:'unexpected'})));
    assert.equal(await fs.readFile(nativeOwnerPath,'utf8'),claim);
    await fs.unlink(nativeOwnerPath);await fs.rmdir(nativeLock);
  }
  await fs.mkdir(nativeLock);
  const linkedClaim=JSON.stringify({...deadOwner,at:staleClaim.at});
  await fs.writeFile(nativeOwnerPath,linkedClaim);
  const ownerAlias=path.join(nativeRoot,'owner-witness.json');
  await fs.link(nativeOwnerPath,ownerAlias);
  try {
    await assert.rejects(()=>cautiousStore.update(nativeGoal.id,r=>({...r,title:'unexpected'})));
    assert.equal(await fs.readFile(nativeOwnerPath,'utf8'),linkedClaim);
    assert.equal(await fs.readFile(ownerAlias,'utf8'),linkedClaim);
  } finally {await fs.unlink(ownerAlias);await fs.unlink(nativeOwnerPath);await fs.rmdir(nativeLock);}
  assert.match((await nativeStore.require(nativeGoal.id)).title,/^native(?:AB|BA)$/);
  console.log('[goals] malformed, missing-identity and hard-linked claims retained');
  // Replace the claim during the final destination-stat await, after the temporary
  // record has been written and synced. Publication must refuse the stale writer.
  const nativeRecord=path.join(nativeRoot,"records",nativeGoal.id+".json");
  const beforeRecord=await fs.readFile(nativeRecord,"utf8");
  const replacement={pid:process.pid,at:new Date().toISOString(),startKey:ownKey,nonce:"final-persistence-successor"};
  const realLstat=fs.lstat;
  let tempObserved=false, replacedAtBoundary=false;
  try {
    fs.lstat=async(file,...args)=>{
      const stat=await realLstat(file,...args);
      if(String(file).startsWith(nativeRecord+".")&&String(file).endsWith(".tmp"))tempObserved=true;
      if(file===nativeRecord&&tempObserved&&!replacedAtBoundary){
        replacedAtBoundary=true;
        await fs.writeFile(nativeOwnerPath,JSON.stringify(replacement));
      }
      return stat;
    };
    const result=await Promise.allSettled([nativeStore.update(nativeGoal.id,r=>({...r,title:"stale final publication"}))]);
    assert(replacedAtBoundary,"final persistence injection did not run");
    assert.equal(result[0].status,"rejected");
    assert.equal(await fs.readFile(nativeRecord,"utf8"),beforeRecord,"lost owner published the stale record");
    assert.deepEqual(JSON.parse(await fs.readFile(nativeOwnerPath,"utf8")),replacement);
  } finally {fs.lstat=realLstat;}
  // This exact replacement is synthetic and receipt-owned; preserve it until
  // the preceding assertions have verified the refusal and its identity.
  await fs.unlink(nativeOwnerPath);await fs.rmdir(nativeLock);
  console.log("[goals] final native persistence boundary refuses replaced ownership");
  const realUnlink=fs.unlink;
  try {
    fs.unlink=async(file,...args)=>{if(file===nativeOwnerPath)throw new Error("fixture release interrupted");return realUnlink(file,...args);};
    await assert.rejects(()=>nativeStore.update(nativeGoal.id,r=>({...r,title:"persisted before release"})),/record update completed, but lock release could not be verified/i);
  } finally {fs.unlink=realUnlink;}
  assert.equal((await nativeStore.require(nativeGoal.id)).title,"persisted before release");
  assert.equal(JSON.parse(await fs.readFile(nativeOwnerPath,"utf8")).pid,process.pid);
  console.log("[goals] native competing stale-owner recovery, extra entry refusal and persisted release failure passed");
  console.log("[goals] proposal binding, cooperative cancellation and unknown claim refusal passed");
  console.log("goals smoke passed");
} finally {
  await removeScratch(scratch);
}
