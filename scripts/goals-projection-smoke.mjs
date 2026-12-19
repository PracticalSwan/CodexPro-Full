import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { createScratch, removeScratch } from "../dist/scratchSafety.js";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { loadConfig } from "../dist/config.js";
import { PathGuard } from "../dist/guard.js";
import { OperationStore } from "../dist/operations/store.js";
import { OperationManager } from "../dist/operations/manager.js";
import { GoalStore } from "../dist/goals/store.js";
import { proposeGoal, approveGoal, startGoal, cancelGoal } from "../dist/goals/runner.js";
import { reviewGoal, projectGoal } from "../dist/goals/projection.js";
import { removeIsolatedExecution, sourceGitState } from "../dist/goals/isolation.js";
import { randomUUID } from "node:crypto";

const scratch=await createScratch();
const root=path.join(scratch.root,"source"),goalBase=path.join(scratch.root,"state");
await fs.mkdir(root); await fs.mkdir(goalBase);
let projectionFinished=false;
// Detached worker startup and state-store retries can take longer on hosted Windows.
// Wait for observed state, never assume completion or remove an active worktree.
async function awaitReviewBoundary(store,id,label) {
  const deadline=Date.now()+60000;
  let record;
  do {
    record=await store.require(id);
    if(["awaiting_review","failed","canceled"].includes(record.state)) break;
    if(Date.now()>=deadline) break;
    await new Promise(resolve=>setTimeout(resolve,100));
  } while(true);
  if(record.state!=="awaiting_review"){
    // A detached worker that died or never claimed is otherwise invisible
    // (stdio is ignored): dump the durable evidence so the CI log alone
    // shows whether the worker started, claimed, or never spawned.
    let evidence="";
    try{ evidence+=` schedulerClaim=${(await fs.readFile(path.join(goalBase,"locks",`${id}.scheduler.lock`),"utf8")).slice(0,600)}`; }
    catch(error){ evidence+=` schedulerClaim read failed: ${error.code??error.message}`; }
    try{ evidence+=` workerError=${(await fs.readFile(path.join(goalBase,"runtime",`${id}.worker-error.json`),"utf8")).slice(0,500)}`; }
    catch{ /* no startup failure recorded */ }
    try{ evidence+=` runtime=${(await fs.readFile(path.join(goalBase,"runtime",`${id}.json`),"utf8")).slice(0,600)}`; }
    catch(error){ evidence+=` runtime read failed: ${error.code??error.message}`; }
    try{ evidence+=` locks=[${(await fs.readdir(path.join(goalBase,"locks"))).join(",")}]`; }
    catch(error){ evidence+=` locks read failed: ${error.code??error.message}`; }
    try{ const wt=await fs.stat(path.join(goalBase,"worktrees",id)); evidence+=` worktree=${wt.isDirectory()?"present":"other"}`; }
    catch(error){ evidence+=` worktree=${error.code??error.message}`; }
    console.error(`[goals-projection] ${label} worker evidence:${evidence}`);
  }
  assert.equal(record.state,"awaiting_review",`${label}: ${record.error??JSON.stringify({state:record.state,tasks:record.tasks.map(task=>({id:task.id,state:task.state})),schedulerAlive:await store.schedulerOwnerAlive(id)})}`);
  const releaseDeadline=Date.now()+10000;
  while(await store.schedulerOwnerAlive(id)) {
    assert(Date.now()<releaseDeadline,`${label}: scheduler did not release ownership`);
    await new Promise(resolve=>setTimeout(resolve,100));
  }
  return record;
}
const operationDir=path.join(goalBase,"operations");
const git=(args)=>{const r=spawnSync("git",args,{cwd:root,encoding:"utf8"});if(r.status!==0)throw new Error(r.stderr||r.stdout);return r.stdout.trim();};
try {
  git(["init"]);
  await fs.writeFile(path.join(root,"base.txt"),"base\n");
  await fs.writeFile(path.join(root,"unrelated.txt"),"committed\n");
  git(["add","base.txt","unrelated.txt"]);
  git(["-c","user.email=goal@example.com","-c","user.name=Goal Smoke","commit","-m","base"]);
  await fs.writeFile(path.join(root,"unrelated.txt"),"user dirty\n");
  const workspace={id:"ws_goal_project",root:await fs.realpath(root),openedAt:new Date().toISOString()};
  const dirtyBefore=await sourceGitState(workspace);
  await fs.writeFile(path.join(root,"unrelated.txt"),"user dirty changed\n");
  const dirtyAfter=await sourceGitState(workspace);
  assert.notEqual(dirtyBefore.fingerprint,dirtyAfter.fingerprint,"dirty content change did not invalidate source fingerprint");
  await fs.writeFile(path.join(root,"unrelated.txt"),"user dirty\n");
  const config={...loadConfig(["--root",root,"--allow-root",root,"--bash","full","--tool-mode","full","--write","workspace"]),operationDir,goalDir:goalBase,goalsEnabled:true,maxGoalWorkers:2,maxGoalTasks:8};
  const guard=new PathGuard(config);
  const store=new GoalStore({baseDir:goalBase,maxGoals:8});
  const operations=new OperationManager(new OperationStore({baseDir:operationDir,maxReceipts:32}),workspace);
  const proposed=await proposeGoal(store,{workspace,title:"Project change",maxWorkers:1,tasks:[{id:"write",title:"write",kind:"command",command:'node -e "require(\'node:fs\').writeFileSync(\'goal.txt\',\'goal\\n\')"',dependsOn:[]}]},{maxTasks:8,maxWorkers:2});
  await approveGoal(store,proposed.id,proposed.fingerprint);
  await startGoal(config,store,workspace,proposed.id);
  const record=await awaitReviewBoundary(store,proposed.id,"projection");
  assert.equal(await fs.readFile(path.join(root,"unrelated.txt"),"utf8"),"user dirty\n");
  await assert.rejects(()=>fs.readFile(path.join(root,"goal.txt")),/ENOENT/);
  const review=await reviewGoal(config,guard,store,workspace,proposed.id);
  assert.equal(review.record.state,"awaiting_projection");
  assert(review.paths.includes("goal.txt"));
  const savedSource=path.join(scratch.root,"original-source");
  await fs.rename(root,savedSource); await fs.mkdir(root);
  await fs.writeFile(path.join(root,"goal.txt"),"replacement\n");
  try {
    await assert.rejects(()=>reviewGoal(config,new PathGuard(config),store,workspace,proposed.id),/workspace root identity/i);
    await assert.rejects(()=>projectGoal({config,guard,store,workspace,operationManager:operations,id:proposed.id,expectedSourceHead:record.sourceHead,expectedSourceFingerprint:record.sourceFingerprint,reviewFingerprint:review.reviewFingerprint,authorize:true}),/workspace root identity/i);
    assert.equal(await fs.readFile(path.join(root,"goal.txt"),"utf8"),"replacement\n");
  } finally {
    await fs.rename(root,path.join(scratch.root,"replacement-source")); await fs.rename(savedSource,root);
  }
  const release=await store.acquireScheduler(proposed.id);
  await assert.rejects(()=>cancelGoal(store,proposed.id),/projection.*progress/i);
  await release();
  await assert.rejects(()=>projectGoal({config,guard,store,workspace,operationManager:operations,id:proposed.id,expectedSourceHead:record.sourceHead,expectedSourceFingerprint:record.sourceFingerprint,reviewFingerprint:review.reviewFingerprint,authorize:false}),/authorize/i);
  for(const state of ["started","failed","completed"]){
    const replayOnly={execute:async()=>({receipt:{id:"op_fixture",state},reused:true})};
    await assert.rejects(()=>projectGoal({config,guard,store,workspace,operationManager:replayOnly,id:proposed.id,expectedSourceHead:record.sourceHead,expectedSourceFingerprint:record.sourceFingerprint,reviewFingerprint:review.reviewFingerprint,authorize:true}),/projection.*evidence/i);
    assert.equal((await store.require(proposed.id)).state,"awaiting_projection");
    await assert.rejects(()=>fs.readFile(path.join(root,"goal.txt")),/ENOENT/);
    assert.equal(await fs.readFile(path.join(record.isolation.root,"goal.txt"),"utf8"),"goal\n");
  }
  const projected=await projectGoal({config,guard,store,workspace,operationManager:operations,id:proposed.id,expectedSourceHead:record.sourceHead,expectedSourceFingerprint:record.sourceFingerprint,reviewFingerprint:review.reviewFingerprint,authorize:true});
  assert.equal(projected.state,"projected");
  assert.equal((await fs.readFile(path.join(root,"goal.txt"),"utf8")).replaceAll("\r\n","\n"),"goal\n");
  assert.equal(await fs.readFile(path.join(root,"unrelated.txt"),"utf8"),"user dirty\n");
  const status=git(["status","--short"]);
  assert(status.includes("unrelated.txt"));
  assert(status.includes("goal.txt"));
  assert.equal(git(["log","-1","--pretty=%s"]),"base");
  // GOAL-GUARD-01: a Goal's isolated worktree is protected runtime state in every profile.
  // Explicit Safe and Unrestricted must still run a task inside their own worktree.
  for (const [label, profileArgs] of [["safe", ["--access-profile","safe","--bash","safe"]], ["unrestricted", ["--access-profile","unrestricted","--bash","full"]]]) {
    const profileWorkspace={id:"ws_"+randomUUID().replaceAll("-","").slice(0,24),root:workspace.root,openedAt:workspace.openedAt};
    const profileConfig={...loadConfig(["--root",root,"--allow-root",root,...profileArgs,"--tool-mode","full","--write","workspace"]),operationDir,goalDir:goalBase,goalsEnabled:true,maxGoalWorkers:2,maxGoalTasks:8};
    const profileStore=new GoalStore({baseDir:path.join(goalBase,profileWorkspace.id),maxGoals:8});
    const profileGoal=await proposeGoal(profileStore,{workspace:profileWorkspace,title:`${label} worktree access`,tasks:[{id:"status",title:"status",kind:"command",command:"git status --short",dependsOn:[]}]});
    await approveGoal(profileStore,profileGoal.id,profileGoal.fingerprint);
    await startGoal(profileConfig,profileStore,profileWorkspace,profileGoal.id);
    const profileRecord=await awaitReviewBoundary(profileStore,profileGoal.id,label);
    await cancelGoal(profileStore,profileGoal.id);
    await removeIsolatedExecution(profileWorkspace,profileRecord.isolation,profileConfig);
  }
  projectionFinished=true;
  console.log("goals projection smoke passed");
} finally {
  if(projectionFinished) await removeScratch(scratch);
  else console.error("Retaining owned fixture for reconciliation because Goal completion was not verified:",scratch.root);
}
