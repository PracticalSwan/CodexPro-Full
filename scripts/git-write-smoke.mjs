import assert from "node:assert/strict";
import fs from "node:fs/promises"; import path from "node:path"; import { spawnSync } from "node:child_process";
import { createScratch, removeScratch } from "../dist/scratchSafety.js";
import { loadConfig } from "../dist/config.js"; import { PathGuard } from "../dist/guard.js"; import { OperationStore } from "../dist/operations/store.js"; import { OperationManager } from "../dist/operations/manager.js"; import { gitStage, gitCommit, gitPush } from "../dist/gitWriteOps.js";
import { preflightChanges } from "../dist/preflightOps.js";
const scratch=await createScratch(); const root=scratch.root; const op=path.join(root,".ops"); const run=(a)=>spawnSync("git",a,{cwd:root,encoding:"utf8"});
try {
 run(["init"]); run(["config","user.email","t@example.com"]); run(["config","user.name","T"]); await fs.writeFile(path.join(root,"a.txt"),"a\n"); run(["add","a.txt"]); run(["commit","-m","initial"]);
const head=run(["rev-parse","HEAD"]).stdout.trim(); const branch=run(["branch","--show-current"]).stdout.trim(); const config={...loadConfig(["--root",root,"--allow-root",root]),allowGitPush:false}; const ws={id:"ws_git_write",root,openedAt:new Date().toISOString()}; const guard=new PathGuard(config); const ops=new OperationManager(new OperationStore({baseDir:op,maxReceipts:32}),ws);
 await fs.writeFile(path.join(root,"a.txt"),"b\n"); await fs.writeFile(path.join(root,"other.txt"),"other\n");
 await assert.rejects(()=>gitStage(config,guard,ws,ops,{paths:[],expectedHead:head}),/explicit paths/i);
 const staged=await gitStage(config,guard,ws,ops,{paths:["a.txt"],expectedHead:head}); assert.deepEqual(staged.result?.stagedPaths,["a.txt"]);
 const bad=await gitStage(config,guard,ws,ops,{paths:["other.txt"],expectedHead:"0".repeat(40)}).catch(e=>e); assert.match(String(bad),/HEAD/i);
 const commit=await gitCommit(config,guard,ws,ops,{message:"change a",expectedHead:head,expectedBranch:branch,expectedStagedPaths:["a.txt"]}); assert(commit.result?.commit); assert.deepEqual(commit.result?.stagedPaths,["a.txt"]);
 await assert.rejects(()=>gitPush(config,guard,ws,ops,{remote:"origin",branch,expectedHead:commit.result.commit,expectedBranch:branch}),/disabled|opt-in/i);
 // Full staging must not recursively add protected descendants.
 const full={...loadConfig(["--root",root,"--access-profile","full","--write","workspace"]),operationDir:op,allowGitPush:false};
 const fullGuard=new PathGuard(full);
 const nextHead=commit.result.commit;
 await fs.mkdir(path.join(root,"dist"));
 await fs.writeFile(path.join(root,"dist/ordinary.txt"),"ordinary fixture");
 await fs.writeFile(path.join(root,"dist/.env"),"synthetic protected fixture");
 await assert.rejects(()=>gitStage(full,fullGuard,ws,ops,{paths:["dist"],expectedHead:nextHead}),/explicit.*file|directory/i);
 assert.equal(run(["diff","--cached","--name-only"]).stdout.trim(),"");
 const subRoot=path.join(root,"dist");
 const subConfig=loadConfig(["--root",subRoot,"--access-profile","full","--write","workspace"]);
 await assert.rejects(()=>gitStage(subConfig,new PathGuard(subConfig),{...ws,root:subRoot},ops,{paths:["ordinary.txt"],expectedHead:nextHead}),/exact.*repository root/i);
 await fs.writeFile(path.join(root,"dist/literal[1].txt"),"literal fixture");
 await fs.writeFile(path.join(root,"dist/literal1.txt"),"unrelated fixture");
 const ordinary=await gitStage(full,fullGuard,ws,ops,{paths:["dist/ordinary.txt","dist/literal[1].txt"],expectedHead:nextHead});
 assert.deepEqual(ordinary.result.stagedPaths.sort(),["dist/literal[1].txt","dist/ordinary.txt"]);
 const fullCommit=await gitCommit(full,fullGuard,ws,ops,{message:"ordinary fixture",expectedHead:nextHead,expectedBranch:branch,expectedStagedPaths:["dist/literal[1].txt","dist/ordinary.txt"]});
 assert(fullCommit.result?.commit);
 const approvedHead=fullCommit.result.commit;
 assert.equal(run(["rev-parse","HEAD"]).stdout.trim(),approvedHead);
 // Emulate pre-existing staged changes in the owned fixture.
 assert.equal(run(["add","--","dist/.env"]).status,0);
 await assert.rejects(()=>gitCommit(full,fullGuard,ws,ops,{message:"blocked fixture",expectedHead:approvedHead,expectedBranch:branch,expectedStagedPaths:["dist/.env"]}),/protected|blocked/i);
 assert.equal(run(["rev-parse","HEAD"]).stdout.trim(),approvedHead);
 // GIT-01: writes and preflight must honor the configured Git executable. A configured
 // executable that exists but is not Git must refuse cleanly without running PATH git
 // (a literally nonexistent configured path is already refused by config validation), and
 // stage/commit/preflight must complete when PATH contains no git at all.
 const whereGit=spawnSync(process.platform==="win32"?"where.exe":"/bin/sh",process.platform==="win32"?["git"]:["-c","command -v git"],{encoding:"utf8"});
 const realGit=String(whereGit.stdout??"").split(/\r?\n/).map(l=>l.trim()).find(Boolean); assert(realGit,"PATH git not found for configured-executable fixtures");
 {
  const lateHead=run(["rev-parse","HEAD"]).stdout.trim(); const cachedBefore=run(["diff","--cached","--name-only"]).stdout.trim();
  await fs.writeFile(path.join(root,"evidence.txt"),"evidence\n");
  const nodeCopy=path.join(root,"node-shim",`node-copy${process.platform==="win32"?".exe":""}`);
  await fs.mkdir(path.join(root,"node-shim"),{recursive:true}); await fs.copyFile(process.execPath,nodeCopy);
  if(process.platform!=="win32")await fs.chmod(nodeCopy,0o755);
  const shimConfig={...loadConfig(["--root",root,"--allow-root",root,"--git-executable",nodeCopy]),allowGitPush:false};
  await assert.rejects(()=>gitStage(shimConfig,new PathGuard(shimConfig),ws,ops,{paths:["evidence.txt"],expectedHead:lateHead}),/Cannot find module|rev-parse/i);
  assert.equal(run(["diff","--cached","--name-only"]).stdout.trim(),cachedBefore);
  const realConfig={...loadConfig(["--root",root,"--allow-root",root,"--git-executable",realGit]),allowGitPush:false};
  const decoyDir=path.join(root,"decoy-path"); await fs.mkdir(decoyDir);
  assert.equal(run(["reset"]).status,0); // drop the deliberately staged dist/.env from the section above
  await fs.writeFile(path.join(root,"shim-evidence.txt"),"configured evidence\n");
  const prevPath=process.env.PATH; let shimCommit=null;
  try {
   process.env.PATH=decoyDir;
   const shimStaged=await gitStage(realConfig,new PathGuard(realConfig),ws,ops,{paths:["shim-evidence.txt"],expectedHead:lateHead});
   assert.deepEqual(shimStaged.result?.stagedPaths,["shim-evidence.txt"]);
   shimCommit=await gitCommit(realConfig,new PathGuard(realConfig),ws,ops,{message:"configured git evidence",expectedHead:lateHead,expectedBranch:branch,expectedStagedPaths:["shim-evidence.txt"]});
   assert(shimCommit.result?.commit);
  } finally { process.env.PATH=prevPath; }
  assert.equal(run(["rev-parse","HEAD"]).stdout.trim(),shimCommit.result.commit);
  await fs.writeFile(path.join(root,"preflight-baseline.txt"),"benign baseline\n");
  assert.equal(run(["add","preflight-baseline.txt"]).status,0); assert.equal(run(["commit","-m","preflight baseline"]).status,0);
  await fs.writeFile(path.join(root,"preflight-baseline.txt"),"benign baseline\nsk-totallysynthetic0tokenvalue\n");
  let shimPreflight=null; const prevPath2=process.env.PATH;
  try { process.env.PATH=decoyDir; shimPreflight=await preflightChanges(realConfig,new PathGuard(realConfig),ws,{paths:["preflight-baseline.txt"]}); } finally { process.env.PATH=prevPath2; }
  assert(shimPreflight.issues.some(i=>i.kind==="secret"&&i.baseline==="HEAD"),"preflight must read the HEAD baseline through the configured Git executable");
 }
 // GIT-02: git_push must publish the asserted commit, not bind the remote name. The
 // configured executable is a copy of node; entry scripts named after the Git subcommands
 // in the repository cwd record each invocation and forward it to the real Git. The push
 // shim advances the branch after the caller's evidence was captured; the remote must
 // still receive exactly the asserted commit and the recorded refspec must bind it.
 const pushBin=path.join(root,"bin"); await fs.mkdir(pushBin,{recursive:true});
 const pathGit=path.join(pushBin,`git${process.platform==="win32"?".exe":""}`);
 await fs.copyFile(process.execPath,pathGit);
 if(process.platform!=="win32")await fs.chmod(pathGit,0o755);
 const pushLog=path.join(root,"git-shim-log.ndjson");
 const shimSource=`const child=require("node:child_process");const fs2=require("node:fs");const pth=require("node:path");const name=pth.basename(process.argv[1]);const rest=process.argv.slice(2);const log=process.env.CODEXPRO_GIT_SHIM_LOG;if(name==="push"&&process.env.CODEXPRO_GIT_SHIM_ADVANCE==="1"){const advanced=child.spawnSync(process.env.CODEXPRO_GIT_SHIM_REAL,["commit","--allow-empty","-m","late advance"],{cwd:__dirname,encoding:"utf8"});if(log)fs2.appendFileSync(log,JSON.stringify(["advance",advanced.status])+"\\n");}if(log)fs2.appendFileSync(log,JSON.stringify([name,...rest])+"\\n");const forwarded=child.spawnSync(process.env.CODEXPRO_GIT_SHIM_REAL,[name,...rest],{cwd:__dirname,encoding:"utf8",maxBuffer:16000000});process.stdout.write(forwarded.stdout??"");process.stderr.write(forwarded.stderr??"");process.exit(typeof forwarded.status==="number"?forwarded.status:1);`;
 for(const shimName of ["rev-parse","branch","push"])await fs.writeFile(path.join(root,shimName),shimSource);
 assert.equal(run(["reset"]).status,0); // keep the late-advance commit empty regardless of gate state
 const bareRemote=path.join(root,"remote-origin.git"); assert.equal(run(["init","--bare",bareRemote]).status,0);
 assert.equal(run(["remote","add","origin",bareRemote.replace(/\\/g,"/")]).status,0);
 const pushHead=run(["rev-parse","HEAD"]).stdout.trim();
 const pushConfig={...loadConfig(["--root",root,"--allow-root",root,"--git-executable",pathGit]),allowGitPush:true};
 process.env.CODEXPRO_GIT_SHIM_LOG=pushLog; process.env.CODEXPRO_GIT_SHIM_REAL=realGit; process.env.CODEXPRO_GIT_SHIM_ADVANCE="1";
 let pushResult=null;
 try {
  pushResult=await gitPush(pushConfig,guard,ws,ops,{remote:"origin",branch,expectedHead:pushHead,expectedBranch:branch});
 } finally {
  delete process.env.CODEXPRO_GIT_SHIM_LOG; delete process.env.CODEXPRO_GIT_SHIM_REAL; delete process.env.CODEXPRO_GIT_SHIM_ADVANCE;
 }
 assert(pushResult.result?.head===pushHead);
 let shimLogRaw=""; try { shimLogRaw=await fs.readFile(pushLog,"utf8"); } catch { assert.fail("git_push never ran the fixture git shim; no shim log at "+pushLog); }
 const shimLog=shimLogRaw.trim().split(/\r?\n/).map(l=>JSON.parse(l));
 const pushIdx=shimLog.findIndex(e=>e[0]==="push"); const advanceIdx=shimLog.findIndex(e=>e[0]==="advance");
 assert(pushIdx>=0,"git_push did not run the fixture git shim: "+JSON.stringify(shimLog));
 assert(advanceIdx>=0&&advanceIdx<pushIdx,"the branch did not advance before the push ran: "+JSON.stringify(shimLog));
 assert.equal(shimLog[advanceIdx][1],0,"the late-advance commit failed: "+JSON.stringify(shimLog));
 assert.equal(shimLog[pushIdx][3],`${pushHead}:refs/heads/${branch}`,"git_push must push the asserted commit, not the remote name: "+JSON.stringify(shimLog[pushIdx]));
 assert.notEqual(run(["rev-parse","HEAD"]).stdout.trim(),pushHead,"the late-advance commit did not move the local branch");
 const remoteHead=spawnSync("git",["rev-parse",`refs/heads/${branch}`],{cwd:bareRemote,encoding:"utf8"}).stdout.trim();
 assert.equal(remoteHead,pushHead);
 console.log("git write smoke passed");
} finally { await removeScratch(scratch); }
