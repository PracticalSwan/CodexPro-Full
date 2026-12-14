// Entry operations smoke: guarded inspect/create-directory/move over a real fixture workspace.
import assert from "node:assert/strict";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";
import { fixtureDir } from "./smoke-fixtures.mjs";
const dist=path.resolve(process.argv[2]||"dist");
const {loadConfig}=await import(pathToFileURL(path.join(dist,"config.js")));
const {PathGuard}=await import(pathToFileURL(path.join(dist,"guard.js")));
const {OperationStore}=await import(pathToFileURL(path.join(dist,"operations/store.js")));
const {OperationManager}=await import(pathToFileURL(path.join(dist,"operations/manager.js")));
const {inspectEntry,createDirectory,moveEntry}=await import(pathToFileURL(path.join(dist,"entryOps.js")));
const win32=process.platform==="win32";
const root=await fixtureDir("codexpro-entry-ops-");
const identity=await fsp.lstat(root);
const opDir=path.join(root,".ops");
await fsp.mkdir(opDir,{recursive:true});
// Synthetic fixture content only; no real user state is ever touched.
await fsp.mkdir(path.join(root,".codexpro"),{recursive:true});
await fsp.writeFile(path.join(root,".codexpro","notes.txt"),"synthetic blocked fixture\n");
await fsp.mkdir(path.join(root,"notes"),{recursive:true});
await fsp.writeFile(path.join(root,"notes","idea.txt"),"hello entry ops\n");
await fsp.writeFile(path.join(root,"notes","b.txt"),"b\n");
await fsp.mkdir(path.join(root,"notes","sub"));
await fsp.writeFile(path.join(root,"plain.txt"),"plain\n");
await fsp.writeFile(path.join(root,"keep.txt"),"original\n");
await fsp.writeFile(path.join(root,"existing.txt"),"precious\n");
await fsp.writeFile(path.join(root,"move-src.txt"),"move me\n");
await fsp.writeFile(path.join(root,"vanish.txt"),"vanish\n");
await fsp.writeFile(path.join(root,"outside-attempt.txt"),"stays\n");
await fsp.mkdir(path.join(root,"many"));
for(let i=0;i<5;i+=1)await fsp.writeFile(path.join(root,"many",`f${i}.txt`),String(i));
await fsp.mkdir(path.join(root,"tree","sub"),{recursive:true});
await fsp.writeFile(path.join(root,"tree","inner.txt"),"inner\n");
await fsp.writeFile(path.join(root,"tree","sub","deep.txt"),"deep\n");
await fsp.mkdir(path.join(root,"dirty",".codexpro"),{recursive:true});
await fsp.writeFile(path.join(root,"dirty","clean.txt"),"clean\n");
await fsp.writeFile(path.join(root,"dirty",".codexpro","x.txt"),"blocked child\n");
await fsp.mkdir(path.join(root,"fulldirty","dist"),{recursive:true});
await fsp.writeFile(path.join(root,"fulldirty","readme.txt"),"readme\n");
await fsp.writeFile(path.join(root,"fulldirty","dist",".env"),"synthetic protected fixture\n");
await fsp.mkdir(path.join(root,"scanbound"));
for(let i=0;i<6;i+=1)await fsp.writeFile(path.join(root,"scanbound",`s${i}.txt`),String(i));
await fsp.symlink(path.join(root,"notes"),path.join(root,"link-to-notes"),win32?"junction":"dir");
await fsp.symlink(path.join(root,"notes"),path.join(root,"link-source"),win32?"junction":"dir");
const config={...loadConfig(["--root",root,"--allow-root",root,"--write","workspace","--bash","off"]),operationDir:opDir};
const fullConfig={...loadConfig(["--root",root,"--access-profile","full","--write","workspace"]),operationDir:opDir};
const workspace={id:"ws_entry_ops",root,openedAt:new Date().toISOString()};
const guard=new PathGuard(config);
const fullGuard=new PathGuard(fullConfig);
const ops=new OperationManager(new OperationStore({baseDir:opDir,maxReceipts:64}),workspace);
async function snapshotTree(){
  const lines=[];
  async function walk(dir,rel,top){
    for(const entry of await fsp.readdir(dir,{withFileTypes:true})){
      if(top&&entry.name===".ops")continue; // receipt storage legitimately changes
      const childRel=rel?`${rel}/${entry.name}`:entry.name;
      const childAbs=path.join(dir,entry.name);
      const info=await fsp.lstat(childAbs);
      if(info.isSymbolicLink())lines.push(`${childRel} symlink`);
      else if(info.isDirectory()){lines.push(`${childRel} dir`);await walk(childAbs,childRel,false);}
      else if(info.isFile())lines.push(`${childRel} file ${info.size}`);
      else lines.push(`${childRel} other`);
    }
  }
  await walk(root,"",true);
  return lines.sort().join("\n");
}
async function assertRefusalLeavesFixtureUnchanged(attempt){
  const before=await snapshotTree();
  await attempt();
  const after=await snapshotTree();
  assert.equal(after,before,"fixture must stay byte-identical after a refusal");
}
try{
  // create: nested creation, receipt evidence, idempotent rerun and no-op.
  const created=await createDirectory(config,guard,ops,workspace,"docs/archive/2024",{idempotencyKey:"mk-docs-archive"});
  assert.deepEqual(created.created,["docs","docs/archive","docs/archive/2024"]);
  assert.equal(created.path,"docs/archive/2024");
  assert(created.operationId);
  const createReceipt=await ops.status(created.operationId);
  assert.equal(createReceipt?.kind,"create_directory");
  assert.equal(createReceipt?.state,"completed");
  assert.equal(createReceipt?.summary?.items,3);
  assert.deepEqual(createReceipt?.summary?.paths,created.created);
  const rerun=await createDirectory(config,guard,ops,workspace,"docs/archive/2024",{idempotencyKey:"mk-docs-archive"});
  assert.deepEqual(rerun.created,[]);
  assert.equal(rerun.operationId,created.operationId);
  const noop=await createDirectory(config,guard,ops,workspace,"notes");
  assert.deepEqual(noop.created,[]);
  assert(noop.operationId);
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>createDirectory(config,guard,ops,workspace,"plain.txt"),/already exists and is not a directory/i);
  });
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>createDirectory(config,guard,ops,workspace,".codexpro/blocked-target"),/blocked by safety rules/i);
  });
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>createDirectory(config,guard,ops,workspace,".ops/inner"),/blocked by safety rules|protected runtime state/i);
  });
  // inspect: file, directory counts, truncation flag via a small injected cap, symlink, refusals.
  const file=await inspectEntry(config,guard,workspace,"notes/idea.txt");
  assert.equal(file.path,"notes/idea.txt");
  assert.equal(file.type,"file");
  assert.equal(file.sizeBytes,Buffer.byteLength("hello entry ops\n"));
  assert.equal(file.entries,null);
  assert.notEqual(file.entriesTruncated,true);
  assert.match(file.mode,/^0o[0-7]{3}$/);
  assert(Number.isFinite(file.links)&&file.links>=1);
  assert(Number.isFinite(Date.parse(file.createdAt)));
  assert(Number.isFinite(Date.parse(file.modifiedAt)));
  const dir=await inspectEntry(config,guard,workspace,"notes");
  assert.equal(dir.type,"directory");
  assert.equal(dir.entries,3);
  assert.notEqual(dir.entriesTruncated,true);
  assert(typeof dir.sizeBytes==="number"&&dir.sizeBytes>=0);
  const untruncated=await inspectEntry(config,guard,workspace,"many");
  assert.equal(untruncated.entries,5);
  assert.notEqual(untruncated.entriesTruncated,true);
  const truncated=await inspectEntry(config,guard,workspace,"many",{entryCap:3});
  assert.equal(truncated.entries,3);
  assert.equal(truncated.entriesTruncated,true);
  const link=await inspectEntry(config,guard,workspace,"link-to-notes");
  assert.equal(link.type,"symlink");
  assert.equal(link.entries,null);
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>inspectEntry(config,guard,workspace,".codexpro/notes.txt"),/blocked by safety rules/i);
  });
  await assert.rejects(()=>inspectEntry(config,guard,workspace,"missing-entry"),/does not exist/i);
  // move: file move with receipt, no-overwrite refusal, directory move, blocked descendants, bounds.
  const moveDir=await createDirectory(config,guard,ops,workspace,"moved");
  assert.deepEqual(moveDir.created,["moved"]);
  const movedFile=await moveEntry(config,guard,ops,workspace,{source:"move-src.txt",destination:"moved/move-dst.txt"});
  assert.equal(movedFile.source,"move-src.txt");
  assert.equal(movedFile.destination,"moved/move-dst.txt");
  assert(movedFile.operationId);
  assert.equal(await fsp.readFile(path.join(root,"moved","move-dst.txt"),"utf8"),"move me\n");
  await assert.rejects(fsp.lstat(path.join(root,"move-src.txt")),{code:"ENOENT"});
  const moveReceipt=await ops.status(movedFile.operationId);
  assert.equal(moveReceipt?.kind,"move_entry");
  assert.equal(moveReceipt?.state,"completed");
  assert.equal(moveReceipt?.summary?.items,1);
  assert.deepEqual(moveReceipt?.summary?.paths,["move-src.txt","moved/move-dst.txt"]);
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>moveEntry(config,guard,ops,workspace,{source:"keep.txt",destination:"existing.txt"}),/already exists|never overwrites/i);
  });
  assert.equal(await fsp.readFile(path.join(root,"existing.txt"),"utf8"),"precious\n");
  assert.equal(await fsp.readFile(path.join(root,"keep.txt"),"utf8"),"original\n");
  const movedTree=await moveEntry(config,guard,ops,workspace,{source:"tree",destination:"tree-moved"});
  assert.equal(movedTree.destination,"tree-moved");
  assert(movedTree.operationId);
  assert.equal(await fsp.readFile(path.join(root,"tree-moved","inner.txt"),"utf8"),"inner\n");
  assert.equal(await fsp.readFile(path.join(root,"tree-moved","sub","deep.txt"),"utf8"),"deep\n");
  await assert.rejects(fsp.lstat(path.join(root,"tree")),{code:"ENOENT"});
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>moveEntry(config,guard,ops,workspace,{source:"dirty",destination:"clean-spot"}),/dirty\/\.codexpro/i);
  });
  assert.equal(await fsp.readFile(path.join(root,"dirty","clean.txt"),"utf8"),"clean\n");
  await assert.rejects(fsp.lstat(path.join(root,"clean-spot")),{code:"ENOENT"});
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>moveEntry(fullConfig,fullGuard,ops,workspace,{source:"fulldirty",destination:"fullspot"}),/fulldirty\/dist\/\.env/i);
  });
  assert.equal(await fsp.readFile(path.join(root,"fulldirty","dist",".env"),"utf8"),"synthetic protected fixture\n");
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>moveEntry(config,guard,ops,workspace,{source:"tree-moved",destination:"tree-moved/sub/back"}),/inside the source|subtree/i);
  });
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>moveEntry(config,guard,ops,workspace,{source:".",destination:"elsewhere"}),/workspace root/i);
  });
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>moveEntry(config,guard,ops,workspace,{source:"outside-attempt.txt",destination:"../escape.txt"}),/outside the workspace|escapes workspace root/i);
  });
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>moveEntry(config,guard,ops,workspace,{source:"link-source",destination:"moved/link-moved"}),/symlink/i);
  });
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>moveEntry(config,guard,ops,workspace,{source:"scanbound",destination:"scanbound-moved",maxScanEntries:3}),/too large to verify/i);
  });
  // Source vanishing between resolution and publication must fail closed
  // without creating the destination. File moves publish through an exclusive
  // hard link; the injection unlinks the source inside that boundary.
  const originalLink=fsp.link;
  const originalRename=fsp.rename;
  const vanishAbs=path.join(root,"vanish.txt");
  let injected=false;
  const vanishHook=(from)=>{
    const fromAbs=path.resolve(String(from));
    const matches=win32?fromAbs.toLowerCase()===vanishAbs.toLowerCase():fromAbs===vanishAbs;
    if(matches&&!injected){injected=true;fs.unlinkSync(vanishAbs);}
  };
  fsp.link=async(from,to)=>{vanishHook(from);return originalLink(from,to);};
  fsp.rename=async(from,to)=>{vanishHook(from);return originalRename(from,to);};
  try{
    const beforeVanish=await snapshotTree();
    await assert.rejects(()=>moveEntry(config,guard,ops,workspace,{source:"vanish.txt",destination:"moved/vanish.txt"}),/ENOENT/i);
    assert(injected);
    const afterVanish=await snapshotTree();
    assert.equal(afterVanish,beforeVanish.split("\n").filter(line=>line!=="vanish.txt file 7").sort().join("\n"));
    await assert.rejects(fsp.lstat(path.join(root,"moved","vanish.txt")),{code:"ENOENT"});
    const receipts=await new OperationStore({baseDir:opDir}).list("ws_entry_ops");
    assert(receipts.some(receipt=>receipt.kind==="move_entry"&&receipt.state==="failed"),"vanished-source move must leave a failed move_entry receipt");
  }finally{
    fsp.link=originalLink;
    fsp.rename=originalRename;
  }
  // Publication-boundary injection: a non-cooperating process creating the
  // destination inside the link window must lose nothing — the move refuses
  // with EEXIST semantics and the competitor's content is never overwritten.
  const originalLinkOnly=fsp.link;
  const raceAbs=path.join(root,"race.txt");
  const raceDestination=path.join(root,"moved","race.txt");
  let injectedRace=false;
  await fsp.writeFile(raceAbs,"moved content\n");
  fsp.link=async(from,to)=>{
    const toAbs=path.resolve(String(to));
    const matches=win32?toAbs.toLowerCase()===raceDestination.toLowerCase():toAbs===raceDestination;
    if(matches&&!injectedRace){
      injectedRace=true;
      await fsp.writeFile(raceDestination,"competitor content\n");
    }
    return originalLinkOnly(from,to);
  };
  try{
    await assert.rejects(()=>moveEntry(config,guard,ops,workspace,{source:"race.txt",destination:"moved/race.txt"}),/Destination appeared during the move/i);
    assert.equal(await fsp.readFile(raceDestination,"utf8"),"competitor content\n","the move overwrote a concurrently created destination");
    assert.equal(await fsp.readFile(raceAbs,"utf8"),"moved content\n","the source was consumed despite the refused publication");
  }finally{
    fsp.link=originalLinkOnly;
  }
  // Unsupported-link fail-closed: on a filesystem without hard-link support
  // (link fails EPERM), the move must refuse precisely instead of falling back
  // to a replacing rename — the move itself must not create the destination,
  // any destination a non-cooperating process created inside the window must
  // survive untouched, and the source must stay intact.
  const originalLinkEperm=fsp.link;
  const epermSource=path.join(root,"eperm-src.txt");
  const epermRaceDestination=path.join(root,"moved","eperm-race-dst.txt");
  const epermAbsentDestination=path.join(root,"moved","eperm-absent-dst.txt");
  let injectedEperm=false;
  await fsp.writeFile(epermSource,"eperm moved content\n");
  fsp.link=async(from,to)=>{
    const toAbs=path.resolve(String(to));
    const matches=win32?toAbs.toLowerCase()===epermRaceDestination.toLowerCase():toAbs===epermRaceDestination;
    if(matches&&!injectedEperm){
      injectedEperm=true;
      await fsp.writeFile(epermRaceDestination,"eperm competitor content\n");
    }
    throw Object.assign(new Error("hard links are not supported by this filesystem"),{code:"EPERM"});
  };
  try{
    const beforeEperm=await snapshotTree();
    let raceRefusal=null;
    try{await moveEntry(config,guard,ops,workspace,{source:"eperm-src.txt",destination:"moved/eperm-race-dst.txt"});}
    catch(error){raceRefusal=error;}
    assert.equal(await fsp.readFile(epermRaceDestination,"utf8"),"eperm competitor content\n","the move overwrote a concurrently created destination");
    assert.equal(await fsp.readFile(epermSource,"utf8"),"eperm moved content\n","the source was consumed despite the unsupported-link refusal");
    assert.match(String(raceRefusal),/does not support exclusive hard-link publication.*cannot be performed safely.*guarded write.*guarded delete.*eperm-src\.txt -> moved\/eperm-race-dst\.txt/i,"the move must refuse precisely when exclusive publication is unsupported");
    assert(injectedEperm,"the EPERM injection did not fire");
    await assert.rejects(()=>moveEntry(config,guard,ops,workspace,{source:"eperm-src.txt",destination:"moved/eperm-absent-dst.txt"}),/does not support exclusive hard-link publication.*cannot be performed safely/i);
    await assert.rejects(fsp.lstat(epermAbsentDestination),{code:"ENOENT"},"the move must not create the destination when exclusive publication is unsupported");
    assert.equal(await fsp.readFile(epermSource,"utf8"),"eperm moved content\n","the source was consumed despite the unsupported-link refusal");
    const afterEperm=await snapshotTree();
    const epermLine=`moved/eperm-race-dst.txt file ${Buffer.byteLength("eperm competitor content\n")}`;
    assert.equal(afterEperm,beforeEperm.split("\n").concat(epermLine).sort().join("\n"),"only the concurrently created destination may appear after the unsupported-link refusals");
  }finally{
    fsp.link=originalLinkEperm;
  }
  // Receipt idempotency: a reused idempotency key must return the existing
  // receipt (replayed) instead of repeating the mutation or recording a second
  // operation — including when a completed move has consumed the source name,
  // and when the first create_directory effect was externally undone.
  await fsp.writeFile(path.join(root,"replay-src.txt"),"replay me\n");
  const firstReplayMove=await moveEntry(config,guard,ops,workspace,{source:"replay-src.txt",destination:"moved/replay-dst.txt",idempotencyKey:"mv-replay-1"});
  assert.equal(firstReplayMove.replayed,undefined);
  const replayedMove=await moveEntry(config,guard,ops,workspace,{source:"replay-src.txt",destination:"moved/replay-dst.txt",idempotencyKey:"mv-replay-1"});
  assert.equal(replayedMove.operationId,firstReplayMove.operationId,"a reused move key must return the existing receipt");
  assert.equal(replayedMove.replayed,true);
  assert.equal(replayedMove.source,"replay-src.txt");
  assert.equal(replayedMove.destination,"moved/replay-dst.txt");
  const moveKeyHash=createHash("sha256").update("ws_entry_ops").update("\0").update("move_entry").update("\0").update("mv-replay-1").digest("hex");
  const allReceipts=await new OperationStore({baseDir:opDir}).list("ws_entry_ops");
  assert.equal(allReceipts.filter(receipt=>receipt.idempotencyKeyHash===moveKeyHash).length,1,"a reused move key must never record a second receipt");
  assert.equal((await ops.status(firstReplayMove.operationId))?.state,"completed");
  await fsp.rm(path.join(root,"docs"),{recursive:true}); // external undo of the first create_directory effect
  const replayedCreate=await createDirectory(config,guard,ops,workspace,"docs/archive/2024",{idempotencyKey:"mk-docs-archive"});
  assert.equal(replayedCreate.operationId,created.operationId);
  assert.equal(replayedCreate.replayed,true);
  assert.deepEqual(replayedCreate.created,[],"a replayed create_directory key must not repeat the mutation");
  await assert.rejects(fsp.lstat(path.join(root,"docs")),{code:"ENOENT"},"a replayed create_directory key must leave the externally removed tree absent");
  // Honest replay: a reused key whose receipt is not completed must never look
  // like an ordinary success. A failed receipt replays its recorded error and
  // an unfinished (started) receipt fails closed with a reconcile requirement;
  // neither case may repeat or perform the mutation.
  const failedCreateSeed=await ops.start({kind:"create_directory",idempotencyKey:"mk-failed-replay",intent:{path:"failed-replay-dir"}});
  await ops.fail(failedCreateSeed.id,new Error("recorded fixture refusal"));
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>createDirectory(config,guard,ops,workspace,"failed-replay-dir",{idempotencyKey:"mk-failed-replay"}),/recorded as failed.*recorded fixture refusal/i,"a replayed failed create receipt must surface its recorded error instead of success");
  });
  await assert.rejects(fsp.lstat(path.join(root,"failed-replay-dir")),{code:"ENOENT"},"a replayed failed create receipt performed the mutation");
  await ops.start({kind:"create_directory",idempotencyKey:"mk-started-replay",intent:{path:"started-replay-dir"}});
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>createDirectory(config,guard,ops,workspace,"started-replay-dir",{idempotencyKey:"mk-started-replay"}),/still started.*reconcil/i,"a replayed unfinished create receipt must fail closed for reconciliation");
  });
  await assert.rejects(fsp.lstat(path.join(root,"started-replay-dir")),{code:"ENOENT"},"a replayed unfinished create receipt performed the mutation");
  const failedMoveSeed=await ops.start({kind:"move_entry",idempotencyKey:"mv-failed-replay",intent:{source:"keep.txt",destination:"failed-move-dst.txt"}});
  await ops.fail(failedMoveSeed.id,new Error("recorded move refusal"));
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>moveEntry(config,guard,ops,workspace,{source:"keep.txt",destination:"failed-move-dst.txt",idempotencyKey:"mv-failed-replay"}),/recorded as failed.*recorded move refusal/i,"a replayed failed move receipt must surface its recorded error instead of success");
  });
  assert.equal(await fsp.readFile(path.join(root,"keep.txt"),"utf8"),"original\n","a replayed failed move disturbed the source");
  await assert.rejects(fsp.lstat(path.join(root,"failed-move-dst.txt")),{code:"ENOENT"},"a replayed failed move performed the mutation");
  await ops.start({kind:"move_entry",idempotencyKey:"mv-started-replay",intent:{source:"keep.txt",destination:"started-move-dst.txt"}});
  await assertRefusalLeavesFixtureUnchanged(async()=>{
    await assert.rejects(()=>moveEntry(config,guard,ops,workspace,{source:"keep.txt",destination:"started-move-dst.txt",idempotencyKey:"mv-started-replay"}),/still started.*reconcil/i,"a replayed unfinished move must fail closed for reconciliation and never perform the mutation");
  });
  assert.equal(await fsp.readFile(path.join(root,"keep.txt"),"utf8"),"original\n","a replayed unfinished move disturbed the source");
  await assert.rejects(fsp.lstat(path.join(root,"started-move-dst.txt")),{code:"ENOENT"},"a replayed unfinished move performed the mutation");
  // Hardlink alias move: one name of a two-link inode moves, the sibling keeps
  // the content, the destination publishes the same inode with the recorded
  // link count, and the guard still refuses writes through either alias for as
  // long as the sibling exists.
  await fsp.writeFile(path.join(root,"hard-src.txt"),"hard content\n");
  await fsp.link(path.join(root,"hard-src.txt"),path.join(root,"hard-alias.txt"));
  const hardBefore=await fsp.lstat(path.join(root,"hard-src.txt"),{bigint:true});
  assert.equal(hardBefore.nlink,2n,"fixture must start as a two-link inode");
  const hardMoved=await moveEntry(config,guard,ops,workspace,{source:"hard-src.txt",destination:"moved/hard-dst.txt"});
  assert(hardMoved.operationId);
  assert.equal(await fsp.readFile(path.join(root,"hard-alias.txt"),"utf8"),"hard content\n","the hardlink sibling lost content");
  assert.equal(await fsp.readFile(path.join(root,"moved","hard-dst.txt"),"utf8"),"hard content\n");
  const aliasStat=await fsp.lstat(path.join(root,"hard-alias.txt"),{bigint:true});
  const hardDestStat=await fsp.lstat(path.join(root,"moved","hard-dst.txt"),{bigint:true});
  assert.equal(hardDestStat.ino,aliasStat.ino,"the destination must hold the moved inode shared with the sibling");
  assert.equal(hardDestStat.dev,aliasStat.dev);
  assert.equal(hardDestStat.nlink,hardBefore.nlink,"the recorded link count must survive the move");
  await assert.rejects(fsp.lstat(path.join(root,"hard-src.txt")),{code:"ENOENT"});
  await assert.rejects(async()=>guard.resolve(workspace,"moved/hard-dst.txt",{forWrite:true}),/hardlink alias/i,"a moved hardlink alias must stay write-refused while its sibling exists");
  await assert.rejects(async()=>guard.resolve(workspace,"hard-alias.txt",{forWrite:true}),/hardlink alias/i);
  // A concurrent alias between link and unlink changes the inode's link count;
  // the post-verify must refuse to certify the move and keep the receipt
  // started for reconciliation while the concurrent alias stays intact.
  const originalLinkRace=fsp.link;
  const aliasRaceSource=path.join(root,"alias-race-src.txt");
  let injectedAlias=false;
  await fsp.writeFile(aliasRaceSource,"alias race\n");
  fsp.link=async(from,to)=>{
    const result=await originalLinkRace(from,to);
    const fromAbs=path.resolve(String(from));
    const matches=win32?fromAbs.toLowerCase()===aliasRaceSource.toLowerCase():fromAbs===aliasRaceSource;
    if(matches&&!injectedAlias){injectedAlias=true;await originalLinkRace(aliasRaceSource,path.join(root,"alias-race-competitor.txt"));}
    return result;
  };
  try{
    await assert.rejects(()=>moveEntry(config,guard,ops,workspace,{source:"alias-race-src.txt",destination:"moved/alias-race-dst.txt",idempotencyKey:"mv-alias-race"}),/link count.*no longer matches|reconcile the concurrent hardlink change/i);
    assert(injectedAlias);
    assert.equal(await fsp.readFile(path.join(root,"alias-race-competitor.txt"),"utf8"),"alias race\n","the concurrent alias lost content");
    assert.equal((await fsp.lstat(path.join(root,"moved","alias-race-dst.txt"),{bigint:true})).nlink,2n);
    const aliasKeyHash=createHash("sha256").update("ws_entry_ops").update("\0").update("move_entry").update("\0").update("mv-alias-race").digest("hex");
    const aliasReceipt=(await new OperationStore({baseDir:opDir}).list("ws_entry_ops")).find(receipt=>receipt.idempotencyKeyHash===aliasKeyHash);
    assert.equal(aliasReceipt?.state,"started","an applied move with an unreconciled link-count change must stay started");
  }finally{
    fsp.link=originalLinkRace;
  }
  // Source-replacement race: a non-cooperating process replaces the source
  // path inside the identity-check -> unlink window (here: right after the
  // publication link resolves). The unlink must never destroy content the
  // move did not publish; the move reports the exact reconcile state, leaves
  // the replacement untouched and keeps the applied receipt started.
  const originalLinkReplace=fsp.link;
  const originalUnlink=fsp.unlink;
  const replaceSource=path.join(root,"replace-src.txt");
  const replaceDestination=path.join(root,"moved","replace-dst.txt");
  let replacedSource=false;
  let unlinkedSource=false;
  await fsp.writeFile(replaceSource,"replace me\n");
  fsp.link=async(from,to)=>{
    const result=await originalLinkReplace(from,to);
    const fromAbs=path.resolve(String(from));
    const matches=win32?fromAbs.toLowerCase()===replaceSource.toLowerCase():fromAbs===replaceSource;
    if(matches&&!replacedSource){
      replacedSource=true;
      fs.unlinkSync(replaceSource);
      fs.writeFileSync(replaceSource,"competitor content\n");
    }
    return result;
  };
  fsp.unlink=async(target)=>{
    const targetAbs=path.resolve(String(target));
    if(win32?targetAbs.toLowerCase()===replaceSource.toLowerCase():targetAbs===replaceSource)unlinkedSource=true;
    return originalUnlink(target);
  };
  try{
    await assert.rejects(()=>moveEntry(config,guard,ops,workspace,{source:"replace-src.txt",destination:"moved/replace-dst.txt",idempotencyKey:"mv-replace-src"}),/replaced by different content|Reconcile both paths/i);
    assert(replacedSource,"the source-replacement injection did not fire");
    assert.equal(unlinkedSource,false,"unlink must never run against a replaced source path");
    assert.equal(await fsp.readFile(replaceSource,"utf8"),"competitor content\n","the move destroyed content it did not move");
    assert.equal(await fsp.readFile(replaceDestination,"utf8"),"replace me\n","the destination must hold the moved content");
    const replaceKeyHash=createHash("sha256").update("ws_entry_ops").update("\0").update("move_entry").update("\0").update("mv-replace-src").digest("hex");
    const replaceReceipt=(await new OperationStore({baseDir:opDir}).list("ws_entry_ops")).find(receipt=>receipt.idempotencyKeyHash===replaceKeyHash);
    assert.equal(replaceReceipt?.state,"started","an applied move whose source was replaced must stay started for reconciliation");
    assert.equal(replaceReceipt?.summary,undefined,"an unreconciled applied move must carry no completion summary");
  }finally{
    fsp.link=originalLinkReplace;
    fsp.unlink=originalUnlink;
  }
  const finalStat=await fsp.lstat(root);
  assert.equal(finalStat.dev,identity.dev);
  assert.equal(finalStat.ino,identity.ino);
  // The run-owned fixture cleanup retains fixtures whose top level holds links:
  // unlink the intentional test links before the exit hook fires.
  await fsp.rm(path.join(root,"link-to-notes"),{force:true}).catch(()=>{});
  await fsp.rm(path.join(root,"link-source"),{force:true}).catch(()=>{});
  console.log("entry ops smoke passed");
}finally{
  await fsp.rm(root,{recursive:true,maxRetries:5,retryDelay:50});
}
