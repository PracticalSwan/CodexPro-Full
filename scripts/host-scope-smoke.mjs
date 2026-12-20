// Task 3 profile acceptance: Unrestricted host-maintenance surface, driven through the
// registered MCP tools of the exact release candidate. Permitted and prohibited behavior
// both verified on owned fixtures; no real credentials, protected data or unrelated
// user files are used. Rows covered:
//   - Unrestricted host-wide filesystem scope without directory registration
//   - Direct host operations with no selected workspace and with an unrelated workspace selected
//   - Host filesystem target validation (protected targets, alias/identity, cross-profile denial)
//   - Unrestricted repository-only filters (tool rules, mode restrictions, blocked globs)
//     vs enforced numeric ceilings
//   - Independent disabled capabilities and Full's retained workspace-policy enforcement
//   - Restriction-origin taxonomy in structured errors
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs/promises";
import path from "node:path";
import { fixtureDir } from "./smoke-fixtures.mjs";

class Client {
  constructor(env, args) {
    this.child = spawn(process.execPath, ["dist/stdio.js", ...args], { cwd: path.resolve("."), env, stdio: ["pipe", "pipe", "pipe"] });
    this.exited = once(this.child, "exit");
    this.buffer = ""; this.nextId = 1; this.pending = new Map();
    this.child.stdout.on("data", (c) => this.onData(String(c)));
    this.child.stderr.on("data", (c) => process.stderr.write(c));
    this.child.on("exit", (code) => { for (const p of this.pending.values()) p.reject(new Error(`server exited ${code}`)); });
  }
  onData(chunk) {
    this.buffer += chunk;
    for (;;) {
      const i = this.buffer.indexOf("\n");
      if (i < 0) return;
      const line = this.buffer.slice(0, i).replace(/\r$/, "");
      this.buffer = this.buffer.slice(i + 1);
      if (!line.trim()) continue;
      const msg = JSON.parse(line);
      if (msg.id && this.pending.has(msg.id)) {
        const p = this.pending.get(msg.id);
        clearTimeout(p.timer); this.pending.delete(msg.id);
        if (msg.error) p.reject(new Error(msg.error.message));
        else p.resolve(msg.result);
      }
    }
  }
  request(method, params = {}) {
    const id = this.nextId++;
    this.child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timeout ${method}`)), 20000);
      timer.unref();
      this.pending.set(id, { resolve, reject, timer });
    });
  }
  async init() {
    await this.request("initialize", { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "host-scope-smoke", version: "0.1" } });
    this.notify("notifications/initialized");
  }
  notify(method, params = {}) { this.child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`); }
  async close() {
    if(this.child.exitCode===null && this.child.signalCode===null)this.child.kill("SIGTERM");
    let timer;
    try { await Promise.race([this.exited,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error("host-scope fixture server did not exit")),5000);})]); }
    finally {clearTimeout(timer);}
  }
  async call(name, args) {
    const result = await this.request("tools/call", { name, arguments: args });
    return result;
  }
}

const state = await fixtureDir("codexpro-hostscope-state-");
const workspaceA = await fixtureDir("codexpro-hostscope-ws-");
const hostB = await fixtureDir("codexpro-hostscope-host-");
const fullA = await fixtureDir("codexpro-hostscope-fullws-");
// Every durable state directory is redirected into the fixture: receipts,
// activity and trust records from these runs must never land in the real home.
const baseEnv = {
  ...process.env,
  CODEXPRO_HOME: state,
  CODEXPRO_OPERATION_DIR: path.join(state, "operations"),
  CODEXPRO_CHECKPOINT_DIR: path.join(state, "checkpoints"),
  CODEXPRO_ACTIVITY_DIR: path.join(state, "activity"),
  CODEXPRO_TRUST_DIR: path.join(state, "trust"),
  CODEXPRO_JOB_DIR: path.join(state, "jobs"),
  CODEXPRO_BATCH_DIR: path.join(state, "batches"),
  CODEXPRO_GOAL_DIR: path.join(state, "goals"),
  CODEXPRO_TOOL_CARDS: "0"
};
const unrestrictedArgs = ["--root", workspaceA, "--allow-root", workspaceA, "--allow-root", hostB,
  "--access-profile", "unrestricted", "--bash", "full", "--tool-mode", "full", "--write", "workspace"];
const fullArgs = ["--root", fullA, "--allow-root", fullA,
  "--access-profile", "full", "--bash", "full", "--tool-mode", "full", "--write", "workspace"];

// Selected workspace with a repository policy that tries to restrict the profile.
const policyDocument = {
  version: 2,
  toolRules: [{ action: "tree", resource: "*", effect: "deny" }],
  bashMode: "off",
  blockedGlobs: ["**/*.policyblocked"],
  limits: { maxReadBytes: 4000 }
};
await fs.writeFile(path.join(workspaceA, ".codexpro-policy.json"), JSON.stringify(policyDocument));
await fs.writeFile(path.join(fullA, ".codexpro-policy.json"), JSON.stringify(policyDocument));

// Host fixture content, outside every project root.
const hostFile = path.join(hostB, "maintenance-notes.txt");
await fs.writeFile(hostFile, "host maintenance evidence\n".repeat(200)); // 5600 bytes: above workspace A's policy cap
await fs.mkdir(path.join(hostB, "nested"));
await fs.writeFile(path.join(hostB, "nested", "deep.txt"), "deep host file\n");
await fs.writeFile(path.join(fullA, "demo.txt"), "full workspace fixture\n");
await fs.writeFile(path.join(fullA, "blocked.policyblocked"), "repository-blocked fixture\n");
await fs.writeFile(path.join(fullA, "big.txt"), "x".repeat(5000));

let unrestricted, full, safe;
let failures = 0;
const ok = (label) => console.log(`  ok ${label}`);
try {
  unrestricted = new Client(baseEnv, unrestrictedArgs);
  await unrestricted.init();

  // New host tools are registered for the Unrestricted profile.
  const tools = (await unrestricted.request("tools/list")).tools.map((t) => t.name);
  for (const name of ["file_info", "create_directory", "move_path", "list_host_processes", "read", "write", "tree"]) {
    assert(tools.includes(name), `missing tool ${name}`);
  }
  ok("unrestricted tool surface includes host tools");

  // Direct host filesystem operation with NO open_workspace call and no workspace_id:
  // the launch workspace is selected implicitly (the unrelated-workspace case) and the
  // absolute path is governed by its authorized scope root, not by that workspace.
  const absFile = path.resolve(hostFile);
  const info = await unrestricted.call("file_info", { path: absFile });
  assert(!info.isError, `file_info on the host path failed: ${JSON.stringify(info.structuredContent)}`);
  assert.equal(info.structuredContent.type, "file");
  assert.equal(info.structuredContent.path, absFile, "host-scope results must be labelled with absolute paths");
  ok("direct host metadata without directory registration");

  const writeResult = await unrestricted.call("write", { path: absFile, content: "host maintenance evidence\n".repeat(200) });
  assert(!writeResult.isError, `absolute host write failed: ${JSON.stringify(writeResult.structuredContent)}`);
  // No unrelated workspace policy inheritance: the 4000-byte read cap from the selected
  // workspace's repository policy must not govern the host scope.
  const bigRead = await unrestricted.call("read", { path: absFile });
  assert(!bigRead.isError, `host read inherited the unrelated workspace policy cap: ${JSON.stringify(bigRead.structuredContent)}`);
  ok("host scope does not inherit the unrelated workspace policy");

  const created = await unrestricted.call("create_directory", { path: path.join(hostB, "maintenance", "logs") });
  assert(!created.isError, `create_directory failed: ${JSON.stringify(created.structuredContent)}`);
  assert.equal(created.structuredContent.created.length, 2);
  const moved = await unrestricted.call("move_path", { source: path.join(hostB, "nested", "deep.txt"), destination: path.join(hostB, "maintenance", "deep-moved.txt") });
  assert(!moved.isError, `move_path failed: ${JSON.stringify(moved.structuredContent)}`);
  assert.equal((await fs.readFile(path.join(hostB, "maintenance", "deep-moved.txt"), "utf8")), "deep host file\n");
  await assert.rejects(fs.access(path.join(hostB, "nested", "deep.txt")), { code: "ENOENT" });
  ok("guarded create_directory and move_path on host paths");

  // Never overwrites; protected names are refused with their origin.
  const overwrite = await unrestricted.call("move_path", { source: path.join(hostB, "nested"), destination: path.join(hostB, "maintenance") });
  assert.equal(overwrite.isError, true);
  const protectedAttempt = await unrestricted.call("create_directory", { path: path.join(hostB, ".ssh") });
  assert.equal(protectedAttempt.isError, true);
  assert.equal(protectedAttempt.structuredContent.restriction_origin, "protected_path", `origin missing: ${JSON.stringify(protectedAttempt.structuredContent)}`);
  ok("host target validation refuses overwrite and protected targets with origins");

  // Read-only process inspection exposes no command lines.
  const procs = await unrestricted.call("list_host_processes", { filter: "node", limit: 50 });
  assert(!procs.isError, `list_host_processes failed: ${JSON.stringify(procs.structuredContent)}`);
  // The dedicated host-processes suite exercises real OS availability.
  // This integration check covers the MCP contract even if the OS query
  // is temporarily unavailable on a loaded runner.
  const listing = procs.structuredContent;
  assert.equal(typeof listing.available, "boolean");
  if (!listing.available) {
    assert.deepEqual(listing.processes, []);
    assert.equal(listing.returned, 0);
    assert.equal(typeof listing.unavailableReason, "string");
    console.log("host process query unavailable: " + listing.unavailableReason);
  } else {
    assert.equal(listing.returned, listing.processes.length);
  }
  const serialized = JSON.stringify(procs.structuredContent);
  assert(!/commandLine|CommandLine|executablePath|ExecutablePath/i.test(serialized), "process listing leaked protected fields");
  ok("host process inspection is metadata-only");

  // Unrestricted repository-only filters: tool rules, mode restrictions and blocked
  // globs are not applied, while numeric ceilings remain enforced.
  const policy = await unrestricted.call("effective_policy", {});
  assert.equal(policy.structuredContent.policy_applicability.access_rules, "not_applied", `access applicability: ${JSON.stringify(policy.structuredContent.policy_applicability)}`);
  assert.equal(policy.structuredContent.policy_applicability.resource_limits, "enforced");
  const policyTree = await unrestricted.call("tree", { path: "." });
  assert(!policyTree.isError, `repository tool rule denied tree under Unrestricted: ${JSON.stringify(policyTree.structuredContent)}`);
  const unrestrictedRead = await unrestricted.call("read", { path: path.join(workspaceA, "policyblocked.txt") });
  await fs.writeFile(path.join(workspaceA, "policyblocked.txt"), "repository glob must not bind Unrestricted\n");
await fs.writeFile(path.join(workspaceA, "big.txt"), "x".repeat(5000)); // above the policy's 4000-byte read cap
  const afterWrite = await unrestricted.call("read", { path: path.join(workspaceA, "policyblocked.txt") });
  assert(!afterWrite.isError, `repository blocked glob applied under Unrestricted: ${JSON.stringify(afterWrite.structuredContent)}`);
  const bashTools = (await unrestricted.request("tools/list")).tools.map((t) => t.name);
  assert(bashTools.includes("bash"), `policy bashMode=off removed bash under Unrestricted`);
  const capped = await unrestricted.call("read", { path: path.join(workspaceA, "big.txt") });
  assert.equal(capped.isError, true, "workspace numeric ceiling must remain enforced under Unrestricted");
  assert(/4000|too large/i.test(JSON.stringify(capped.structuredContent)), `ceiling refusal malformed: ${JSON.stringify(capped.structuredContent)}`);
  ok("repository filters not applied; numeric ceilings enforced under Unrestricted");

  // The actual host root, not the unrelated selected workspace, governs admission.
  const selectedPolicy=path.join(workspaceA,".codexpro-policy.json");
  await fs.writeFile(selectedPolicy,JSON.stringify({...policyDocument,limits:{maxReadBytes:3000}}));
  const unrelated=await unrestricted.call("write",{path:path.join(hostB,"unrelated-current.txt"),content:"current governing root"});
  const unrelatedContent=await fs.readFile(path.join(hostB,"unrelated-current.txt"),"utf8").catch(()=>null);
  await fs.writeFile(selectedPolicy,JSON.stringify(policyDocument));
  await unrestricted.close();
  unrestricted=undefined;

  // Prime a new session with a valid host-root policy, switch selection back,
  // then remove that policy. The loaded host snapshot must not be forgotten.
  const hostPolicy=path.join(hostB,".codexpro-policy.json");
  await fs.writeFile(hostPolicy,JSON.stringify({version:2,limits:{maxWriteBytes:1000}}));
  unrestricted=new Client(baseEnv,unrestrictedArgs);
  await unrestricted.init();
  const opened=await unrestricted.call("open_workspace",{root:hostB,include_tree:false});
  assert(!opened.isError,JSON.stringify(opened.structuredContent));
  assert(!(await unrestricted.call("open_workspace",{root:workspaceA,include_tree:false})).isError);
  await fs.unlink(hostPolicy);
  const source=path.join(workspaceA,"cross-move.txt"),dest=path.join(hostB,"cross-move.txt");
  await fs.writeFile(source,"retain source");
  const cases=[
    ["write",{path:path.join(hostB,"stale-write.txt"),content:"never"},"stale-write.txt"],
    ["create_directory",{path:path.join(hostB,"stale-directory")},"stale-directory"],
    ["move_path",{source,destination:dest},"cross-move.txt"],
    ["bash",{cwd:hostB,command:"printf batch11-host-stale"} ,null],
    ["start_workspace_process",{cwd:hostB,command:"printf batch11-host-stale"},null]
  ];
  const outcomes=[];
  for(const [name,args,witness] of cases){
    const result=await unrestricted.call(name,args);
    if(name==="start_workspace_process"&&result.structuredContent?.process?.id){
      // Finite harmless fixture command: observe exit before cleanup even on red.
      const processId=result.structuredContent.process.id;
      const workspaceId=result.structuredContent.workspace_id;
      const deadline=Date.now()+15000;
      let state;
      do {state=(await unrestricted.call("workspace_process_status",{workspace_id:workspaceId,process_id:processId})).structuredContent?.process?.state;if(state==="exited")break;await new Promise(resolve=>setTimeout(resolve,100));}while(Date.now()<deadline);
      assert.equal(state,"exited","unexpectedly admitted finite fixture did not exit");
    }
    outcomes.push({name,refused:result.isError===true&&/policy snapshot.*changed/i.test(JSON.stringify(result)),witness:witness?await fs.stat(path.join(hostB,witness)).then(()=>true,()=>false):false});
  }
  const sourcePreserved=await fs.readFile(source,"utf8").catch(()=>null);
  console.log("[host-scope] governing snapshot results",JSON.stringify({unrelatedAllowed:!unrelated.isError,unrelatedContent,outcomes,sourcePreserved}));
  assert(!unrelated.isError&&unrelatedContent==="current governing root","unrelated selected stale policy blocked a current host root");
  assert(outcomes.every(item=>item.refused&&!item.witness),"stale governing-root mutation or launch was admitted");
  assert.equal(sourcePreserved,"retain source","stale destination move changed the source");
  await unrestricted.close();
  unrestricted = undefined;

  // Full retains workspace-policy enforcement for the identical document.
  full = new Client(baseEnv, fullArgs);
  await full.init();
  const fullTools = (await full.request("tools/list")).tools.map((t) => t.name);
  assert(!fullTools.includes("list_host_processes"), "host process listing must be Unrestricted-only");
  assert(!fullTools.includes("bash"), "Full must apply the workspace bashMode=off restriction");
  const fullTree = await full.call("tree", { path: "." });
  assert.equal(fullTree.isError, true, "Full must apply the repository tree denial");
  assert(/denied by workspace policy/i.test(JSON.stringify(fullTree.structuredContent)), "Full tree denial text changed");
  const fullHostRead = await full.call("read", { path: path.resolve(hostFile) });
  assert.equal(fullHostRead.isError, true);
  assert(/escapes workspace root|outside/i.test(JSON.stringify(fullHostRead.structuredContent)), "Full absolute outside-root read must be denied");
  assert.equal(fullHostRead.structuredContent.restriction_origin, "codexpro_access_profile", `Full denial origin: ${JSON.stringify(fullHostRead.structuredContent)}`);
  const fullGlob = await full.call("read", { path: "blocked.policyblocked" });
  assert.equal(fullGlob.isError, true, "Full must apply the repository blocked glob");
  ok("Full keeps workspace-policy enforcement and root boundaries");

  // Safe keeps its existing restrictions and hides the host tools.
  safe = new Client(baseEnv, ["--root", workspaceA, "--allow-root", workspaceA,
    "--access-profile", "safe", "--bash", "safe", "--tool-mode", "standard", "--write", "workspace"]);
  await safe.init();
  const safeTools = (await safe.request("tools/list")).tools.map((t) => t.name);
  for (const name of ["file_info", "create_directory", "move_path", "list_host_processes"]) {
    assert(!safeTools.includes(name), `safe must not expose ${name}`);
  }
  // The fixture's repository policy (bashMode=off) still binds Safe: bash is absent.
  assert(!safeTools.includes("bash"), "safe must keep applying the workspace bashMode=off restriction");
  ok("Safe restrictions and tool surface unchanged (workspace policy enforced)");
} catch (error) {
  failures += 1;
  console.error("HOST SCOPE SMOKE FAILURE:", error instanceof Error ? error.message : error);
} finally {
  for (const client of [unrestricted, full, safe]) await client?.close();
}
if (failures) process.exit(1);
console.log("host scope smoke passed");
