import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { createScratch, removeScratch } from "../dist/scratchSafety.js";
import { loadConfig } from "../dist/config.js";
import { PathGuard, WorkspaceManager } from "../dist/guard.js";
import { editTextFile, writeTextFile } from "../dist/fsOps.js";
import { runHooks } from "../dist/hooks/runner.js";
import { projectTrustStatus } from "../dist/projectTrust.js";
import { readHookConfig } from "../dist/hooks/store.js";

const receipt = await createScratch();
const root = path.join(receipt.root, "workspace");
const state = path.join(receipt.root, "state");
await fs.mkdir(root);
await fs.mkdir(state);
const originalHome = process.env.CODEXPRO_HOME;
process.env.CODEXPRO_HOME = state;
const trustDir = path.join(state, "trust");
const fixtureEnv = { ...process.env, CODEXPRO_HOME: state, CODEXPRO_ROOT: root,
  CODEXPRO_ALLOWED_ROOTS: root, CODEXPRO_TRUST_DIR: trustDir,
  CODEXPRO_OPERATION_DIR: path.join(state, "operations"),
  CODEXPRO_ACTIVITY_DIR: path.join(state, "activity"),
  CODEXPRO_JOB_DIR: path.join(state, "jobs"), CODEXPRO_BATCH_DIR: path.join(state, "batches"),
  CODEXPRO_GOAL_DIR: path.join(state, "goals"), CODEXPRO_GOALS: "1",
  CODEXPRO_ALLOW_NO_HTTP_TOKEN: "1", CODEXPRO_TOOL_CARDS: "0",
  CODEXPRO_REQUIRE_BASH_SESSION: "1", CODEXPRO_BASH_SESSION_ID: "maintenance-fixture"
};
function cli(action, flags = [], expected = true) {
  const r = spawnSync(process.execPath, ["scripts/codexpro.mjs", "hooks", "project", action, "--root", root, ...flags],
    { env: fixtureEnv, encoding: "utf8", timeout: 15000, windowsHide: true });
  assert.equal(r.status === 0, expected, r.stderr || r.stdout);
  return r.stdout;
}
const add = (code, expected = true) => cli("add", ["--event", "before_tool", "--exec", process.execPath,
  "--args-json=" + JSON.stringify(["-e", code]), "--timeout-ms", "3000"], expected);
let client;
try {
  console.log("[safety maintenance] hook creation, review, stale trust and revocation");
  cli("init");
  cli("init", [], false);
  let loaded = await readHookConfig(root);
  assert.equal((await projectTrustStatus(root, loaded.bytes, trustDir)).trusted, false);
  add("process.exit(0)");
  loaded = await readHookConfig(root);
  const reviewed = loaded.sha256;
  cli("enable", [], false);
  cli("enable", ["--sha256", "0".repeat(64)], false);
  cli("enable", ["--sha256", reviewed]);
  assert.equal((await projectTrustStatus(root, undefined, trustDir)).trusted, true);
  // Distinct 64-bit NTFS identities can round to the same Number. Simulate
  // a replacement between pathname inspection and descriptor open without
  // changing the real fixture, and require both security readers to reject it.
  const firstIdentity = 1n << 56n, replacedIdentity = firstIdentity + 1n;
  assert.equal(Number(firstIdentity), Number(replacedIdentity));
  async function withIdentityCollision(target, check) {
    const canonical = await fs.realpath(target);
    const originalStat = fs.lstat, originalOpen = fs.open;
    const matches = file => path.resolve(String(file)) === canonical;
    const setIdentity = (stat, id) => {
      stat.ino = typeof stat.ino === "bigint" ? id : Number(id);
      return stat;
    };
    try {
      fs.lstat = async (file, ...args) => {
        const stat = await originalStat(file, ...args);
        return matches(file) ? setIdentity(stat, firstIdentity) : stat;
      };
      fs.open = async (file, ...args) => {
        const handle = await originalOpen(file, ...args);
        if (matches(file)) {
          const original = handle.stat.bind(handle);
          handle.stat = async (...options) => setIdentity(await original(...options), replacedIdentity);
        }
        return handle;
      };
      await check();
    } finally { fs.lstat = originalStat; fs.open = originalOpen; }
  }
  await withIdentityCollision(loaded.path, async () => {
    await assert.rejects(readHookConfig(root), /changed during open/i);
  });
  const trustFiles = (await fs.readdir(trustDir)).filter(name => name.endsWith(".json"));
  assert.equal(trustFiles.length, 1);
  await withIdentityCollision(path.join(trustDir, trustFiles[0]), async () => {
    assert.equal((await projectTrustStatus(root, loaded.bytes, trustDir)).trusted, false);
  });
  assert.equal((await projectTrustStatus(root, undefined, trustDir)).trusted, true);
  assert.equal((await runHooks("before_tool", { root, trustDir, input: { tool: "read" } }))[0].status, "allowed");
  const beforeInvalid = (await readHookConfig(root)).sha256;
  add("bad\0argument", false);
  assert.equal((await readHookConfig(root)).sha256, beforeInvalid);
  add("process.exit(2)");
  const later = path.join(root, "later-hook.txt");
  add("require('node:fs').writeFileSync(" + JSON.stringify(later) + ", 'unexpected')");
  assert.equal((await projectTrustStatus(root, undefined, trustDir)).trusted, false);
  loaded = await readHookConfig(root);
  assert.equal((await runHooks("before_tool", { root, trustDir, input: { tool: "read" } }))[0].status, "skipped");
  cli("enable", ["--sha256", loaded.sha256]);
  assert.deepEqual((await runHooks("before_tool", { root, trustDir, input: { tool: "read" } })).map(item => item.status), ["allowed","blocked"]);
  await assert.rejects(fs.stat(later), { code: "ENOENT" });
  cli("disable");
  assert.equal((await projectTrustStatus(root, undefined, trustDir)).trusted, false);
  assert.equal((await readHookConfig(root)).sha256, loaded.sha256);
  cli("enable", ["--sha256", loaded.sha256]);
  await fs.writeFile(loaded.path, "{invalid");
  cli("disable");
  await fs.writeFile(loaded.path, loaded.bytes);
  assert.equal((await projectTrustStatus(root, undefined, trustDir)).trusted, false, "revocation must survive restoration of reviewed bytes");

  console.log("[safety maintenance] exact literal edit and existing-file replacement race");
  const config = loadConfig(["--root", root, "--allow-root", root, "--write", "workspace", "--bash", "off"]);
  const workspace = new WorkspaceManager(config).defaultWorkspace();
  const guard = new PathGuard(config);
  await writeTextFile(config, guard, workspace, "literal.txt", "before MATCH after", { overwrite: false });
  const literal = "$& $' $"+String.fromCharCode(96)+" $$";
  await editTextFile(config, guard, workspace, "literal.txt", "MATCH", literal);
  assert.equal(await fs.readFile(path.join(root,"literal.txt"),"utf8"), "before "+literal+" after");
  const target = path.join(root, "race.txt"), moved = path.join(root,"race-original.txt");
  await fs.writeFile(target,"same bytes",{flag:"wx"});
  const originalOpen = fs.open;
  let injected = false;
  try {
    fs.open = async (file, flags, ...args) => {
      if (!injected && path.resolve(String(file)) === target && flags === "r+") {
        injected = true;
        await fs.rename(target,moved);
        await fs.writeFile(target,"same bytes",{flag:"wx"});
      }
      return originalOpen(file, flags, ...args);
    };
    await assert.rejects(writeTextFile(config,guard,workspace,"race.txt","candidate"), /target changed/i);
  } finally { fs.open = originalOpen; }
  assert(injected);
  assert.equal(await fs.readFile(target,"utf8"),"same bytes");
  assert.equal(await fs.readFile(moved,"utf8"),"same bytes");

  console.log("[safety maintenance] credential and runtime state stay protected in every access profile");
  // A home-ancestor root must not expose the operator's Codex home, CodexPro state or known
  // credential locations, whichever profile is selected.
  const host = await createScratch();
  const hostRoot = path.join(host.root, "home"), hostState = path.join(hostRoot, ".codexpro"), hostCodex = path.join(hostRoot, ".codex");
  const stateEnv = { CODEXPRO_HOME: hostState, CODEXPRO_OPERATION_DIR: path.join(hostState, "operations"),
    CODEXPRO_CHECKPOINT_DIR: path.join(hostState, "checkpoints"), CODEXPRO_ACTIVITY_DIR: path.join(hostState, "activity"),
    CODEXPRO_TRUST_DIR: path.join(hostState, "trust"), CODEXPRO_JOB_DIR: path.join(hostState, "jobs"),
    CODEXPRO_BATCH_DIR: path.join(hostState, "batches"), CODEXPRO_GOAL_DIR: path.join(hostState, "goals") };
  const secretFiles = [".codexpro/user-preferences.json", ".codex/auth.json", ".codex/config.toml", ".npmrc", ".netrc", ".pypirc",
    "cert.pfx", "cert.p12", ".ssh/id_ed25519",
    ...["secrets", "profiles", "hooks", "bin", "runtime", "operations", "checkpoints", "activity", "trust", "jobs", "batches", "goals"]
      .map(name => path.join(".codexpro", name, "fixture.txt")),
    ...[".aws", ".kube", ".gnupg"].map(name => path.join(name, "fixture.txt"))].map(file => file.split(path.sep).join("/"));
  for (const file of secretFiles) {
    await fs.mkdir(path.dirname(path.join(hostRoot, file)), { recursive: true });
    await fs.writeFile(path.join(hostRoot, file), "credential fixture", { flag: "wx" });
  }
  const linkTarget = path.join(hostRoot, "real", "note.txt"), linkAlias = path.join(hostRoot, "alias", "note.txt");
  await fs.mkdir(path.dirname(linkTarget), { recursive: true });
  await fs.mkdir(path.dirname(linkAlias), { recursive: true });
  await fs.writeFile(linkTarget, "linked fixture", { flag: "wx" });
  await fs.link(linkTarget, linkAlias);
  const savedStateEnv = Object.fromEntries(Object.keys(stateEnv).map(key => [key, process.env[key]]));
  Object.assign(process.env, stateEnv);
  try {
    for (const [label, expectedProfile, profileArgs] of [
      ["safe", "safe", ["--access-profile", "safe", "--bash", "off"]],
      ["legacy-full", "legacy-full", ["--bash", "full", "--write", "workspace"]],
      ["full", "full", ["--access-profile", "full", "--bash", "full", "--write", "workspace"]],
      ["unrestricted", "unrestricted", ["--access-profile", "unrestricted", "--bash", "full", "--write", "workspace"]]
    ]) {
      const profileConfig = loadConfig(["--root", hostRoot, "--allow-root", hostRoot, "--codex-dir", hostCodex, ...profileArgs]);
      assert.equal(profileConfig.accessProfile, expectedProfile, label);
      const manager = new WorkspaceManager(profileConfig);
      const hostWorkspace = manager.defaultWorkspace();
      const hostGuard = new PathGuard(profileConfig);
      assert.equal(hostGuard.resolve(hostWorkspace, "notes.txt").relPath, "notes.txt", label + " still resolves ordinary files");
      for (const file of secretFiles) {
        assert.throws(() => hostGuard.resolve(hostWorkspace, file), /blocked by safety rules/i, label + " must not read " + file);
        assert.throws(() => hostGuard.resolve(hostWorkspace, file, { forWrite: true }), /blocked by safety rules/i, label + " must not write " + file);
      }
      assert.throws(() => hostGuard.resolve(hostWorkspace, "alias/note.txt"), /hardlink alias/i, label + " must not read through an unverified hardlink alias");
      if (expectedProfile !== "full") {
        assert.throws(() => manager.openWorkspace(path.join(hostState, "secrets")), /Protected runtime state cannot be selected/i,
          label + " must not select runtime state as a workspace root");
      }
    }
    console.log("[safety maintenance] D-046: the Codex CLI home may open as a workspace root, interior protections intact");
    for (const [label, profileArgs] of [
      ["safe", ["--access-profile", "safe", "--bash", "off"]],
      ["legacy-full", ["--bash", "full", "--write", "workspace"]],
      ["unrestricted", ["--access-profile", "unrestricted", "--bash", "full", "--write", "workspace"]]
    ]) {
      const profileConfig = loadConfig(["--root", hostRoot, "--allow-root", hostRoot, "--codex-dir", hostCodex, ...profileArgs]);
      const manager = new WorkspaceManager(profileConfig);
      const codexWorkspace = manager.openWorkspace(hostCodex);
      assert.equal(codexWorkspace.root, await fs.realpath(hostCodex), label + " opens the Codex CLI home as a workspace root (D-046)");
      const codexGuard = new PathGuard(profileConfig);
      assert.equal(codexGuard.resolve(codexWorkspace, "auth.json").relPath, "auth.json", label + " resolves plain application state inside the Codex CLI home");
      assert.throws(() => codexGuard.resolve(codexWorkspace, "session.key"), /blocked by safety rules/i, label + " still blocks key material inside the Codex CLI home");
      await fs.mkdir(path.join(hostCodex, "sessions"), { recursive: true });
      const sessionsRoot = manager.openWorkspace(path.join(hostCodex, "sessions"));
      assert.equal(await fs.realpath(sessionsRoot.root), await fs.realpath(path.join(hostCodex, "sessions")), label + " admits a directory inside the Codex CLI home");
    }
    const fullCodexConfig = loadConfig(["--root", hostCodex, "--allow-root", hostCodex, "--codex-dir", hostCodex, "--access-profile", "full", "--bash", "full", "--write", "workspace"]);
    const fullCodexWorkspace = new WorkspaceManager(fullCodexConfig).defaultWorkspace();
    assert.equal(fullCodexWorkspace.root, await fs.realpath(hostCodex), "full profile admits its explicitly configured Codex CLI home");
  } finally {
    for (const [key, value] of Object.entries(savedStateEnv)) { if (value === undefined) delete process.env[key]; else process.env[key] = value; }
    await fs.unlink(linkAlias);
    await removeScratch(host);
  }

  console.log("[safety maintenance] cleanup metadata revalidation");
  const changed = await createScratch();
  const changedFile = path.join(changed.root,"changed.txt");
  const keep = path.join(changed.root,"keep.txt");
  await fs.writeFile(changedFile,"before",{flag:"wx"});
  await fs.writeFile(keep,"keep",{flag:"wx"});
  const originalLstat = fs.lstat;
  let visits=0;
  try {
    fs.lstat = async (file,...args) => {
      if (path.resolve(String(file)) === changedFile && ++visits === 2) await fs.writeFile(changedFile,"changed content");
      return originalLstat(file,...args);
    };
    await assert.rejects(removeScratch(changed), /filesystem identity changed/i);
    assert.equal(await fs.readFile(changedFile,"utf8"),"changed content");
    assert.equal(await fs.readFile(keep,"utf8"),"keep");
  } finally { fs.lstat=originalLstat; await removeScratch(changed); }

  console.log("[safety maintenance] live isolated MCP policy and execution routes");
  await fs.mkdir(path.join(root,"private"));
  await fs.writeFile(path.join(root,"private","marker.txt"),"private fixture");
  await fs.writeFile(path.join(root,"public.txt"),"public fixture");
  await fs.writeFile(path.join(root,"package.json"),JSON.stringify({scripts:{test:"node test.cjs"}}));
  await fs.writeFile(path.join(root,"test.cjs"),"require('node:fs').writeFileSync('check-marker.txt','unexpected');");
  await fs.writeFile(path.join(root,"src.ts"),"export const x = 1;\n");
  await fs.writeFile(path.join(root,".codexpro-policy.json"),JSON.stringify({version:2,toolRules:[
    {action:"read",resource:"private/**",effect:"deny"},
    {action:"search",resource:"private",effect:"deny"},
    {action:"bash",resource:"printf policy-denied",effect:"deny"},
    {action:"bash",resource:"npm test",effect:"deny"}
  ]}));
  const transport = new StdioClientTransport({ command:process.execPath,
    args:["dist/stdio.js","--root",root,"--allow-root",root,"--bash","full","--write","workspace","--tool-mode","full"],
    env:fixtureEnv });
  client = new Client({name:"safety-maintenance-smoke",version:"1"});
  await client.connect(transport);
  const call=(name,args={})=>client.callTool({name,arguments:args});
  const deny=async(name,args,pattern=/denied by workspace policy/i)=>{
    const result=await call(name,args);
    assert.equal(result.isError,true,name+": "+JSON.stringify(result));
    assert.match(JSON.stringify(result),pattern,name);
  };
  const session_id="maintenance-fixture";
  await deny("read",{path:"private/marker.txt"});
  await deny("read_many",{items:[{path:"public.txt"},{path:"private/marker.txt"}]});
  await deny("search",{path:"private",query:"fixture"});
  await deny("search_many",{items:[{root:"private",query:"fixture"}]});
  await deny("bash",{command:"printf policy-denied",session_id});
  await deny("start_workspace_process",{command:"printf policy-denied",session_id});
  await deny("bash",{command:"printf safe"},/session/i);
  const benign=await call("bash",{command:"printf safe",session_id,transcript:"full"});
  assert.equal(benign.structuredContent.stdout,"safe");
  const checks=await call("run_checks");
  const check=checks.structuredContent.checks.find(item=>item.command==="npm test");
  assert(check,"fixture test must be discoverable");
  await deny("run_checks",{check_ids:[check.id],session_id});
  await deny("start_checks",{check_ids:[check.id],session_id});
  await deny("verify_changes",{changed_paths:["src.ts"],session_id});
  await deny("start_verification",{changed_paths:["src.ts"],session_id});
  await assert.rejects(fs.stat(path.join(root,"check-marker.txt")),{code:"ENOENT"});
  const tools=(await client.listTools()).tools.map(tool=>tool.name);
  if (tools.includes("propose_goal")) {
    const proposed=await call("propose_goal",{title:"Denied fixture",tasks:[{id:"test",title:"Denied command",kind:"command",command:"printf policy-denied"}]});
    assert(!proposed.isError,JSON.stringify(proposed));
    const {id,fingerprint}=proposed.structuredContent;
    const approved=await call("approve_goal",{goal_id:id,fingerprint});
    assert(!approved.isError,JSON.stringify(approved));
    await deny("start_goal",{goal_id:id,session_id});
    await deny("resume_goal",{goal_id:id},/session/i);
  }
  console.log("safety maintenance smoke passed");
} finally {
  try { await client?.close(); } finally {
    if (originalHome===undefined) delete process.env.CODEXPRO_HOME; else process.env.CODEXPRO_HOME=originalHome;
    await removeScratch(receipt);
  }
}
