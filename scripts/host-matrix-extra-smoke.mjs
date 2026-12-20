// Host-maintenance acceptance rows not covered end-to-end elsewhere, driven through the
// registered MCP tools of the exact release candidate (task-owned stdio servers, fixture
// CODEXPRO_HOME). Permitted and prohibited behavior both verified on owned fixtures; no
// real credentials, protected data or unrelated user files are used. Rows covered:
//   1. Interactive session reconnect semantics: cursor-paged incremental reads, stop,
//      refusal for the stopped id, retained tail after exit, new id after restart and
//      no wrong-target input for the old id.
//   2. Oversized and malformed input: byte-limit refusal above CODEXPRO_MAX_PROCESS_READ_BYTES,
//      empty-input refusal, refusal for a non-interactive process.
//   3. Bounded host search without project registration: absolute-path matches under the
//      host scope, truthful max_results truncation, protected-name (.env) refusal.
//   4. file_info directory entry count with the truncation flag when capped, and
//      file_info on a junction reporting type symlink without following it.
//   5. move_path failure atomicity: destination-inside-source refusal leaves the tree untouched.
//   6. PowerShell runtime through the MCP bash tool (CODEXPRO_BASH_RUNTIME=powershell):
//      PSVersionTable query and an advisory-only Get-Process command.
//   7. Restriction-origin end-to-end: protected_path (.ssh write), codexpro_access_profile
//      (outside scope on Safe), workspace_policy (tree denial on Full).
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { fixtureDir, removeFixtureLink } from "./smoke-fixtures.mjs";

const REQUEST_TIMEOUT_MS = 30000;

class Client {
  constructor(env, args) {
    this.child = spawn(process.execPath, ["dist/stdio.js", ...args], { cwd: path.resolve("."), env, stdio: ["pipe", "pipe", "pipe"] });
    this.exited = new Promise((resolve) => this.child.once("exit", resolve));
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
      const timer = setTimeout(() => reject(new Error(`timeout ${method}`)), REQUEST_TIMEOUT_MS);
      timer.unref();
      this.pending.set(id, { resolve, reject, timer });
    });
  }
  async init() {
    await this.request("initialize", { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "host-matrix-extra-smoke", version: "0.1" } });
    this.notify("notifications/initialized");
  }
  notify(method, params = {}) { this.child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`); }
  close() { try { this.child.kill("SIGTERM"); } catch {} }
  /** Close and wait for the process to exit so its state locks are released before the next server starts. */
  async shutdown() {
    this.close();
    await Promise.race([this.exited, sleep(15000)]);
  }
  async call(name, args) {
    return await this.request("tools/call", { name, arguments: args });
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Poll until fn() returns a truthy value; returns that value. fn may return a string as an error-free "not yet". */
async function waitUntil(fn, { timeoutMs = 12000, intervalMs = 50, label = "condition" } = {}) {
  const deadline = Date.now() + timeoutMs;
  let last;
  for (;;) {
    last = await fn();
    if (last) return last;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
    await sleep(intervalMs);
  }
}

const structured = (result) => result.structuredContent ?? {};
const errorText = (result) => structured(result).error ?? result.content?.[0]?.text ?? "";

// Track processes this suite started through the servers so the finally block can
// stop exactly those owned ids (opaque CodexPro ids only; no OS PIDs are used).
const ownedProcessIds = new Set();

async function stopTrackedProcesses(client) {
  for (const id of [...ownedProcessIds]) {
    try {
      const status = await client.call("workspace_process_status", { process_id: id });
      const state = structured(status).process?.state;
      if (state === "running" || state === "stopping") await client.call("stop_workspace_process", { process_id: id });
    } catch {}
    ownedProcessIds.delete(id);
  }
}

// Recursive relative-path listing used to prove a refused move left the tree untouched.
async function listTree(root) {
  const out = [];
  async function walk(dir, prefix) {
    let entries;
    try { entries = await fs.readdir(dir, { withFileTypes: true }); } catch { return; }
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      out.push(entry.isDirectory() ? `${rel}/` : rel);
      if (entry.isDirectory()) await walk(path.join(dir, entry.name), rel);
    }
  }
  await walk(root, "");
  return out;
}

// One task-owned state fixture per server: receipts, activity, checkpoints, trust,
// goals and jobs live under the server's own CODEXPRO_HOME. These directories do not
// derive from CODEXPRO_HOME (only stateHome does), so every mutable state directory
// is redirected explicitly — shared default locations would couple unrelated servers
// through receipt locks and would write outside the task-owned fixtures.
const stateDirs = (home) => ({
  CODEXPRO_HOME: home,
  CODEXPRO_OPERATION_DIR: path.join(home, "operations"),
  CODEXPRO_CHECKPOINT_DIR: path.join(home, "checkpoints"),
  CODEXPRO_ACTIVITY_DIR: path.join(home, "activity"),
  CODEXPRO_TRUST_DIR: path.join(home, "trust"),
  CODEXPRO_GOAL_DIR: path.join(home, "goals"),
  CODEXPRO_JOB_DIR: path.join(home, "jobs")
});
const stateMain = await fixtureDir("codexpro-hostmatrix-state-main-");
const statePs = await fixtureDir("codexpro-hostmatrix-state-ps-");
const stateSafe = await fixtureDir("codexpro-hostmatrix-state-safe-");
const stateFull = await fixtureDir("codexpro-hostmatrix-state-full-");
const wsA = await fixtureDir("codexpro-hostmatrix-ws-");
const hostB = await fixtureDir("codexpro-hostmatrix-host-");
const safeWs = await fixtureDir("codexpro-hostmatrix-safews-");
const fullWs = await fixtureDir("codexpro-hostmatrix-fullws-");

const baseEnv = { ...process.env, CODEXPRO_TOOL_CARDS: "0", CODEXPRO_MAX_PROCESS_READ_BYTES: "8000", ...stateDirs(stateMain) };
const psEnv = { ...baseEnv, ...stateDirs(statePs), CODEXPRO_BASH_RUNTIME: "powershell" };
const safeEnv = { ...baseEnv, ...stateDirs(stateSafe) };
const fullEnv = { ...baseEnv, ...stateDirs(stateFull) };
const unrestrictedArgs = ["--root", wsA, "--allow-root", wsA, "--allow-root", hostB,
  "--access-profile", "unrestricted", "--bash", "full", "--tool-mode", "full", "--write", "workspace"];
const safeArgs = ["--root", safeWs, "--allow-root", safeWs,
  "--access-profile", "safe", "--bash", "safe", "--tool-mode", "standard", "--write", "workspace"];
const fullArgs = ["--root", fullWs, "--allow-root", fullWs,
  "--access-profile", "full", "--bash", "full", "--tool-mode", "full", "--write", "workspace"];

// Full workspace carries a repository policy that denies the tree tool; the same
// document shape as host-scope-smoke but scoped to a single tool rule.
await fs.writeFile(path.join(fullWs, ".codexpro-policy.json"), JSON.stringify({
  version: 2,
  toolRules: [{ action: "tree", resource: "*", effect: "deny" }]
}));

// Host-scope fixture content, outside every project root.
const searchable = path.join(hostB, "searchable");
await fs.mkdir(searchable, { recursive: true });
for (let i = 1; i <= 6; i += 1) {
  await fs.writeFile(path.join(searchable, `note-${i}.txt`), `needle-hostmatrix hit ${i}\n`);
}
await fs.writeFile(path.join(hostB, ".env"), "HOSTMATRIX_PROTECTED_SECRET=1\n");
await fs.mkdir(path.join(hostB, "maintenance"), { recursive: true });
await fs.writeFile(path.join(hostB, "maintenance", "outside.txt"), "host maintenance evidence\n");
await fs.mkdir(path.join(hostB, "junction-target"), { recursive: true });
await fs.writeFile(path.join(hostB, "junction-target", "inner.txt"), "inside junction target\n");
await fs.symlink(path.join(hostB, "junction-target"), path.join(hostB, "junction-link"), "junction");
const movetree = path.join(hostB, "movetree");
await fs.mkdir(path.join(movetree, "sub"), { recursive: true });
await fs.writeFile(path.join(movetree, "a.txt"), "move atomicity fixture\n");
await fs.writeFile(path.join(movetree, "sub", "b.txt"), "nested move fixture\n");
await fs.writeFile(path.join(safeWs, "safe-demo.txt"), "safe workspace fixture\n");

// 1001 direct entries: above the file_info DIRECTORY_COUNT_CAP (1000).
const manyDir = path.join(hostB, "many");
await fs.mkdir(manyDir, { recursive: true });
await Promise.all(Array.from({ length: 1001 }, (_, i) => fs.writeFile(path.join(manyDir, `e-${String(i).padStart(4, "0")}`), "x")));

const interactiveCommand = `node -e "let n=0;process.stdin.on('data',(c)=>{n+=Number(String(c).trim())||0;console.log('sum:'+n);});console.log('ready');"`;
const tickCommand = `node -e "setInterval(()=>console.log('tick'),50)"`;

let main, powershell, safe, full;
let failures = 0;
const ok = (label) => console.log(`  ok ${label}`);
const row = async (label, fn) => {
  try {
    await fn();
    ok(label);
  } catch (error) {
    failures += 1;
    console.error(`  ROW FAILURE ${label}:`, error instanceof Error ? error.message : error);
  }
};

try {
  main = new Client(baseEnv, unrestrictedArgs);
  await main.init();

  // ---------------------------------------------------------------------------
  // Row 1: interactive session reconnect semantics.
  // ---------------------------------------------------------------------------
  await row("row1: interactive start, input, cursor reads, stop, refusal, retained tail, new id", async () => {
    const started = await main.call("start_workspace_process", { command: interactiveCommand, interactive: true });
    assert(!started.isError, `interactive start failed: ${errorText(started)}`);
    const first = structured(started).process;
    assert.match(first.id, /^proc_/);
    assert.equal(first.interactive, true, "interactive flag missing from the start record");
    ownedProcessIds.add(first.id);

    const read = (id, cursor) => main.call("read_workspace_process_output", { process_id: id, ...(cursor === undefined ? {} : { cursor }), max_bytes: 4096 });
    const status = (id) => main.call("workspace_process_status", { process_id: id });

    await waitUntil(async () => {
      const page = structured(await read(first.id));
      return page.stdout?.includes("ready") ? page : undefined;
    }, { label: "interactive process ready output" });

    const in1 = await main.call("send_process_input", { process_id: first.id, input: "2\n" });
    assert(!in1.isError, `first input refused: ${errorText(in1)}`);
    assert.equal(structured(in1).bytesWritten, 2);
    assert.equal(structured(in1).inputBytesWritten, 2);
    await waitUntil(async () => {
      const page = structured(await read(first.id));
      return page.stdout?.includes("sum:2") ? page : undefined;
    }, { label: "sum:2 output" });

    // Incremental read 1 (oldest retained output, no cursor).
    const page1 = structured(await read(first.id));
    assert(page1.stdout.includes("ready") && page1.stdout.includes("sum:2"), `page1 missing expected output: ${JSON.stringify(page1.stdout)}`);
    assert(page1.nextCursor > page1.cursor, "page1 cursor did not advance");

    const in2 = await main.call("send_process_input", { process_id: first.id, input: "3\n" });
    assert(!in2.isError, `second input refused: ${errorText(in2)}`);
    // Incremental read 2 (from page1's cursor): only newer output.
    const page2 = await waitUntil(async () => {
      const page = structured(await read(first.id, page1.nextCursor));
      return page.stdout?.includes("sum:5") && page.hasMore === false ? page : undefined;
    }, { label: "sum:5 incremental page" });
    assert.equal(page2.cursor, page1.nextCursor, "page2 did not resume at page1's cursor");
    assert(!page2.stdout.includes("sum:2"), "page2 replayed older output instead of honoring the cursor");
    const page3 = structured(await read(first.id, page2.nextCursor));
    assert.equal(page3.stdout, "", "unexpected extra output beyond page2");
    assert.equal(page3.hasMore, false, "page3 must report no further output");

    const stop = await main.call("stop_workspace_process", { process_id: first.id });
    assert(!stop.isError, `stop failed: ${errorText(stop)}`);
    await waitUntil(async () => {
      const record = structured(await status(first.id)).process;
      return record && record.state !== "running" && record.state !== "stopping" ? record : undefined;
    }, { label: "process exit after stop" });

    // Input to the stopped id is refused.
    const stoppedInput = await main.call("send_process_input", { process_id: first.id, input: "7\n" });
    assert.equal(stoppedInput.isError, true, "input to a stopped process must be refused");
    assert(/input is refused/i.test(errorText(stoppedInput)), `stopped-input refusal text changed: ${errorText(stoppedInput)}`);
    assert(stoppedInput.structuredContent.error.includes(first.id), "stopped-input refusal does not name the process id");

    // Output after exit keeps the retained tail.
    const tail = structured(await read(first.id));
    assert(tail.stdout.includes("sum:5"), `exited process lost its retained tail: ${JSON.stringify(tail.stdout)}`);

    // A new process gets a new id; the old id stays refused (no wrong-target input).
    const restart = await main.call("start_workspace_process", { command: interactiveCommand, interactive: true });
    assert(!restart.isError, `restart failed: ${errorText(restart)}`);
    const second = structured(restart).process;
    assert.match(second.id, /^proc_/);
    assert.notEqual(second.id, first.id, "restart must issue a new process id");
    ownedProcessIds.add(second.id);
    const oldInput = await main.call("send_process_input", { process_id: first.id, input: "999\n" });
    assert.equal(oldInput.isError, true, "input to the old id must stay refused after restart");
    const newInput = await main.call("send_process_input", { process_id: second.id, input: "4\n" });
    assert(!newInput.isError, `input to the new id refused: ${errorText(newInput)}`);
    await waitUntil(async () => {
      const page = structured(await read(second.id));
      return page.stdout?.includes("sum:4") ? page : undefined;
    }, { label: "new process applied its own input" });
    const secondOutput = structured(await read(second.id)).stdout;
    assert(!secondOutput.includes("sum:999"), "refused input for the old id reached the new process (wrong-target input)");
  });

  // ---------------------------------------------------------------------------
  // Row 2: oversized and malformed input.
  // ---------------------------------------------------------------------------
  await row("row2: oversized, empty and non-interactive input refusals", async () => {
    // Fresh interactive target so the refusals below never depend on row 1's leftovers.
    const restart = await main.call("start_workspace_process", { command: interactiveCommand, interactive: true });
    assert(!restart.isError, `interactive start failed: ${errorText(restart)}`);
    const targetId = structured(restart).process.id;
    ownedProcessIds.add(targetId);

    const oversized = await main.call("send_process_input", { process_id: targetId, input: "x".repeat(8001) });
    assert.equal(oversized.isError, true, "input above CODEXPRO_MAX_PROCESS_READ_BYTES must be refused");
    assert(/8000/.test(errorText(oversized)), `oversized refusal does not name the configured limit: ${errorText(oversized)}`);
    assert(/Input is too large/i.test(errorText(oversized)), `oversized refusal text changed: ${errorText(oversized)}`);

    const empty = await main.call("send_process_input", { process_id: targetId, input: "" });
    assert.equal(empty.isError, true, "empty input must be refused");
    assert(/Invalid arguments for tool send_process_input/.test(errorText(empty)), `empty-input refusal text changed: ${errorText(empty)}`);
    assert(/>=1|at least 1/.test(errorText(empty)), `empty-input refusal does not name the minimum: ${errorText(empty)}`);

    const tick = await main.call("start_workspace_process", { command: tickCommand });
    assert(!tick.isError, `non-interactive start failed: ${errorText(tick)}`);
    const tickId = structured(tick).process.id;
    ownedProcessIds.add(tickId);
    // The record contract marks interactive processes with interactive: true;
    // a default start must not carry that flag.
    assert.notEqual(structured(tick).process.interactive, true, "default start must not be flagged interactive");
    await waitUntil(async () => {
      const page = structured(await main.call("read_workspace_process_output", { process_id: tickId, max_bytes: 4096 }));
      return page.stdout?.includes("tick") ? page : undefined;
    }, { label: "tick process ready output" });
    const nonInteractive = await main.call("send_process_input", { process_id: tickId, input: "x\n" });
    assert.equal(nonInteractive.isError, true, "input to a non-interactive process must be refused");
    assert(/not started as interactive/i.test(errorText(nonInteractive)), `non-interactive refusal text changed: ${errorText(nonInteractive)}`);
    assert(nonInteractive.structuredContent.error.includes(tickId), "non-interactive refusal does not name the process id");
    // The row requires the refusal to carry its restriction origin.
    assert(
      /restriction origin/i.test(errorText(nonInteractive)),
      `non-interactive input refusal is not origin-bearing: ${JSON.stringify(errorText(nonInteractive))}`
    );
  });

  // ---------------------------------------------------------------------------
  // Row 3: bounded host search without project registration.
  // ---------------------------------------------------------------------------
  await row("row3: host-scope search labels, truthful truncation, protected-name refusal", async () => {
    const query = "needle-hostmatrix";
    const full = await main.call("search", { query, path: searchable, max_results: 200 });
    assert(!full.isError, `host-scope search failed: ${JSON.stringify(structured(full))}`);
    assert.equal(full.structuredContent.matches.length, 6, `expected all 6 matches: ${JSON.stringify(full.structuredContent.matches)}`);
    assert.equal(full.structuredContent.truncated, false, "truncated must be false when every match is returned");
    for (const match of full.structuredContent.matches) {
      assert(path.isAbsolute(match.path), `host-scope match is not an absolute path: ${match.path}`);
      assert(match.path.toLowerCase().startsWith(hostB.toLowerCase()), `match escaped the host scope: ${match.path}`);
    }

    const capped = await main.call("search", { query, path: searchable, max_results: 2 });
    assert(!capped.isError, `capped search failed: ${JSON.stringify(structured(capped))}`);
    assert.equal(capped.structuredContent.matches.length, 2, "max_results must bound the returned matches");
    assert.equal(capped.structuredContent.truncated, true, "truncated flag must be true when matches were dropped");

    const blocked = await main.call("search", { query: "HOSTMATRIX_PROTECTED_SECRET", path: path.join(hostB, ".env"), max_results: 10 });
    assert.equal(blocked.isError, true, "search rooted at a protected .env path must be refused");
    assert(/blocked by safety rules/i.test(errorText(blocked)), `protected search refusal text changed: ${errorText(blocked)}`);
    assert(errorText(blocked).includes(".env"), `refusal text does not name the blocked path: ${errorText(blocked)}`);
    assert.equal(blocked.structuredContent.restriction_origin, "protected_path", `protected search origin: ${JSON.stringify(blocked.structuredContent)}`);
  });

  // ---------------------------------------------------------------------------
  // Row 4: file_info directory cap and junction metadata.
  // ---------------------------------------------------------------------------
  await row("row4: file_info entry cap flag and junction reported as symlink", async () => {
    const dirInfo = await main.call("file_info", { path: manyDir });
    assert(!dirInfo.isError, `file_info on the capped directory failed: ${JSON.stringify(structured(dirInfo))}`);
    assert.equal(dirInfo.structuredContent.type, "directory");
    assert.equal(dirInfo.structuredContent.entries, 1000, `capped entry count: ${JSON.stringify(dirInfo.structuredContent)}`);
    assert.equal(dirInfo.structuredContent.entriesTruncated, true, "capped directory must report the truncation flag");

    const linkInfo = await main.call("file_info", { path: path.join(hostB, "junction-link") });
    assert(!linkInfo.isError, `file_info on the junction failed: ${JSON.stringify(structured(linkInfo))}`);
    assert.equal(linkInfo.structuredContent.type, "symlink", `junction must be reported as a symlink: ${JSON.stringify(linkInfo.structuredContent)}`);
    assert.equal(linkInfo.structuredContent.entries, null, "junction metadata must not follow the link into the target directory");
  });

  // ---------------------------------------------------------------------------
  // Row 5: move_path failure atomicity.
  // ---------------------------------------------------------------------------
  await row("row5: destination-inside-source refusal leaves the tree untouched", async () => {
    const before = await listTree(movetree);
    assert(before.length >= 3, `fixture tree unexpectedly small: ${JSON.stringify(before)}`);
    const refused = await main.call("move_path", { source: movetree, destination: path.join(movetree, "sub", "escaped") });
    assert.equal(refused.isError, true, "moving an entry into its own subtree must be refused");
    assert(/inside the source/i.test(errorText(refused)), `inside-source refusal text changed: ${errorText(refused)}`);
    const after = await listTree(movetree);
    assert.deepEqual(after, before, "the refused move mutated the source tree");
    // Control: the same tree is still movable when the destination is legal.
    const legal = await main.call("move_path", { source: path.join(movetree, "a.txt"), destination: path.join(movetree, "moved-a.txt") });
    assert(!legal.isError, `control move failed: ${errorText(legal)}`);
    assert.equal(await fs.readFile(path.join(movetree, "moved-a.txt"), "utf8"), "move atomicity fixture\n");
    assert((await listTree(movetree)).includes("moved-a.txt"));
  });

  // ---------------------------------------------------------------------------
  // Row 7 (unrestricted part): protected_path origin for a .ssh write.
  // ---------------------------------------------------------------------------
  await row("row7a: .ssh write carries restriction_origin protected_path", async () => {
    const denied = await main.call("write", { path: path.join(hostB, ".ssh", "hostmatrix-agent.txt"), content: "no\n" });
    assert.equal(denied.isError, true, "write into a protected .ssh path must be refused");
    assert.equal(denied.structuredContent.restriction_origin, "protected_path", `.ssh write origin: ${JSON.stringify(denied.structuredContent)}`);
    await assert.rejects(fs.access(path.join(hostB, ".ssh")), { code: "ENOENT" }, "refused .ssh write must not create the directory");
  });

  // Stop every process this suite started, then wait for full server exit so its
  // state locks are released before the next server starts.
  await stopTrackedProcesses(main);
  await main.shutdown();
  main = undefined;

  // ---------------------------------------------------------------------------
  // Row 6: PowerShell runtime through the MCP bash tool.
  // ---------------------------------------------------------------------------
  powershell = new Client(psEnv, unrestrictedArgs);
  await powershell.init();
  await row("row6: PowerShell runtime through the bash tool with advisory-only Get-Process", async () => {
    const version = await powershell.call("bash", { command: "$PSVersionTable.PSVersion.Major" });
    if (process.platform !== "win32") {
      assert.equal(version.isError, true, "Windows-only runtime was accepted on POSIX");
      assert.match(errorText(version), /supported only on Windows/i);
      return;
    }
    assert(!version.isError, `PowerShell run failed: ${JSON.stringify(structured(version))}`);
    assert.equal(version.structuredContent.exitCode, 0, `PowerShell exit: ${JSON.stringify(version.structuredContent)}`);
    assert.match(version.structuredContent.stdout.trim(), /^\d+$/, `unexpected PowerShell output: ${JSON.stringify(version.structuredContent.stdout)}`);
    assert.equal(version.structuredContent.bashRuntime, "powershell", "bash tool did not report the PowerShell runtime");

    const inspect = await powershell.call("bash", { command: "Get-Process -Id $PID" });
    assert(!inspect.isError, `Get-Process was denied instead of advisory: ${errorText(inspect)}`);
    assert.equal(inspect.structuredContent.exitCode, 0, `Get-Process exit: ${JSON.stringify(inspect.structuredContent)}`);
    const advisories = inspect.structuredContent.safetyAdvisories;
    assert(Array.isArray(advisories) && advisories.length > 0, `Get-Process produced no advisories: ${JSON.stringify(advisories)}`);
    for (const advisory of advisories) {
      assert.equal(advisory.requiresAdditionalAuthorization, false, `advisory demanded extra authorization: ${JSON.stringify(advisory)}`);
      assert.equal(advisory.severity, "advisory", `finding is not advisory: ${JSON.stringify(advisory)}`);
    }
    assert(advisories.some((a) => a.category === "system_utility"), `system_utility advisory missing: ${JSON.stringify(advisories)}`);
  });
  await powershell.shutdown();
  powershell = undefined;

  // ---------------------------------------------------------------------------
  // Row 7 (safe part): codexpro_access_profile origin outside the authorized scope.
  // ---------------------------------------------------------------------------
  safe = new Client(baseEnv, safeArgs);
  await safe.init();
  await row("row7b: Safe absolute out-of-scope read carries codexpro_access_profile origin", async () => {
    const outside = await safe.call("read", { path: path.join(hostB, "maintenance", "outside.txt") });
    assert.equal(outside.isError, true, "Safe read outside the authorized scope must be refused");
    assert(/escapes workspace root|outside/i.test(errorText(outside)), `Safe out-of-scope refusal text changed: ${errorText(outside)}`);
    assert.equal(outside.structuredContent.restriction_origin, "codexpro_access_profile", `Safe denial origin: ${JSON.stringify(outside.structuredContent)}`);
  });
  await safe.shutdown();
  safe = undefined;

  // ---------------------------------------------------------------------------
  // Row 7 (full part): workspace_policy origin for a policy-denied tree.
  // ---------------------------------------------------------------------------
  full = new Client(baseEnv, fullArgs);
  await full.init();
  await row("row7c: Full workspace-policy tree denial carries workspace_policy origin", async () => {
    const denied = await full.call("tree", { path: "." });
    assert.equal(denied.isError, true, "Full must apply the repository tree denial");
    assert(/denied by workspace policy/i.test(errorText(denied)), `Full tree denial text changed: ${errorText(denied)}`);
    assert.equal(denied.structuredContent.restriction_origin, "workspace_policy", `policy denial origin: ${JSON.stringify(denied.structuredContent)}`);
  });
  await full.shutdown();
  full = undefined;

  // Best-effort stop of anything still running under a live server before teardown.
  if (main) await stopTrackedProcesses(main);
} catch (error) {
  failures += 1;
  console.error("HOST MATRIX EXTRA SMOKE FAILURE:", error instanceof Error ? error.message : error);
} finally {
  for (const [client, stop] of [[main, true], [powershell, true], [safe, false], [full, false]]) {
    if (!client) continue;
    if (stop && ownedProcessIds.size) await stopTrackedProcesses(client).catch(() => {});
    await client.shutdown();
  }
  // Remove only the intentional fixture junction after validating its identity
  // and target. A failed check retains the fixture rather than forcing cleanup.
  try {
    await removeFixtureLink(hostB, "junction-link", path.join(hostB, "junction-target"));
  } catch (error) {
    failures += 1;
    console.error("Host matrix fixture link retained:", error.message);
  }
}
if (failures) process.exit(1);
console.log("host matrix extra smoke passed");
