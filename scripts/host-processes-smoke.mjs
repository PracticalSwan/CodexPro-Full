import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import path from "node:path";
import { loadConfig } from "../dist/config.js";
import { listHostProcesses, parseWindowsProcessJson, parsePsOutput } from "../dist/hostProcesses.js";
import { fixtureDir } from "./smoke-fixtures.mjs";

const root = await fixtureDir("codexpro-hostproc-");
const config = loadConfig(["--root", root, "--allow-root", root]);
const ROW_KEYS = ["cpuSeconds", "memoryBytes", "name", "parentPid", "pid", "startedAt", "status"];
const MARKER = "SK-CODEXPROSYNTHETICFAKE0000TOKEN";
const pids = (snapshot) => snapshot.processes.map((row) => row.pid);
// POSIX process names are OS metadata, not necessarily the executable basename.
// Node 24 Linux can expose MainThread. Sample only the test-owned PID's name.
function observedProcessName(pid) {
  if (process.platform === "win32") return path.basename(process.execPath);
  const column = process.platform === "linux" ? "comm=" : "ucomm=";
  const name = execFileSync("ps", ["-p", String(pid), "-o", column], {
    encoding: "utf8", timeout: 5000, maxBuffer: 4096, env: { ...process.env, LC_ALL: "C" }
  }).trim();
  assert(name, `OS process name missing for owned PID ${pid}`);
  return name.replace(/\s+/g, " ");
}

// Deterministic rows for the filter/limit/sort snapshot. cpu order: 11,10,13,12,14(nulls last);
// memory order: 13,11,10,12,14; pid order: 10,11,12,13,14. Row 14 cannot be read.
const SORT_ROWS = [
  { pid: 10, name: "alpha.exe", cpuSeconds: 50, cpu100Ns: 500000000, rssKiB: 3, rssBytes: 3000 },
  { pid: 11, name: "beta.exe", cpuSeconds: 90, cpu100Ns: 900000000, rssKiB: 8, rssBytes: 8000 },
  { pid: 12, name: "AlphaTwo.exe", cpuSeconds: 0, cpu100Ns: 0, rssKiB: 0, rssBytes: 0 },
  { pid: 13, name: "gamma.exe", cpuSeconds: 10, cpu100Ns: 100000000, rssKiB: 9, rssBytes: 9000 },
  { pid: 14, name: "delta.exe", cpuSeconds: null, cpu100Ns: null, rssKiB: null, rssBytes: null }
];
function bsdTime(seconds) {
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}.00`;
}
function sortFixtureText() {
  if (process.platform === "win32") {
    return JSON.stringify(SORT_ROWS.map((row) => {
      const record = { ProcessId: row.pid, ParentProcessId: 1, Name: row.name, CreationDate: "/Date(1700000000000)/" };
      if (row.cpu100Ns !== null) record.Cpu100Ns = row.cpu100Ns;
      if (row.rssBytes !== null) record.WorkingSetSize = row.rssBytes;
      return record;
    }));
  }
  return SORT_ROWS.map((row) => {
    const cpu = row.cpuSeconds === null ? "?" : process.platform === "linux" ? String(row.cpuSeconds) : bsdTime(row.cpuSeconds);
    const rss = row.rssKiB === null ? "?" : String(row.rssKiB);
    return ` ${String(row.pid).padStart(6)} ${"1".padStart(6)} Ss ${cpu.padStart(6)} ${rss.padStart(6)} Sat Dec 12 10:00:00 2026 ${row.name}`;
  }).join("\n");
}

let child = null;
let childStarted = false;
try {
  console.log("[host processes] the real listing exposes only the allowed non-sensitive fields");
  const snapshot = listHostProcesses(config);
  assert.equal(snapshot.available, true, `the OS listing must be available: ${snapshot.unavailableReason ?? ""}`);
  assert.equal(snapshot.platform, process.platform);
  assert.equal(snapshot.returned, snapshot.processes.length);
  assert.equal(snapshot.truncated, snapshot.total > snapshot.returned);
  // The default limit keeps the highest-CPU rows, and this fresh process has almost none, so the
  // self-check uses a filtered listing with the raised limit instead of the truncated top rows.
  const selfSnapshot = listHostProcesses(config, { filter: observedProcessName(process.pid), limit: 500 });
  assert.equal(selfSnapshot.available, true);
  const self = selfSnapshot.processes.find((row) => row.pid === process.pid);
  assert(self, "the current process must be listed");
  assert.equal(Number.isInteger(self.pid), true);
  assert(self.name.length > 0, "the current process must have a non-empty name");
  if (process.platform === "win32") {
    assert.equal(self.parentPid, null, "unavailable parent PID must not be invented");
    assert(selfSnapshot.incomplete, "unavailable parent PID must mark the result incomplete");
    assert.equal(typeof self.cpuSeconds, "number");
    assert(self.memoryBytes > 0, "working set must be observable for the owned process");
    assert.equal(typeof self.startedAt, "string");
  }
  for (const row of snapshot.processes) assert.deepEqual(Object.keys(row).sort(), ROW_KEYS, "rows must carry exactly the allowed keys");
  const snapshotJson = JSON.stringify(snapshot);
  // Match JSON property names, not legitimate process names such as usernoted.
  for (const banned of ["commandLine", "CommandLine", "args", "argv", "env", "executablePath", "ExecutablePath", "owner", "user"]) {
    assert(!snapshotJson.includes(JSON.stringify(banned) + ":"), `the snapshot must not contain ${banned}`);
  }

  console.log("[host processes] a secret passed as child argv never reaches the listing");
  child = spawn(process.execPath, ["-e", "setInterval(()=>{},1000)", "--", MARKER], { stdio: "ignore", windowsHide: true });
  await new Promise((resolve, reject) => { child.once("spawn", resolve); child.once("error", reject); });
  childStarted = true;
  assert.equal(Number.isInteger(child.pid), true);
  let observedName;
  let filtered = null;
  for (let attempt = 0; attempt < 12 && !filtered; attempt += 1) {
    assert.equal(child.exitCode, null, "owned child exited before inventory observation");
    observedName = observedProcessName(child.pid);
    const attemptSnapshot = listHostProcesses(config, { filter: observedName, limit: 500 });
    assert.equal(attemptSnapshot.available, true);
    if (attemptSnapshot.processes.some((row) => row.pid === child.pid)) filtered = attemptSnapshot;
    else await new Promise((resolve) => setTimeout(resolve, 100));
  }
  assert(filtered, `the owned child (pid ${child.pid}) must appear in the listing filtered to ${observedName}`);
  assert.equal(filtered.truncated, filtered.total > filtered.returned);
  const filteredJson = JSON.stringify(filtered);
  assert(!filteredJson.includes(MARKER), "child argv must never leak into the snapshot");

  console.log("[host processes] the pure parsers map only the allowed fields");
  const windowsFixture = JSON.stringify([
    { ProcessId: 100, ParentProcessId: 4, Name: "  parent.exe  ", CreationDate: "/Date(1700000000000)/", Cpu100Ns: 150000000, WorkingSetSize: 4096, CommandLine: "parent.exe --password=hunter2", ExecutablePath: "C:\\Users\\someone\\parent.exe", Owner: "someone" },
    { ProcessId: 101, ParentProcessId: 100, Name: "child.exe", CreationDate: null, Cpu100Ns: null, WorkingSetSize: null },
    { ProcessId: "not-a-number", Name: "dropped.exe" },
    { ProcessId: 102, ParentProcessId: 100, Name: "bare.exe" }
  ]);
  const win = parseWindowsProcessJson(windowsFixture);
  assert.equal(win.rows.length, 3, "a non-numeric pid must drop the row");
  assert.deepEqual(win.rows[0], { pid: 100, parentPid: 4, name: "parent.exe", startedAt: new Date(1700000000000).toISOString(), cpuSeconds: 15, memoryBytes: 4096, status: "running" }, "100 ns CPU units must become seconds");
  assert.deepEqual(win.rows[1], { pid: 101, parentPid: 100, name: "child.exe", startedAt: null, cpuSeconds: null, memoryBytes: null, status: "running" });
  assert.deepEqual(win.rows[2], { pid: 102, parentPid: 100, name: "bare.exe", startedAt: null, cpuSeconds: null, memoryBytes: null, status: "running" }, "fields the source omitted must stay null");
  assert.equal(win.incomplete, true, "unreadable per-process fields must mark the snapshot incomplete");
  const winJson = JSON.stringify(win.rows);
  for (const banned of ["CommandLine", "ExecutablePath", "Owner", "password", "hunter2", "someone"]) {
    assert(!winJson.includes(banned), `windows rows must not carry ${banned}`);
  }
  const single = parseWindowsProcessJson(JSON.stringify({ ProcessId: 5, ParentProcessId: 1, Name: "solo.exe", CreationDate: "/Date(1700000000000)/", Cpu100Ns: 10000000, WorkingSetSize: 8 }));
  assert.equal(single.rows.length, 1);
  assert.equal(single.rows[0].cpuSeconds, 1);
  assert.equal(single.incomplete, true, "a lost JSON array shape must be reported");
  assert.equal(parseWindowsProcessJson("<not json>").incomplete, true);
  const expectedStart = new Date(2026, 11, 12, 10, 0, 0).toISOString();
  const linuxFixture = [
    "    1     0 Ss   120   2048 Sat Dec 12 10:00:00 2026 systemd",
    "   42     1 R+     7    512 Sat Dec 12 10:05:00 2026 my proc name",
    "not a ps line",
    "  notpid     1 Ss     3    256 Sat Dec 12 10:06:00 2026 dropped.exe"
  ].join("\n");
  const linux = parsePsOutput(linuxFixture, "linux");
  assert.equal(linux.rows.length, 2, "malformed lines and non-numeric pid rows must be skipped");
  assert.deepEqual(linux.rows[0], { pid: 1, parentPid: 0, name: "systemd", startedAt: expectedStart, cpuSeconds: 120, memoryBytes: 2048 * 1024, status: "Ss" }, "rss KiB must become bytes and times must stay seconds");
  assert.deepEqual(linux.rows[1], { pid: 42, parentPid: 1, name: "my proc name", startedAt: new Date(2026, 11, 12, 10, 5, 0).toISOString(), cpuSeconds: 7, memoryBytes: 512 * 1024, status: "R+" });
  assert.equal(linux.incomplete, true, "malformed lines must be reported");
  const mac = parsePsOutput([
    "    555     1 Ss 1-02:03:04    4096 Sat Dec 12 10:00:00 2026 loginwindow",
    "    556     1 S  0:05.25    1024 Sat Dec 12 09:00:00 2026 WindowServer"
  ].join("\n"), "darwin");
  assert.equal(mac.rows.length, 2);
  assert.equal(mac.rows[0].cpuSeconds, 1 * 86400 + 2 * 3600 + 3 * 60 + 4, "the BSD time column must become seconds");
  assert.equal(mac.rows[0].memoryBytes, 4096 * 1024);
  assert.equal(mac.rows[1].cpuSeconds, 5.25);
  assert.equal(mac.rows[0].startedAt, expectedStart);
  assert.equal(mac.incomplete, false);

  console.log("[host processes] filter, limit, sort and truncation behave as specified");
  const injectedReader = () => ({ ok: true, text: sortFixtureText() });
  const full = listHostProcesses(config, {}, injectedReader);
  assert.equal(full.available, true);
  assert.equal(full.total, 5);
  assert.equal(full.returned, 5);
  assert.equal(full.truncated, false);
  assert.equal(full.incomplete, true, "the row with unreadable cpu/rss must mark the snapshot incomplete");
  assert.deepEqual(pids(full), [11, 10, 13, 12, 14], "default sort is cpu descending with null values last");
  assert.deepEqual(pids(listHostProcesses(config, { sort: "memory" }, injectedReader)), [13, 11, 10, 12, 14], "memory sort is descending with null values last");
  assert.deepEqual(pids(listHostProcesses(config, { sort: "pid" }, injectedReader)), [10, 11, 12, 13, 14], "pid sort is ascending");
  const limited = listHostProcesses(config, { limit: 3 }, injectedReader);
  assert.equal(limited.total, 5);
  assert.equal(limited.returned, 3);
  assert.equal(limited.truncated, true);
  assert.deepEqual(pids(limited), [11, 10, 13]);
  assert.deepEqual(pids(listHostProcesses(config, { limit: 0 }, injectedReader)), [11], "limit clamps to 1");
  const unbounded = listHostProcesses(config, { limit: 9999 }, injectedReader);
  assert.equal(unbounded.returned, 5, "limit clamps to 500");
  assert.equal(unbounded.truncated, false);
  const alpha = listHostProcesses(config, { filter: "  ALPHA  " }, injectedReader);
  assert.equal(alpha.total, 2, "filter is a trimmed case-insensitive name substring");
  assert.deepEqual(pids(alpha), [10, 12]);
  assert.equal(alpha.truncated, false);
  const alphaLimited = listHostProcesses(config, { filter: "alpha", limit: 1 }, injectedReader);
  assert.equal(alphaLimited.total, 2);
  assert.equal(alphaLimited.returned, 1);
  assert.equal(alphaLimited.truncated, true, "truncated reflects total versus returned");

  console.log("[host processes] an unavailable OS tool fails closed without throwing");
  const unavailable = listHostProcesses(config, {}, () => ({ ok: false, text: "", unavailable: `ps failed --token=supersecretvalue1234567 ${"x".repeat(500)}` }));
  assert.equal(unavailable.available, false);
  assert.deepEqual(unavailable.processes, []);
  assert.equal(unavailable.total, 0);
  assert.equal(unavailable.returned, 0);
  assert.equal(unavailable.truncated, false);
  assert.match(unavailable.unavailableReason, /REDACTED_SECRET/);
  assert(!unavailable.unavailableReason.includes("supersecretvalue1234567"), "the failure reason must be redacted");
  assert(unavailable.unavailableReason.length <= 300, "the failure reason must be bounded");
  const throwing = listHostProcesses(config, {}, () => { throw new Error("reader --api-key=tokentokentokentoken exploded"); });
  assert.equal(throwing.available, false);
  assert.deepEqual(throwing.processes, []);
  assert.match(throwing.unavailableReason, /REDACTED_SECRET/);

  console.log("host processes smoke passed");
} finally {
  if (child && childStarted) {
    try { child.kill(); } catch { /* an owned child that already exited needs nothing */ }
    await new Promise((resolve) => {
      if (child.exitCode !== null || child.signalCode !== null) resolve();
      else child.once("exit", resolve);
    });
  }
}
