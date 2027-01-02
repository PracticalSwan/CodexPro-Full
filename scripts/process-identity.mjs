import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { Worker, isMainThread, workerData, parentPort } from "node:worker_threads";

// One implementation of process identity, shared by the launcher, the server
// and the detached shutdown watchdog, so a key written by one of them is read
// identically by the others.
//
// A PID alone never identifies a process: the OS reuses it. The start identity
// is the OS-reported process start marker, recorded when a process is spawned
// and re-checked before any signal is delivered to it.

// Every probe is bounded and fails closed (null / "unknown"). Ten seconds is
// the hosted-Windows PowerShell bound: cold starts on GitHub runners exceeded
// tighter timeouts, and an identity that cannot be read must never be
// mistaken for an exited process.
const probeTimeoutMs = 10_000;

let selfStartIdentity;
const probeRetryWait = new Int32Array(new SharedArrayBuffer(4));

// The caller's own start identity is immutable for this process instance, so
// it is captured once and reused: a transient probe failure under load can
// never misrepresent the live owner. The cache dies with the process, so
// foreign-pid probes always observe afresh.
function selfProcessStartIdentity() {
  if (selfStartIdentity !== undefined) return selfStartIdentity;
  for (let attempt = 0; attempt < 3; attempt++) {
    const value = probeProcessStartIdentity(process.pid)?.identity ?? null;
    if (value !== null) {
      selfStartIdentity = value;
      return selfStartIdentity;
    }
    if (attempt < 2) Atomics.wait(probeRetryWait, 0, 0, 120);
  }
  // Transient probe outage: fail closed for this call; a later call retries.
  return null;
}

// Inside the one-shot probe worker (warmSelfStartIdentityInBackground): run
// the capture on the worker's own event loop and hand the key back for the
// main thread's cache. Function declarations hoist, so this can sit before
// their definitions.
if (!isMainThread && workerData?.codexproSelfIdentityProbe === true) {
  parentPort.postMessage(selfProcessStartIdentity());
}

export function processStartIdentity(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return null;
  if (pid === process.pid) return selfProcessStartIdentity();
  return probeProcessStartIdentity(pid)?.identity ?? null;
}

let selfWarmupStarted = false;

/**
 * Warm the own-process start identity without occupying the main event loop.
 * The capture is a bounded PowerShell/ps probe; run synchronously right after
 * the HTTP server binds, it left a window where connections were accepted but
 * never answered (the observed first-start hang). A one-shot worker runs the
 * identical capture on its own loop and installs the key into this thread's
 * cache; until it lands the synchronous path still works unchanged, and a
 * shutdown arming before the capture completes leaves the watchdog unarmed —
 * fail-safe, never a probe on the hot path.
 */
export function warmSelfStartIdentityInBackground() {
  // isMainThread comes from node:worker_threads: process.isMainThread is not a
  // Node.js core property (it is undefined on supported engines), and a truthy
  // check on it silently disabled the whole warmup on every platform.
  if (selfWarmupStarted || selfStartIdentity !== undefined || !isMainThread) return;
  selfWarmupStarted = true;
  let worker;
  try {
    worker = new Worker(new URL(import.meta.url), { workerData: { codexproSelfIdentityProbe: true } });
  } catch (error) {
    // Constructor failure (rare resource exhaustion): allow a later call to
    // retry instead of latching a permanently skipped warmup. The sync
    // fallback stays the behavior of record; say why the watchdog is unarmed
    // instead of failing silently like the other warmup failure modes.
    selfWarmupStarted = false;
    console.error(`[CodexPro Full] own process start identity warmup could not start (${error instanceof Error ? error.message : String(error)}); the detached shutdown watchdog will stay unarmed until the identity can be read.`);
    return;
  }
  worker.unref();
  let probeReported = false;
  worker.on("messageerror", () => {
    // A structured-clone failure on delivery is the one worker event with no
    // default guard; left unlistened it crashes the parent as uncaught.
    probeReported = true;
    console.error("[CodexPro Full] own process start identity report could not be delivered; the detached shutdown watchdog will stay unarmed until the identity can be read.");
  });
  worker.on("message", value => {
    probeReported = true;
    if (typeof value === "string" && value) selfStartIdentity = value;
    else console.error("[CodexPro Full] own process start identity is unavailable; the detached shutdown watchdog will stay unarmed until the identity can be read.");
  });
  worker.on("error", () => {});
  // An error-terminated or exited-without-reporting worker is indistinguishable
  // from "still warming" unless the exit says so once; the sync fallback at the
  // consumers stays the behavior of record either way (fail-safe).
  worker.on("exit", () => {
    if (!probeReported) console.error("[CodexPro Full] own process start identity warmup ended without reporting; the detached shutdown watchdog will stay unarmed until the identity can be read.");
  });
}

/** Whether the own start identity is already installed in this thread's cache. */
export function selfIdentityCached() {
  return selfStartIdentity !== undefined;
}

function readLinuxProcStat(pid) {
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    const rest = stat.slice(stat.lastIndexOf(")") + 2).trim().split(/\s+/);
    const startTicks = rest[19];
    return startTicks && /^\d+$/.test(startTicks) ? { startTicks, state: rest[0] } : null;
  } catch { return null; }
}

// One ps(1) call answers both questions about a recorded process: the start
// time identifies the instance and the state column separates a live process
// from an exited-but-unreaped entry. Querying them separately let a failed
// state query be mistaken for proof that the recorded process was still live;
// a query that fails here returns null, which callers treat as "unknown".
// lstart is a ctime-style stamp ending in a four-digit year and stat is the
// final column, so the raw remainder keeps the exact spacing a standalone
// lstart= query prints — legacy recorded keys keep matching.
function psProcessSnapshot(pid) {
  const result = spawnSync("ps", ["-o", "lstart=,stat=", "-p", String(pid)], { encoding: "utf8", timeout: probeTimeoutMs });
  if (result.error || result.status !== 0) return null;
  const line = String(result.stdout ?? "").split(/\r?\n/).map((entry) => entry.trim()).find(Boolean);
  if (!line) return null;
  const separator = line.lastIndexOf(" ");
  if (separator <= 0) return null;
  const lstart = line.slice(0, separator).trimEnd();
  const stat = line.slice(separator + 1);
  if (!/^\d{4}$/.test(lstart.slice(-4)) || !/^[A-Za-z<+]+$/.test(stat)) return null;
  return { identity: `${process.platform}:${lstart}`, exited: stat.startsWith("Z") };
}

// `exited` separates an exited-but-unreaped entry from a running process. A
// terminated Windows process already answers ESRCH to the signal probe, so it
// is never reported here; Linux reads the state from /proc; ps(1) platforms
// take it from the same query that proves the start identity.
function probeProcessStartIdentity(pid) {
  if (process.platform === "win32") {
    const command = "$p=Get-Process -Id " + pid + " -ErrorAction Stop; $p.StartTime.ToUniversalTime().Ticks";
    const result = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", command], { encoding: "utf8", timeout: probeTimeoutMs, windowsHide: true });
    const value = String(result.stdout ?? "").trim();
    return result.status === 0 && /^\d+$/.test(value) ? { identity: `win:${value}`, exited: false } : null;
  }
  if (process.platform === "linux") {
    const stat = readLinuxProcStat(pid);
    if (!stat) return null;
    // State Z (exited, awaiting its parent) and X (dead) are terminated
    // instances: they cannot run, hold resources or receive a signal.
    return { identity: `linux:${stat.startTicks}`, exited: stat.state === "Z" || stat.state === "X" };
  }
  return psProcessSnapshot(pid);
}

// Launchers before 0.38.0 keyed Linux processes by the ps(1) start time;
// the current key is the /proc start tick.
const legacyLinuxPsKey = /^linux:\D/;

/**
 * Identity-verified state of a recorded process instance.
 * - "live": the PID belongs to the recorded instance and it has not exited.
 * - "gone": no such PID, the PID now belongs to a different instance, or the
 *   recorded instance has exited, including an entry its parent has not
 *   reaped yet. Such an entry cannot run or hold resources.
 * - "unknown": liveness or identity could not be established. Never treat it
 *   as termination.
 */
export function recordedProcessState(pid, startKey) {
  if (!Number.isInteger(pid) || pid <= 0) return "unknown";
  try { process.kill(pid, 0); }
  catch (error) {
    if (error?.code === "ESRCH") return "gone";
    if (error?.code !== "EPERM") return "unknown";
  }
  if (typeof startKey !== "string" || !startKey) return "unknown";
  const probe = probeProcessStartIdentity(pid);
  if (!probe) return "unknown";
  if (probe.identity !== startKey) {
    // This PID belongs to a different instance now — unless the record
    // predates 0.38.0's Linux start-tick keys, which only a ps(1) start time
    // can compare, in one query together with its state.
    if (!legacyLinuxPsKey.test(startKey)) return "gone";
    const legacy = psProcessSnapshot(pid);
    if (!legacy) return "unknown";
    if (legacy.identity !== startKey) return "gone";
    return legacy.exited ? "gone" : "live";
  }
  return probe.exited ? "gone" : "live";
}

/** The spawned process is gone (or unreadable) and its identity was never recorded. */
export function processIsGone(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return true;
  try { process.kill(pid, 0); return false; }
  catch (error) { return error?.code !== "EPERM"; }
}

/**
 * Record a spawned child's start identity as soon as the OS exposes it. The
 * result is stored in the caller's state object; `identity === null` means the
 * child exited before any identity could be read, so its PID can never be
 * proven to belong to this spawn again.
 */
export function captureStartIdentity(pid, state, attempts = 8, intervalMs = 60) {
  if (!pid) { state.identity = null; return; }
  let remaining = Math.max(1, attempts);
  const tick = () => {
    const identity = processStartIdentity(pid);
    if (identity) { state.identity = identity; return; }
    if (processIsGone(pid)) { state.identity = null; return; }
    if (--remaining <= 0) return; // identity still unreadable while alive
    setTimeout(tick, intervalMs).unref();
  };
  tick();
}

export function waitForRecordedProcessExit(pid, startKey, timeoutMs = 3000) {
  // Poll the identity-verified state directly: a dead or PID-reused recorded
  // process is "gone", so raw liveness must not keep the wait spinning. The
  // sleep is in-process; spawning a child per iteration created fork pressure
  // that broke the identity probes themselves on hosted runners.
  const started = Date.now();
  let unknownStreak = 0;
  const waitGate = new Int32Array(new SharedArrayBuffer(4));
  while (Date.now() - started < timeoutMs) {
    const state = recordedProcessState(pid, startKey);
    if (state === "gone") return true;
    unknownStreak = state === "unknown" ? unknownStreak + 1 : 0;
    // Sustained identity unavailability is fail-closed; a transient probe
    // failure retries within the bound.
    if (unknownStreak >= 3) return false;
    Atomics.wait(waitGate, 0, 0, 50);
  }
  return recordedProcessState(pid, startKey) === "gone";
}
