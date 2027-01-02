// Regression suite for the shared process-identity module and the identity-safe
// shutdown watchdog (Batch 14 corrective audit AUD-01/03/04/07/08).
//
// Deterministic watchdog policy (virtual clock, injected collaborators):
//  (a) a recorded instance that exits promptly is reported "exited" with no
//      signal;
//  (b) a verified live instance past the deadline is forced exactly once, with
//      the watched PID as the only signal argument;
//  (c) an identity that never becomes verifiable is never signalled: the
//      watchdog returns "unverified" when the grace period ends, every wait is
//      strictly positive (the former zero-delay grace loop regressed into a
//      flat-out probe spin) and the iteration count stays bounded by the
//      deadline plus one grace window;
//  (d) a transient unknown identity recovers, both to "exited" and to a
//      verified "forced" outcome across the deadline;
//  (e) throwing probes behave like unknown identities, and one probe slow
//      enough to cross the whole grace window costs exactly one probe — no
//      repeated expensive probes after the deadline;
//  (f) a signal refused by the OS (ESRCH) reports "exited"; other signal
//      errors propagate.
// Real-process identity semantics:
//  (g) the caller's own instance is live under its start identity; missing or
//      malformed keys, unusable PIDs and impossible PIDs classify as expected;
//  (h) a spawned child is live under its captured identity, a mismatched key
//      classifies the recorded instance as gone, and retirement is confirmed
//      by waitForRecordedProcessExit after a real kill;
//  (i) on ps(1) platforms an exited-but-unreaped child (zombie) classifies as
//      "gone" while ps still reports state Z — the launcher stop path must no
//      longer refuse on it;
//  (j) an instance that never exits on its own is force-killed at the deadline
//      and only under its recorded identity;
//  (k) a recorded key that does not match the live instance retires the
//      watchdog before the deadline without any signal;
//  (l) refusal paths: unusable spawn arguments return null; on Windows a
//      legacy ps(1)-format key for a live process is unverifiable (no ps(1)),
//      so the watchdog exits with the refusal code and the instance survives.
//      The refused-outcome policy itself is covered deterministically by (c)
//      and (e) on every platform.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Worker } from "node:worker_threads";
import { processIsGone, processStartIdentity, recordedProcessState, captureStartIdentity, waitForRecordedProcessExit, warmSelfStartIdentityInBackground, selfIdentityCached } from "./process-identity.mjs";
import { runWatchdog, spawnShutdownWatchdog, WATCHDOG_REFUSED_EXIT_CODE } from "./shutdown-watchdog.mjs";

const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
const IMPOSSIBLE_PID = 2_000_000_000; // beyond every supported platform's live PID space
const FORCE_MS = 6000;
const POLL_MS = 250;
const GRACE_MS = 2000;
const DEFAULTS = { pid: 4242, startKey: "linux:1", forceAfterMs: FORCE_MS, pollMs: POLL_MS, unverifiedGraceMs: GRACE_MS };

function createClock() {
  let nowMs = 0;
  const waits = [];
  return {
    now: () => nowMs,
    waits,
    sleep: async (ms) => { waits.push(ms); nowMs += ms; },
    advance: (ms) => { nowMs += ms; },
  };
}

const children = [];
const spawnIgnored = (script) => {
  const child = spawn(process.execPath, ["-e", script], { stdio: "ignore" });
  children.push(child);
  return child;
};
// The POSIX form ignores SIGTERM, so only the watchdog's SIGKILL can stop it —
// the exact hung-shutdown scenario the watchdog exists for.
const HUNG_CHILD_SCRIPT = process.platform === "win32"
  ? "setInterval(() => {}, 100);"
  : "process.on('SIGTERM', () => {}); setInterval(() => {}, 100);";

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const exited = (child) => new Promise((resolve) => {
  if (child.exitCode !== null || child.signalCode !== null) resolve();
  else child.once("exit", resolve);
});
async function withTimeout(promise, timeoutMs, message) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(message)), timeoutMs); }),
  ]).finally(() => clearTimeout(timer));
}
async function waitForIdentity(pid, timeoutMs = 5000) {
  const started = Date.now();
  for (;;) {
    const identity = processStartIdentity(pid);
    if (identity) return identity;
    if (Date.now() - started > timeoutMs) return null;
    await sleep(50);
  }
}
function readFirstLine(child, timeoutMs, message) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(message)), timeoutMs);
    let buffer = "";
    const onData = (chunk) => {
      buffer += chunk;
      const index = buffer.indexOf("\n");
      if (index >= 0) { clearTimeout(timer); child.stdout.off("data", onData); resolve(buffer.slice(0, index)); }
    };
    child.stdout.on("data", onData);
    child.once("exit", () => { clearTimeout(timer); reject(new Error(message)); });
  });
}

let succeeded = false;
try {
  // (a) prompt exit
  {
    const clock = createClock();
    const signals = [];
    const outcome = await runWatchdog({ ...DEFAULTS, probe: () => "gone", signal: (pid) => signals.push(pid), sleep: clock.sleep, now: clock.now });
    assert.equal(outcome, "exited");
    assert.equal(signals.length, 0);
    assert.deepEqual(clock.waits, [Math.min(POLL_MS, FORCE_MS)]);
  }

  // (b) forced exactly once, at the deadline, with the watched PID
  {
    const clock = createClock();
    const signals = [];
    const outcome = await runWatchdog({ ...DEFAULTS, probe: () => "live", signal: (pid) => signals.push(pid), sleep: clock.sleep, now: clock.now });
    assert.equal(outcome, "forced");
    assert.deepEqual(signals, [4242]);
    assert.equal(clock.waits.length, FORCE_MS / POLL_MS);
    assert.equal(clock.now(), FORCE_MS);
    assert.ok(clock.waits.every((ms) => ms > 0), "every wait must be strictly positive");
  }

  // (c) permanently unverified: no signal, no busy retry, bounded iterations
  {
    const clock = createClock();
    const signals = [];
    const outcome = await runWatchdog({ ...DEFAULTS, probe: () => "unknown", signal: (pid) => signals.push(pid), sleep: clock.sleep, now: clock.now });
    assert.equal(outcome, "unverified");
    assert.equal(signals.length, 0);
    assert.ok(clock.waits.length > 0 && clock.waits.every((ms) => ms > 0), "the grace window must keep positive bounded waits");
    assert.ok(clock.waits.length <= (FORCE_MS + GRACE_MS) / POLL_MS + 2, "iteration count must be bounded");
    assert.ok(clock.now() >= FORCE_MS + GRACE_MS && clock.now() <= FORCE_MS + GRACE_MS + POLL_MS, "the grace window must end at its own bound");
  }

  // (d) transient unknown identities recover
  {
    const clock = createClock();
    const signals = [];
    const values = ["unknown", "unknown", "gone"];
    const outcome = await runWatchdog({ ...DEFAULTS, probe: () => values.shift() ?? "unknown", signal: (pid) => signals.push(pid), sleep: clock.sleep, now: clock.now });
    assert.equal(outcome, "exited");
    assert.equal(signals.length, 0);
    assert.equal(clock.waits.length, 3);
  }
  {
    const clock = createClock();
    const signals = [];
    let calls = 0;
    const outcome = await runWatchdog({ ...DEFAULTS, probe: () => (++calls <= FORCE_MS / POLL_MS ? "unknown" : "live"), signal: (pid) => signals.push(pid), sleep: clock.sleep, now: clock.now });
    assert.equal(outcome, "forced");
    assert.deepEqual(signals, [4242]);
    assert.equal(clock.now(), FORCE_MS + POLL_MS);
  }

  // (e) throwing probes and a probe that crosses the whole grace window
  {
    const clock = createClock();
    const signals = [];
    const outcome = await runWatchdog({ ...DEFAULTS, probe: () => { throw new Error("probe outage"); }, signal: (pid) => signals.push(pid), sleep: clock.sleep, now: clock.now });
    assert.equal(outcome, "unverified");
    assert.equal(signals.length, 0);
    assert.ok(clock.waits.every((ms) => ms > 0));
  }
  {
    const clock = createClock();
    const signals = [];
    let probes = 0;
    const outcome = await runWatchdog({
      ...DEFAULTS,
      probe: () => { probes++; clock.advance(10_000); return "unknown"; },
      signal: (pid) => signals.push(pid),
      sleep: clock.sleep,
      now: clock.now,
    });
    assert.equal(outcome, "unverified");
    assert.equal(probes, 1, "a probe past the whole grace window must not trigger repeated expensive probes");
    assert.equal(signals.length, 0);
  }

  // (f) signal outcomes
  {
    const clock = createClock();
    const outcome = await runWatchdog({
      ...DEFAULTS,
      probe: () => "live",
      signal: () => { throw Object.assign(new Error("no such process"), { code: "ESRCH" }); },
      sleep: clock.sleep,
      now: clock.now,
    });
    assert.equal(outcome, "exited");
  }
  {
    const clock = createClock();
    await assert.rejects(
      runWatchdog({ ...DEFAULTS, probe: () => "live", signal: () => { throw new Error("boom"); }, sleep: clock.sleep, now: clock.now }),
      /boom/,
    );
  }

  // (g) self, malformed and impossible inputs
  // The background warmup must actually spawn its worker and install the
  // capture into this thread's cache. No synchronous self capture has run in
  // this process yet, so before the worker reports, the only code that can
  // install the cache is the warmup's message handler — selfIdentityCached()
  // turning true is direct evidence of the worker round trip, and a broken
  // worker or handler fails here instead of silently falling back to the
  // synchronous probe (up to ~30s worst case across its retry attempts — the
  // event-loop occupancy that caused the first-start hang). The bound exceeds
  // the module's own worst-case capture (3 × 10s probes plus retry waits) so
  // a transient hosted-runner probe outage fails the suite, not the module's
  // fail-safe tolerance.
  // The whole block is order-dependent: the warmup early-returns when the
  // cache is already installed, so a future self capture above this point
  // would turn the poll below into a vacuous pass. Enforce the precondition.
  assert.ok(!selfIdentityCached(), "precondition: no synchronous self capture may have run before the warmup");
  warmSelfStartIdentityInBackground();
  const cacheDeadline = Date.now() + 45000;
  while (!selfIdentityCached() && Date.now() < cacheDeadline) await new Promise(resolve => setTimeout(resolve, 50));
  assert.ok(selfIdentityCached(), "the warmup worker must install the own start identity into this thread's cache within 45s");
  // With the worker-installed cache proven above, a capture now provably
  // answers from it: require the sub-150ms cache-hit bound the request
  // handlers rely on (the synchronous fallback cannot answer that fast on
  // Windows/macOS; on Linux even a cold /proc probe is cheap, so this assert
  // carries its weight only off Linux — on Linux it stays a cheap invariant).
  const cacheHitStarted = performance.now();
  const warmedKey = processStartIdentity(process.pid);
  const cacheHitMs = performance.now() - cacheHitStarted;
  assert.ok(cacheHitMs < 150, `a cache-hit capture must answer sub-150ms (took ${cacheHitMs}ms)`);
  assert.ok(typeof warmedKey === "string" && warmedKey.length > 0, "the caller's own start identity must be readable");
  assert.equal(recordedProcessState(process.pid, warmedKey), "live");
  const selfKey = processStartIdentity(process.pid);
  assert.equal(selfKey, warmedKey, "the cached identity must be stable across calls");
  // The wiring must stay live end to end: the server boots through the worker
  // warmup, not the synchronous microtask that caused the first-start hang.
  const httpServerSource = await fs.promises.readFile(path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "src", "http.ts"), "utf8");
  assert.match(httpServerSource, /warmSelfStartIdentityInBackground\(\)/, "src/http.ts must boot through the background identity warmup");
  assert.doesNotMatch(httpServerSource, /Promise\.resolve\(\)\s*\n?\s*\.then\(\(\) => processStartIdentity/, "src/http.ts must not return to the synchronous boot-time capture");
  // The worker round-trip: the same capture the warmup's message handler
  // consumes, verifying the guard and postMessage contract independently of
  // the cache latch.
  const workerKey = await new Promise((resolve, reject) => {
    const probeWorker = new Worker(new URL("./process-identity.mjs", import.meta.url), { workerData: { codexproSelfIdentityProbe: true } });
    const timer = setTimeout(() => { probeWorker.terminate(); reject(new Error("the probe worker did not report an identity within 45s")); }, 45000);
    probeWorker.unref();
    probeWorker.on("message", value => { clearTimeout(timer); resolve(value); });
    probeWorker.on("error", error => { clearTimeout(timer); reject(error); });
  });
  assert.ok(typeof workerKey === "string" && workerKey.length > 0, "the probe worker must report the own start identity");
  assert.match(workerKey, /^(win|linux|darwin):/);
  assert.equal(workerKey, selfKey, "the worker's capture must equal the main thread's identity for the same process");
  assert.equal(recordedProcessState(process.pid, ""), "unknown");
  assert.equal(recordedProcessState(process.pid, null), "unknown");
  assert.equal(recordedProcessState(0, "linux:1"), "unknown");
  assert.equal(recordedProcessState(-3, "linux:1"), "unknown");
  assert.equal(processStartIdentity(IMPOSSIBLE_PID), null);
  assert.equal(recordedProcessState(IMPOSSIBLE_PID, "linux:1"), "gone");
  assert.equal(processIsGone(IMPOSSIBLE_PID), true);
  assert.equal(processIsGone(process.pid), false);

  // (h) spawned-child lifecycle under its captured identity
  {
    const child = spawnIgnored("setTimeout(() => {}, 30000)");
    const state = {};
    captureStartIdentity(child.pid, state);
    const started = Date.now();
    while (state.identity === undefined && Date.now() - started < 5000) await sleep(25);
    assert.ok(typeof state.identity === "string" && state.identity, "spawned child identity must be captured while it lives");
    assert.equal(state.identity, await waitForIdentity(child.pid));
    assert.equal(recordedProcessState(child.pid, state.identity), "live");
    assert.equal(processIsGone(child.pid), false);
    assert.equal(recordedProcessState(child.pid, `${state.identity}-wrong`), "gone", "a mismatched key classifies the recorded instance as gone");
    child.kill("SIGKILL");
    await exited(child);
    assert.equal(await waitForRecordedProcessExit(child.pid, state.identity, 5000), true);
    assert.equal(recordedProcessState(child.pid, state.identity), "gone");
    assert.equal(processIsGone(child.pid), true);
  }
  {
    const state = {};
    captureStartIdentity(IMPOSSIBLE_PID, state);
    assert.equal(state.identity, null, "an already-exited PID can never be re-attributed to a capture");
  }

  // (i) zombie discrimination on ps(1) platforms: the helper exits its child
  // and then blocks its own event loop, so the child is not reaped and stays
  // in state Z while the suite classifies it through the shared module.
  if (process.platform !== "win32") {
    const helperSource = `
      const { spawn, spawnSync } = require("node:child_process");
      (async () => {
        const { processStartIdentity } = await import(process.env.CODEXPRO_IDENTITY_MODULE);
        const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 600)"], { stdio: "ignore" });
        let identity = null;
        for (let i = 0; i < 100 && !identity; i++) {
          identity = processStartIdentity(child.pid);
          if (!identity) await new Promise((resolve) => setTimeout(resolve, 20));
        }
        console.log(JSON.stringify({ pid: child.pid, identity }));
        spawnSync(process.execPath, ["-e", "setTimeout(() => {}, 1600)"], { timeout: 10000 });
      })().catch((error) => { console.error(error); process.exit(1); });
    `;
    const helper = spawn(process.execPath, ["-e", helperSource], {
      env: { ...process.env, CODEXPRO_IDENTITY_MODULE: pathToFileURL(path.join(scriptsDir, "process-identity.mjs")).href },
      stdio: ["ignore", "pipe", "pipe"],
    });
    children.push(helper);
    const line = await readFirstLine(helper, 8000, "zombie helper produced no identity line in time");
    const zombie = JSON.parse(line);
    assert.ok(zombie.identity, "the helper must capture the doomed child's identity before it exits");
    const started = Date.now();
    let zombieSeen = false;
    let observed = null;
    while (Date.now() - started < 3000) {
      const stat = spawnSync("ps", ["-o", "stat=", "-p", String(zombie.pid)], { encoding: "utf8" });
      if (stat.status === 0 && String(stat.stdout ?? "").trim().startsWith("Z")) {
        zombieSeen = true;
        observed = recordedProcessState(zombie.pid, zombie.identity);
        break;
      }
      if (helper.exitCode !== null) break;
      await sleep(20);
    }
    assert.ok(zombieSeen, "the fixture must actually observe the unreaped child in state Z");
    assert.equal(observed, "gone", "an exited-but-unreaped entry must classify as gone, not live");
    await withTimeout(exited(helper), 8000, "zombie helper did not retire");
    assert.equal(await waitForRecordedProcessExit(zombie.pid, zombie.identity, 3000), true, "the zombie is gone once the helper reaped it");
  }

  // (i2) records keyed by the ps(1) start time must still verify a live
  // process: Linux records predating 0.38.0 carry a ps(1) key where the
  // current probe reads /proc ticks, and ps(1) platforms key identically, so
  // this also cross-validates the combined snapshot parse against the
  // standalone start-time query.
  if (process.platform !== "win32") {
    const child = spawnIgnored("setTimeout(() => {}, 30000)");
    const lstart = spawnSync("ps", ["-o", "lstart=", "-p", String(child.pid)], { encoding: "utf8" });
    assert.equal(lstart.status, 0, "ps(1) must report the child's start time");
    const legacyKey = `${process.platform}:${String(lstart.stdout ?? "").trim()}`;
    if (process.platform === "linux") assert.match(legacyKey, /^linux:\D/, "the constructed key must have the pre-0.38.0 Linux ps-key shape");
    assert.equal(recordedProcessState(child.pid, legacyKey), "live", "ps-key records must still verify a live process");
    assert.equal(await waitForRecordedProcessExit(child.pid, legacyKey, 1000), false, "a live child is not reported gone under its ps-key");
    child.kill("SIGKILL");
    await exited(child);
    assert.equal(await waitForRecordedProcessExit(child.pid, legacyKey, 5000), true, "ps-key retirement still resolves after a real exit");
  }

  // (j) real detached watchdog: force-kill at the deadline, only this instance
  {
    const child = spawnIgnored(HUNG_CHILD_SCRIPT);
    const startKey = await waitForIdentity(child.pid);
    assert.ok(startKey, "child identity must be readable before arming the watchdog");
    const startedAt = Date.now();
    const watchdog = spawnShutdownWatchdog({ pid: child.pid, startKey, forceAfterMs: 1500 });
    assert.ok(watchdog, "an identified instance must arm a watchdog");
    const exitCode = await withTimeout(exited(watchdog), 20000, "watchdog did not retire in time");
    const elapsed = Date.now() - startedAt;
    assert.equal(exitCode, 0, "a forced watchdog exits 0");
    assert.ok(elapsed >= 1400, `the force must not land before the deadline (elapsed ${elapsed}ms)`);
    assert.equal(await waitForRecordedProcessExit(child.pid, startKey, 3000), true, "the watchdog must terminate the recorded instance");
  }

  // (k) mismatched record: prompt retirement, no signal, instance survives.
  // The mismatch path retires at its FIRST identity probe, so the promptness
  // bound is measured against this case's own long force deadline: any
  // retire before it proves the mismatch path fired (a deadline force would
  // land at the deadline itself with a refused signal). The fixed 100 ms
  // margin below forceAfterMs 1500 was load-fragile on hosts with hundreds
  // of ambient node processes (2026-12-29 chain failure, isolated rerun
  // green).
  {
    const child = spawnIgnored(HUNG_CHILD_SCRIPT);
    const startKey = await waitForIdentity(child.pid);
    assert.ok(startKey);
    const startedAt = Date.now();
    const watchdog = spawnShutdownWatchdog({ pid: child.pid, startKey: `${startKey}-wrong`, forceAfterMs: 8000 });
    assert.ok(watchdog);
    const exitCode = await withTimeout(exited(watchdog), 30000, "watchdog did not retire promptly on a mismatched record");
    assert.equal(exitCode, 0);
    assert.ok(Date.now() - startedAt < 8000, "a mismatched record retires the watchdog before the deadline");
    assert.equal(processStartIdentity(child.pid), startKey, "the live instance must not be signalled");
    child.kill("SIGKILL");
    await exited(child);
  }

  // (l) refusal paths
  assert.equal(WATCHDOG_REFUSED_EXIT_CODE, 2);
  assert.equal(spawnShutdownWatchdog({ pid: 0, startKey: "linux:1", forceAfterMs: 1000 }), null);
  assert.equal(spawnShutdownWatchdog({ pid: Number.NaN, startKey: "linux:1", forceAfterMs: 1000 }), null);
  assert.equal(spawnShutdownWatchdog({ pid: 4242, startKey: "", forceAfterMs: 1000 }), null);
  assert.equal(spawnShutdownWatchdog({ pid: 4242, startKey: "linux:1", forceAfterMs: 0 }), null);
  assert.equal(spawnShutdownWatchdog({ pid: 4242, startKey: "linux:1", forceAfterMs: -1 }), null);
  if (process.platform === "win32") {
    const child = spawnIgnored(HUNG_CHILD_SCRIPT);
    const startKey = await waitForIdentity(child.pid);
    assert.ok(startKey);
    const watchdog = spawnShutdownWatchdog({ pid: child.pid, startKey: "linux:Mon Dec 20 05:12:33 2026", forceAfterMs: 1500 });
    assert.ok(watchdog);
    const exitCode = await withTimeout(exited(watchdog), 30000, "a refused watchdog must still retire");
    assert.equal(exitCode, WATCHDOG_REFUSED_EXIT_CODE, "an unverifiable record must refuse, not force");
    assert.equal(processStartIdentity(child.pid), startKey, "the live instance must survive an unverified record");
    child.kill("SIGKILL");
    await exited(child);
  }

  succeeded = true;
} finally {
  const survivors = children.filter((child) => child.exitCode === null && child.signalCode === null);
  for (const child of survivors) { try { child.kill("SIGKILL"); } catch { /* already gone */ } }
  if (survivors.length > 0) {
    try { await withTimeout(Promise.all(survivors.map(exited)), 5000, "cleanup: children did not exit"); }
    catch { /* best effort: reported by the failing assertions above */ }
  }
}
if (!succeeded) process.exitCode = 1;
else console.log("process-identity-smoke: PASS (identity classification, zombie discrimination and watchdog policy verified)");
