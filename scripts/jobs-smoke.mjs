import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { createScratch, removeScratch } from '../dist/scratchSafety.js';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { withWindowsExclusiveLock } from './windows-exclusive-lock.mjs';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { loadConfig } from '../dist/config.js';
import { JobStore, publicJobRecord } from '../dist/jobs/store.js';
import {
  registerStructuredJobProducer,
  launchStructuredJob,
  reconcileJob,
  cancelJob,
  resumeJob,
  signalJobProcessTree,
  processStartIdentity,
  STRUCTURED_JOB_ATTESTATION_GRACE_MS
} from '../dist/jobs/runner.js';

console.log('[jobs smoke] initializing fixture');
const scratch = await createScratch();
const root = scratch.root;
const stateDir = path.join(root, 'state');
const workspace = { id: 'ws_jobs_smoke', root, openedAt: new Date().toISOString() };
const envKeys = ['CODEXPRO_ROOT', 'CODEXPRO_ALLOWED_ROOTS', 'CODEXPRO_BASH_MODE', 'CODEXPRO_ALLOW_NO_HTTP_TOKEN'];
const savedEnv = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]));
process.env.CODEXPRO_ROOT = root;
process.env.CODEXPRO_ALLOWED_ROOTS = root;
process.env.CODEXPRO_BASH_MODE = 'safe';
process.env.CODEXPRO_ALLOW_NO_HTTP_TOKEN = '1';
const config = loadConfig([]);
const store = new JobStore({ baseDir: stateDir, maxJobs: 4, maxOutputBytes: 4_096, maxReadBytes: 1_024 });const helperUrl = pathToFileURL(path.resolve('dist/jobs/worker.js')).href;
const fixtureWorker = path.join(root, 'job-fixture-worker.mjs');
await fs.writeFile(fixtureWorker, `
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { runStructuredJobWorker } from ${JSON.stringify(helperUrl)};
await runStructuredJobWorker(async (ctx) => {
  const mode = String(ctx.payload.mode || 'complete');
  if (mode === 'hold') {
    await ctx.setProgress({ phase: 'holding', completed: Number(ctx.payload.completed || 0), total: 2 });
    // Publish readiness only after the progress transaction has released its lock.
    const gate = path.join(ctx.store.baseDir, ctx.id + '.holding');
    await fs.writeFile(gate, 'ready', { flag: 'wx' });
    const deadline = Date.now() + 90000;
    while (Date.now() < deadline) {
      if (await fs.access(gate + '.release').then(() => true, () => false)) {
        if (ctx.payload.probeLate) {
          await assert.rejects(() => ctx.setProgress({ phase: 'late-progress' }), /generation|state|ownership/i);
          await assert.rejects(() => ctx.appendOutput('late-output'), /generation|state|ownership/i);
          await assert.rejects(() => ctx.updateRecord(record => { record.result = { late: true }; return record; }), /generation|state|ownership/i);
          await fs.writeFile(gate + '.refused', 'ready', { flag: 'wx' });
        }
        return { ok: true, resumed: true };
      }
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    throw new Error('hold fixture was not released');
  }
  if (mode === 'polled') {
    await fs.writeFile(path.join(ctx.store.baseDir, ctx.id + '.holding'), 'ready', { flag: 'wx' });
    let sawCancel = false;
    const deadline = Date.now() + 90000;
    while (Date.now() < deadline) {
      if (await ctx.cancelRequested()) { sawCancel = true; break; }
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    if (sawCancel) await ctx.appendOutput('cancel-observed\\n');
    return { ok: true, sawCancel };
  }
  if (mode === 'terminal-cleanup-error') {
    const clear = ctx.store.clearOwner.bind(ctx.store);
    let injected = false;
    ctx.store.clearOwner = async (...args) => {
      if (!injected) { injected = true; throw new Error('fixture cleanup failure'); }
      return clear(...args);
    };
    return { ok: true, terminalRecovered: true };
  }
  await ctx.setProgress({ phase: 'verifying', completed: Number(ctx.payload.completed || 0), total: 2 });
  await ctx.appendOutput('TOKEN=ghp_abcdefghijklmnopqrstuvwxyz123456 fixture output\\n');
  await new Promise((resolve) => setTimeout(resolve, 120));
  return { ok: true, secret: 'ghp_abcdefghijklmnopqrstuvwxyz123456', completed: Number(ctx.payload.completed || 0) + 1 };
});
`, 'utf8');
const unregister = registerStructuredJobProducer({ kind: 'verification', workerEntrypoint: fixtureWorker, resumable: true });
console.log('[jobs smoke] fixture initialized');

async function settle(id, attempts = Math.ceil(STRUCTURED_JOB_ATTESTATION_GRACE_MS / 100) + 20) {
  // A worker that dies under host pressure (fresh-build antivirus churn,
  // memory contention) settles truthfully to `interrupted`; the product's
  // designed recovery for that state is resuming. Recover a bounded number
  // of times and keep the rounds visible so a systematic worker loss stays
  // a loud failure instead of being retried into invisibility.
  let recoveries = 0;
  for (let i = 0; i < attempts; i += 1) {
    const record = await reconcileJob(store, id);
    if (['completed', 'failed', 'canceled'].includes(record.state)) {
      if (recoveries > 0) console.log(`[jobs smoke] job ${id} settled ${record.state} after ${recoveries} interruption recover${recoveries === 1 ? "y" : "ies"}`);
      return record;
    }
    if (record.state === 'interrupted' && recoveries < 2) {
      recoveries += 1;
      console.log(`[jobs smoke] job ${id} interrupted (worker lost); resuming per the designed recovery (round ${recoveries})`);
      await resumeJob(config, store, workspace, id);
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return store.require(id);
}

async function boundedStep(label, operation, timeoutMs = 15_000) {
  console.log(`[jobs smoke] ${label}`);
  let timer;
  try {
    return await Promise.race([
      operation(),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`jobs smoke timed out during ${label} after ${timeoutMs} ms`)), timeoutMs);
      })
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// Synthetic launch dependencies: a fake child that is never a real process, so
// no test path can signal or execute anything outside this fixture.
function fakeChild(pid = 4_000_000) {
  return Object.assign(new EventEmitter(), { pid, exitCode: null, signalCode: null, unref() {} });
}
function syntheticDeps(extra = {}) {
  return {
    processStartIdentity: () => 'fixture-start',
    spawnWorker: () => fakeChild(),
    signalProcess: () => { throw new Error('unexpected synthetic signal'); },
    ...extra
  };
}
async function waitForOwner(id, holding = true) {
  const deadline = Date.now() + STRUCTURED_JOB_ATTESTATION_GRACE_MS;
  while (Date.now() < deadline) {
    const owner = await store.readOwner(id);
    const record = await store.require(id);
    if (owner && record.state === 'running' && owner.pid === record.worker?.pid && owner.nonceHash === record.generation && owner.startKey === record.worker.startKey && (!holding || await fs.access(path.join(stateDir, id + '.holding')).then(() => true, () => false))) return true;
    if (['completed', 'failed', 'canceled', 'interrupted'].includes(record.state)) throw new Error('worker became terminal before readiness: ' + record.state);
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  return false;
}
async function stopOwnedFixture(record) {
  assert.equal(processStartIdentity(record.worker.pid), record.worker.startKey, 'fixture PID identity changed before signal');
  assert(signalJobProcessTree(record.worker.pid), 'fixture signal failed');
  assert(await waitForExit(record.worker.pid), 'fixture worker did not exit');
}
async function waitForExit(pid, attempts = 240) {
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try { process.kill(pid, 0); }
    catch (error) {
      if (error.code === 'ESRCH') return true;
      if (error.code !== 'EPERM') throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  return false;
}try {
  // Competing launch callers must not perform duplicate runtime mutations or
  // spawn even a losing worker. Synthetic children are never signaled.
  const race=await store.create({workspace,kind:'verification'});
  await store.savePayload(race.id,{mode:'complete'});
  let spawnAttempts=0;
  const fakeDeps={
    processStartIdentity:()=> 'fixture-start',
    spawnWorker:()=>{
      spawnAttempts++;
      return Object.assign(new EventEmitter(),{pid:process.pid,exitCode:null,signalCode:null,unref(){}});
    },
    signalProcess:()=>{throw new Error('unexpected synthetic signal');}
  };
  const competing=await Promise.allSettled([
    launchStructuredJob(config,store,workspace,race.id,fakeDeps),
    launchStructuredJob(config,new JobStore({baseDir:stateDir}),workspace,race.id,fakeDeps)
  ]);
  assert.equal(competing.filter(r=>r.status==='fulfilled').length,1);
  assert.equal(spawnAttempts,1,'losing caller spawned an unnecessary worker');
  await store.update(race.id,r=>({...r,state:'interrupted',worker:undefined}));

  const job = await store.create({ workspace, kind: 'verification', progress: { phase: 'queued', completed: 0 } });
  assert.match(job.id, /^job_[A-Za-z0-9-]+$/);
  assert.equal(job.state, 'queued');
  assert.equal((await store.requireForWorkspace(job.id, workspace)).id, job.id);
  await assert.rejects(() => store.requireForWorkspace(job.id, { ...workspace, id: 'ws_other' }), /belong/i);

  if (process.platform === 'win32') {
    const target = path.join(stateDir, 'records', `${job.id}.json`);
    const current = await store.require(job.id);
    // Cover a legitimate Windows exclusive lock that outlasts the old ~1s retry window.
    console.log('[jobs smoke] Windows exclusive-lock retry probe');
    const { elapsedMs } = await withWindowsExclusiveLock(target, 1_850, async () => {
      current.progress.phase = 'atomic-retry-probe';
      current.updatedAt = new Date().toISOString();
      await store.save(current);
    });
    assert(elapsedMs >= 1_350, 'job atomic replacement did not outlive the old Windows retry window');
    assert.equal((await store.require(job.id)).progress.phase, 'atomic-retry-probe');
  }

  await Promise.all([
    store.update(job.id, (record) => { record.progress.completed += 1; return record; }),
    store.update(job.id, (record) => { record.progress.completed += 1; return record; })
  ]);
  assert.equal((await store.require(job.id)).progress.completed, 2, 'atomic updates lost progress');

  await store.appendOutput(job.id, `ghp_abcdefghijklmnopqrstuvwxyz123456 ${'🙂'.repeat(1500)}\n`);
  const page1 = await store.readOutput(job.id, 0, 128);
  assert(Buffer.byteLength(page1.text, 'utf8') <= 128);
  assert(!page1.text.includes('ghp_abcdefghijklmnopqrstuvwxyz123456'));
  assert(page1.nextCursor > 0);
  const page2 = await store.readOutput(job.id, page1.nextCursor, 128);
  assert(page2.nextCursor > page1.nextCursor);
  const tail = await store.readOutput(job.id, page2.nextCursor, 1_024);
  assert.equal(typeof tail.truncated, 'boolean');

  await fs.mkdir(path.join(stateDir, 'records'), { recursive: true });
  await fs.writeFile(path.join(stateDir, 'records', 'job_bad.json'), '{bad json', 'utf8');
  await assert.rejects(() => store.get('job_bad'), /Malformed job record/);
  const publicSource = await store.create({ workspace, kind: 'verification' });
  const publicWithWorker = await store.update(publicSource.id, (record) => {
    record.state = 'running';
    record.worker = { pid: 1234, startedAt: new Date().toISOString(), nonceHash: 'a'.repeat(64), startKey: 'test-start-key' };
    return record;
  });
  const safePublic = publicJobRecord(publicWithWorker);
  assert(!('workspaceRoot' in safePublic));
  assert(!JSON.stringify(safePublic).includes('test-start-key'));
  assert(!JSON.stringify(safePublic).includes('a'.repeat(64)));

  const attestationGraceJob = await store.create({ workspace, kind: 'verification' });
  await store.update(attestationGraceJob.id, (record) => {
    record.state = 'running';
    record.worker = { pid: process.pid, startedAt: new Date().toISOString(), nonceHash: 'b'.repeat(64), startKey: 'delayed-start-key' };
    return record;
  });
  const attestationGrace = await reconcileJob(store, attestationGraceJob.id, { processStartIdentity: () => null });
  assert.equal(attestationGrace.state, 'running', 'temporary identity-probe unavailability interrupted a newly claimed worker');

  const attestedLongRunningJob = await store.create({ workspace, kind: 'verification' });
  const attestedStartedAt = new Date(Date.now() - STRUCTURED_JOB_ATTESTATION_GRACE_MS - 5_000).toISOString();
  await store.update(attestedLongRunningJob.id, (record) => {
    record.state = 'running';
    record.worker = { pid: process.pid, startedAt: attestedStartedAt, nonceHash: 'c'.repeat(64), startKey: 'attested-start-key' };
    return record;
  });
  await store.saveOwner(attestedLongRunningJob.id, {
    pid: process.pid,
    startedAt: attestedStartedAt,
    nonceHash: 'c'.repeat(64),
    startKey: 'attested-start-key',
    attestedAt: new Date().toISOString()
  });
  const attestedProbeUnavailable = await reconcileJob(store, attestedLongRunningJob.id, {
    processStartIdentity: () => null,
    processAlive: () => true
  });
  assert.equal(attestedProbeUnavailable.state, 'running', 'transient identity-probe unavailability interrupted an attested live worker after startup grace');

  const completeJob = await store.create({ workspace, kind: 'verification' });
  await store.savePayload(completeJob.id, { mode: 'complete', completed: 0 });
  const launched = await boundedStep('complete job launch', () => launchStructuredJob(config, store, workspace, completeJob.id), 60_000);
  assert.equal(launched.state, 'running');
  assert(launched.worker?.pid && launched.worker.nonceHash.length === 64 && launched.worker.startKey);
  const completed = await boundedStep('complete job settle', () => settle(completeJob.id), 60_000);
  assert.equal(completed.state, 'completed');
  assert.equal(completed.result?.ok, true);
  assert(!JSON.stringify(completed.result).includes('ghp_abcdefghijklmnopqrstuvwxyz123456'));
  const completedOutput = await store.readOutput(completeJob.id, 0, 512);
  assert.match(completedOutput.text, /fixture output/);
  assert(!completedOutput.text.includes('ghp_abcdefghijklmnopqrstuvwxyz123456'));

  // The worker's own terminal result must carry its execution generation, or a
  // crash between the durable result and the record update can never recover.
  const completedTerminal = await store.readTerminal(completeJob.id);
  assert.equal(completedTerminal?.generation, completed.generation, 'worker terminal result is not bound to its execution generation');

  const cleanupJob = await store.create({ workspace, kind: 'verification' });
  await store.savePayload(cleanupJob.id, { mode: 'terminal-cleanup-error' });
  const cleanupLaunched = await launchStructuredJob(config, store, workspace, cleanupJob.id);
  assert(await waitForExit(cleanupLaunched.worker.pid), 'cleanup fixture worker did not exit');
  const cleanupTerminal = await store.readTerminal(cleanupJob.id);
  assert.equal(cleanupTerminal?.state, 'completed', 'cleanup error overwrote durable completion');
  assert.equal(cleanupTerminal.result?.terminalRecovered, true);
  assert.equal((await reconcileJob(store, cleanupJob.id)).state, 'completed');

  // A generation-bound terminal is adopted when the worker died before committing
  // it; a generation-less terminal is not authority over a bound generation.
  const adoptedJob = await store.create({ workspace, kind: 'verification' });
  const adoptedAt = new Date().toISOString();
  await store.update(adoptedJob.id, (record) => {
    record.state = 'running';
    record.generation = 'd'.repeat(64);
    record.worker = { pid: 4_000_001, startedAt: adoptedAt, nonceHash: 'd'.repeat(64), startKey: 'fixture-start' };
    return record;
  });
  await store.saveTerminal(adoptedJob.id, { schemaVersion: 1, state: 'completed', at: adoptedAt, generation: 'd'.repeat(64), result: { ok: true, adopted: true } });
  const adopted = await reconcileJob(store, adoptedJob.id, { processAlive: () => false, processStartIdentity: () => null });
  assert.equal(adopted.state, 'completed', 'generation-bound terminal result was not recovered');
  assert.equal(adopted.result?.adopted, true);
  const orphanJob = await store.create({ workspace, kind: 'verification' });
  await store.update(orphanJob.id, (record) => {
    record.state = 'running';
    record.generation = 'e'.repeat(64);
    record.worker = { pid: 4_000_002, startedAt: adoptedAt, nonceHash: 'e'.repeat(64), startKey: 'fixture-start' };
    return record;
  });
  await store.saveTerminal(orphanJob.id, { schemaVersion: 1, state: 'completed', at: adoptedAt, result: { ok: true, orphan: true } });
  const orphaned = await reconcileJob(store, orphanJob.id, { processAlive: () => false, processStartIdentity: () => null });
  assert.equal(orphaned.state, 'interrupted', 'generation-less terminal overwrote a bound execution');
  assert(!orphaned.result?.orphan, 'generation-less terminal result leaked into the record');

  if (process.platform === 'win32') {
    const parentAttestedJob = await store.create({ workspace, kind: 'verification' });
    await store.savePayload(parentAttestedJob.id, { mode: 'complete', completed: 0 });
    const parentAttestedLaunch = await boundedStep('parent-attested job launch', () => launchStructuredJob(config, store, workspace, parentAttestedJob.id, {
      spawnWorker: (entrypoint, args, env) => spawn(process.execPath, [entrypoint, ...args], {
        detached: true, stdio: 'ignore', windowsHide: true, env: { ...env, PATH: '', Path: '' }
      })
    }), 60_000);
    assert.equal(parentAttestedLaunch.state, 'running');
    const parentAttestedDone = await boundedStep('parent-attested job settle', () => settle(parentAttestedJob.id), 60_000);
    assert.equal(parentAttestedDone.state, 'completed', 'worker required a redundant Windows start-identity lookup after parent attestation');
  }

  // A cold Windows runner can take longer than the worker's initial claim window to expose StartTime.
  // Keep the detached worker alive while the parent performs bounded secure PID/start-identity attestation.
  const delayedIdentityJob = await store.create({ workspace, kind: 'verification' });
  await store.savePayload(delayedIdentityJob.id, { mode: 'complete', completed: 0 });
  let delayedIdentityAttempts = 0;
  const delayedIdentityLaunched = await boundedStep('delayed-identity job launch', () => launchStructuredJob(config, store, workspace, delayedIdentityJob.id, {
    processStartIdentity: (pid) => {
      delayedIdentityAttempts += 1;
      if (delayedIdentityAttempts <= 6) {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 750);
        return null;
      }
      return processStartIdentity(pid);
    }
  }), 60_000);
  assert(delayedIdentityAttempts >= 7, 'delayed identity fixture did not cross the legacy worker-claim window');
  assert.equal(delayedIdentityLaunched.state, 'running');
  const delayedIdentityDone = await boundedStep('delayed-identity job settle', () => settle(delayedIdentityJob.id), 60_000);
  assert.equal(delayedIdentityDone.state, 'completed');

  const crashJob = await store.create({ workspace, kind: 'verification' });
  await store.savePayload(crashJob.id, { mode: 'hold', completed: 1 });
  const crashLaunched = await boundedStep('crash job launch', () => launchStructuredJob(config, store, workspace, crashJob.id), 60_000);
  assert(await waitForOwner(crashJob.id), 'worker did not attest ownership');
  await stopOwnedFixture(crashLaunched);
  const interrupted = await boundedStep('crash job reconcile', () => reconcileJob(store, crashJob.id), 60_000);
  assert.equal(interrupted.state, 'interrupted');
  await store.savePayload(crashJob.id, { mode: 'complete', completed: 1 });
  const resumed = await boundedStep('crash job resume', () => resumeJob(config, store, workspace, crashJob.id), 60_000);
  assert.equal(resumed.state, 'running');
  const resumedDone = await boundedStep('resumed job settle', () => settle(crashJob.id), 60_000);
  assert.equal(resumedDone.state, 'completed');
  assert.equal(resumedDone.result?.completed, 2, 'resume did not use durable producer payload');

  const mismatchJob = await store.create({ workspace, kind: 'verification' });
  await store.savePayload(mismatchJob.id, { mode: 'hold', completed: 0 });
  const mismatchLaunched = await boundedStep('mismatch job launch', () => launchStructuredJob(config, store, workspace, mismatchJob.id), 60_000);
  assert(await waitForOwner(mismatchJob.id), 'mismatch worker did not attest ownership');
  let signaled = false;
  await assert.rejects(
    () => cancelJob(store, mismatchJob.id, { processStartIdentity: () => 'reused-pid-start-key', signalProcess: () => { signaled = true; return true; } }),
    /refus/i
  );
  assert.equal(signaled, false, 'PID reuse defense attempted to signal an unverified process');
  await stopOwnedFixture(mismatchLaunched);

  const cancelTarget = await store.create({ workspace, kind: 'verification' });
  await store.savePayload(cancelTarget.id, { mode: 'hold', completed: 0 });
  const cancelLaunched = await boundedStep('cancel job launch', () => launchStructuredJob(config, store, workspace, cancelTarget.id), 60_000);
  assert(await waitForOwner(cancelTarget.id), 'cancel worker did not attest ownership');
  const canceled = await boundedStep('cancel running job', () => cancelJob(store, cancelTarget.id), 60_000);
  assert.equal(canceled.state, 'canceled');
  assert.equal(await store.readOwner(cancelTarget.id), null);
  // POSIX signals are asynchronous. Allow the OS and detached-child reaper a bounded
  // interval to observe the exit instead of asserting immediately after SIGTERM.
  let canceledAlive = true;
  for (let attempt = 0; attempt < 60; attempt += 1) {
    try { process.kill(cancelLaunched.worker.pid, 0); }
    catch { canceledAlive = false; break; }
    if (process.platform === 'linux') {
      try {
        // A detached worker can briefly remain a zombie; kill(pid, 0) still
        // succeeds even though the worker has terminated and cannot execute.
        const stat = await fs.readFile(`/proc/${cancelLaunched.worker.pid}/stat`, 'utf8');
        const state = stat.slice(stat.lastIndexOf(')') + 2, stat.lastIndexOf(')') + 3);
        if (state === 'Z' || state === 'X') { canceledAlive = false; break; }
      } catch (error) {
        if (error?.code === 'ENOENT') { canceledAlive = false; break; }
        throw error;
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  assert.equal(canceledAlive, false, 'canceled job worker still alive after bounded termination wait');

  // The cancel request is generation-stamped. When the process signal fails or
  // misses, the worker itself must still observe it and stop cooperatively.
  const polledJob = await store.create({ workspace, kind: 'verification' });
  await store.savePayload(polledJob.id, { mode: 'polled' });
  await boundedStep('polled job launch', () => launchStructuredJob(config, store, workspace, polledJob.id), 60_000);
  assert(await waitForOwner(polledJob.id), 'polled worker did not attest ownership');
  await boundedStep('polled job cancel without signal', () => cancelJob(store, polledJob.id, { signalProcess: () => false }), 60_000);
  const polledDone = await boundedStep('polled job settle', () => settle(polledJob.id), 60_000);
  assert.equal(polledDone.state, 'canceled', 'worker ignored a generation-stamped cancel request');
  assert.match((await store.readOutput(polledJob.id, 0, 1_024)).text, /cancel-observed/, 'executor was never told that cancellation was requested');

  // A worker that outlives its settled generation must not resurrect the job or
  // replace the terminal result that reconciliation or cancellation already fixed.
  const lateJob = await store.create({ workspace, kind: 'verification' });
  await store.savePayload(lateJob.id, { mode: 'hold', completed: 0, probeLate: true });
  const lateLaunched = await boundedStep('late worker launch', () => launchStructuredJob(config, store, workspace, lateJob.id), 60_000);
  assert(await waitForOwner(lateJob.id), 'late worker did not attest ownership');
  const lateAt = new Date().toISOString();
  await store.saveTerminal(lateJob.id, { schemaVersion: 1, generation: lateLaunched.generation, state: 'canceled', at: lateAt });
  await store.update(lateJob.id, (record) => { record.state = 'canceled'; record.worker = undefined; record.progress = { ...record.progress, phase: 'canceled', lastProgressAt: lateAt }; return record; });
  await fs.writeFile(path.join(stateDir, lateJob.id + '.holding.release'), 'release', { flag: 'wx' });
  assert(await waitForExit(lateLaunched.worker.pid), 'late worker did not exit');
  assert.equal(await fs.readFile(path.join(stateDir, lateJob.id + '.holding.refused'), 'utf8'), 'ready', 'late worker did not prove stale writes refused');
  assert.equal((await store.require(lateJob.id)).state, 'canceled', 'late worker overwrote a settled job state');
  assert.equal((await store.require(lateJob.id)).progress.phase, 'canceled', 'late progress overwrote settled state');
  assert.notEqual((await store.require(lateJob.id)).result?.late, true, 'late checkpoint overwrote settled state');
  assert(!((await store.readOutput(lateJob.id, 0, 1024)).text.includes('late-output')), 'late worker wrote output into a settled generation');
  assert.equal((await store.readTerminal(lateJob.id))?.state, 'canceled', 'late worker replaced a settled terminal result');

  // Concurrent resumes admit exactly one launch and spawn exactly one worker.
  const resumeRace = await store.create({ workspace, kind: 'verification' });
  await store.savePayload(resumeRace.id, { mode: 'complete' });
  let resumeSpawns = 0;
  const resumeDeps = syntheticDeps({ spawnWorker: () => { resumeSpawns += 1; return fakeChild(); } });
  await launchStructuredJob(config, store, workspace, resumeRace.id, resumeDeps);
  await store.update(resumeRace.id, (record) => { record.state = 'interrupted'; record.worker = undefined; return record; });
  const resumedRace = await Promise.allSettled([
    resumeJob(config, store, workspace, resumeRace.id, resumeDeps),
    resumeJob(config, new JobStore({ baseDir: stateDir }), workspace, resumeRace.id, resumeDeps)
  ]);
  assert.equal(resumedRace.filter((item) => item.status === 'fulfilled').length, 1, 'concurrent resume admitted more than one launch');
  assert.equal(resumeSpawns, 2, 'concurrent resume spawned more than one worker');
  const launchRace = await store.create({ workspace, kind: 'verification' });
  await store.savePayload(launchRace.id, { mode: 'complete' });
  await launchStructuredJob(config, store, workspace, launchRace.id, resumeDeps);
  await store.update(launchRace.id, (record) => { record.state = 'interrupted'; record.worker = undefined; return record; });
  const launches = resumeSpawns;
  const launchVersusResume = await Promise.allSettled([
    launchStructuredJob(config, store, workspace, launchRace.id, resumeDeps),
    resumeJob(config, new JobStore({ baseDir: stateDir }), workspace, launchRace.id, resumeDeps)
  ]);
  assert.equal(launchVersusResume.filter((item) => item.status === 'fulfilled').length, 1, 'launch racing resume admitted more than one execution');
  assert.equal(resumeSpawns - launches, 1, 'launch racing resume spawned more than one worker');

  // Cancellation that lands while a launch still holds its claim settles the job.
  // The mid-flight launcher then fails its claim recheck, and its child is never
  // attested or signaled.
  const duringLaunch = await store.create({ workspace, kind: 'verification' });
  await store.savePayload(duringLaunch.id, { mode: 'complete' });
  let duringSignals = 0;
  const duringDeps = { processStartIdentity: () => 'fixture-start', processAlive: () => true, signalProcess: () => { duringSignals += 1; return true; } };
  const duringLaunchPromise = launchStructuredJob(config, store, workspace, duringLaunch.id, syntheticDeps({ processStartIdentity: (pid) => pid === process.pid ? 'fixture-start' : null }))
    .then(() => 'launched', (error) => error.message);
  await new Promise((resolve) => setTimeout(resolve, 100));
  await cancelJob(store, duringLaunch.id, duringDeps).catch(() => undefined);
  assert.notEqual(await duringLaunchPromise, 'launched', 'launch completed over an interrupted admission');
  if ((await store.require(duringLaunch.id)).state !== 'canceled') await cancelJob(store, duringLaunch.id, duringDeps);
  const duringFinal = await store.require(duringLaunch.id);
  assert.equal(duringFinal.state, 'canceled', 'cancellation during launch did not settle the job');
  assert.equal(duringFinal.launchClaim, undefined, 'cancellation during launch left a launch claim');
  assert.equal((await store.readTerminal(duringLaunch.id))?.generation, duringFinal.generation, 'cancel terminal is not bound to the claimed generation');
  assert.equal(duringSignals, 0, 'an unattested launch was signaled');

  // Spawn and attestation failures leave an interrupted, claim-free job.
  const spawnFailures = [];
  {
    const spawnFail = await store.create({ workspace, kind: 'verification' });
    await store.savePayload(spawnFail.id, { mode: 'complete' });
    await assert.rejects(() => launchStructuredJob(config, store, workspace, spawnFail.id, syntheticDeps({ spawnWorker: () => { throw new Error('spawn refused'); } })), /spawn refused/);
    spawnFailures.push([spawnFail.id, 'spawn refusal']);
    const pidless = await store.create({ workspace, kind: 'verification' });
    await store.savePayload(pidless.id, { mode: 'complete' });
    await assert.rejects(() => launchStructuredJob(config, store, workspace, pidless.id, syntheticDeps({ spawnWorker: () => fakeChild(0) })), /pid/);
    spawnFailures.push([pidless.id, 'child without a pid']);
    const attestFail = await store.create({ workspace, kind: 'verification' });
    await store.savePayload(attestFail.id, { mode: 'complete' });
    let attestSignals = 0;
    await assert.rejects(() => launchStructuredJob(config, store, workspace, attestFail.id, syntheticDeps({
      processStartIdentity: (pid) => pid === process.pid ? 'fixture-start' : null,
      signalProcess: () => { attestSignals += 1; return true; }
    })), /identity could not be established/);
    assert.equal(attestSignals, 0, 'a worker without an established identity was signaled');
    spawnFailures.push([attestFail.id, 'attestation failure']);
  }
  for (const [id, label] of spawnFailures) {
    const record = await store.require(id);
    assert.equal(record.state, 'interrupted', `${label} did not leave an interrupted job`);
    assert.equal(record.launchClaim, undefined, `${label} left a launch claim`);
    assert.equal(record.worker, undefined, `${label} left a worker identity`);
  }

  if (process.platform === 'win32') {
    // The persisted claim is committed before any side effect: while the record
    // cannot be replaced, no worker is spawned and the job stays untouched.
    const lockedJob = await store.create({ workspace, kind: 'verification' });
    await store.savePayload(lockedJob.id, { mode: 'complete' });
    let lockedSpawns = 0;
    // Hold well past the store's 5 s transaction deadline plus the launch's
    // pre-transaction work, so the busy refusal stays deterministic under load
    // instead of racing a 600 ms margin.
    await withWindowsExclusiveLock(path.join(stateDir, 'records', `${lockedJob.id}.json`), 12_000, async () => {
      await assert.rejects(() => launchStructuredJob(config, store, workspace, lockedJob.id, syntheticDeps({ spawnWorker: () => { lockedSpawns += 1; return fakeChild(); } })));
    }, 'ReadWrite');
    assert.equal(lockedSpawns, 0, 'worker spawned before the persisted claim was committed');
    const lockedRecord = await store.require(lockedJob.id);
    assert.equal(lockedRecord.state, 'queued');
    assert.equal(lockedRecord.launchClaim, undefined);
  }

  // A launch claim whose launcher is gone is recovered as interrupted; a live
  // launcher, or a reused launcher PID, is distinguished by start identity.
  const exitedLauncher = spawn(process.execPath, ['-e', 'process.exit(0)'], { stdio: 'ignore', windowsHide: true });
  const exitedLauncherPid = exitedLauncher.pid;
  await new Promise((resolve) => exitedLauncher.once('exit', resolve));
  const claimCases = [
    { pid: exitedLauncherPid, startKey: 'gone-start', alive: () => false, identity: () => null, expected: 'interrupted' },
    { pid: process.pid, startKey: 'live-start', alive: () => true, identity: () => 'live-start', expected: 'queued' },
    { pid: process.pid, startKey: 'original-start', alive: () => true, identity: () => 'reused-start', expected: 'interrupted' }
  ];
  for (const [index, claimCase] of claimCases.entries()) {
    const claimed = await store.create({ workspace, kind: 'verification' });
    const claimAt = new Date().toISOString();
    await store.update(claimed.id, (record) => {
      record.generation = index % 2 ? '1'.repeat(64) : '2'.repeat(64);
      record.launchClaim = { pid: claimCase.pid, startedAt: claimAt, nonceHash: record.generation, startKey: claimCase.startKey };
      return record;
    });
    const recovered = await reconcileJob(store, claimed.id, { processAlive: claimCase.alive, processStartIdentity: claimCase.identity });
    assert.equal(recovered.state, claimCase.expected, `launch claim case ${index} recovered as ${recovered.state}`);
    assert.equal(Boolean(recovered.launchClaim), claimCase.expected === 'queued', `launch claim case ${index} claim presence is wrong`);
    if (claimCase.expected === 'interrupted') assert.match(recovered.error ?? '', /launcher exited/);
  }

  // A process without this execution's nonce can read the job directory but must
  // never run the executor or change the outcome.
  const staleJob = await store.create({ workspace, kind: 'verification' });
  await store.savePayload(staleJob.id, { mode: 'hold', completed: 0 });
  const staleLaunched = await boundedStep('stale worker host launch', () => launchStructuredJob(config, store, workspace, staleJob.id), 60_000);
  assert(await waitForOwner(staleJob.id), 'stale worker host did not attest ownership');
  const staleWorker = spawn(process.execPath, [fixtureWorker, '--job-dir', stateDir, '--job-id', staleJob.id], {
    stdio: 'ignore', windowsHide: true, env: { ...process.env, CODEXPRO_JOB_WORKER_NONCE: 'f'.repeat(64) }
  });
  const staleWorkerExit = new Promise((resolve) => staleWorker.once('exit', (code) => resolve(code)));
  await boundedStep('stale worker host cancel', () => cancelJob(store, staleJob.id), 60_000);
  assert.notEqual(await staleWorkerExit, 0, 'worker without the execution nonce exited as if it had run');
  assert.equal((await store.require(staleJob.id)).state, 'canceled', 'worker without the execution nonce changed the job');

  // Reconcile treats a reused worker PID as a different process, and cancellation
  // then refuses to signal it.
  const reusedPidJob = await store.create({ workspace, kind: 'verification' });
  const reusedAt = new Date().toISOString();
  await store.update(reusedPidJob.id, (record) => {
    record.state = 'running';
    record.generation = '3'.repeat(64);
    record.worker = { pid: process.pid, startedAt: reusedAt, nonceHash: '3'.repeat(64), startKey: 'original-start' };
    return record;
  });
  await store.saveOwner(reusedPidJob.id, { pid: process.pid, startedAt: reusedAt, nonceHash: '3'.repeat(64), startKey: 'original-start', attestedAt: reusedAt });
  let reusedSignals = 0;
  const reusedDeps = { processAlive: () => true, processStartIdentity: () => 'reused-pid-start', signalProcess: () => { reusedSignals += 1; return true; } };
  await assert.rejects(() => cancelJob(store, reusedPidJob.id, reusedDeps), /refus/i);
  const reusedRecord = await store.require(reusedPidJob.id);
  assert.equal(reusedRecord.state, 'interrupted', 'reconcile kept running a worker whose PID was reused');
  assert.match(reusedRecord.error ?? '', /identity/);
  assert.equal(reusedSignals, 0, 'reused worker PID was signaled');
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: ['dist/stdio.js', '--root', root, '--allow-root', root, '--bash', 'safe', '--write', 'workspace', '--tool-mode', 'standard'],
    env: { ...process.env, CODEXPRO_ALLOW_NO_HTTP_TOKEN: '1', CODEXPRO_JOB_DIR: stateDir, CODEXPRO_OPERATION_DIR: path.join(root, '.mcp-ops'), CODEXPRO_ACTIVITY_DIR: path.join(root, '.mcp-activity') }
  });
  const client = new Client({ name: 'jobs-mcp-smoke', version: '0.1.0' });
  try {
    await boundedStep('MCP connect', () => client.connect(transport));
    const tools = await boundedStep('MCP listTools', () => client.listTools());
    assert(!tools.tools.some((tool) => tool.name === 'job_start'), 'generic public job_start tool must not exist');
    assert(['job_status','list_jobs','read_job_output','cancel_job','resume_job'].every((name) => tools.tools.some((tool) => tool.name === name)), 'job control surface incomplete');
    const opened = await boundedStep('MCP open_current_workspace', () => client.callTool({ name: 'open_current_workspace', arguments: {} }));
    const serverWorkspaceId = opened.structuredContent.workspace?.id ?? opened.structuredContent.workspace_id;
    const serverWorkspaceRoot = opened.structuredContent.workspace?.root ?? opened.structuredContent.root;
    assert(serverWorkspaceId, 'MCP workspace id missing');
    assert(serverWorkspaceRoot, 'MCP canonical workspace root missing');
    const mcpWorkspace = { id: serverWorkspaceId, root: serverWorkspaceRoot };
    const mcpJob = await store.create({ workspace: mcpWorkspace, kind: 'verification' });
    await store.appendOutput(mcpJob.id, 'mcp persisted output\n');
    const statusStarted = Date.now();
    const status = await boundedStep('MCP job_status', () => client.callTool({ name: 'job_status', arguments: { workspace_id: serverWorkspaceId, job_id: mcpJob.id } }));
    assert(Date.now() - statusStarted < 2_000, 'job_status waited instead of polling persisted state');
    assert.equal(status.structuredContent.job.id, mcpJob.id);
    assert.equal(status.structuredContent.job.state, 'queued');
    const jobs = await boundedStep('MCP list_jobs', () => client.callTool({ name: 'list_jobs', arguments: { workspace_id: serverWorkspaceId } }));
    assert(jobs.structuredContent.jobs.some((item) => item.id === mcpJob.id));
    const output = await boundedStep('MCP read_job_output', () => client.callTool({ name: 'read_job_output', arguments: { workspace_id: serverWorkspaceId, job_id: mcpJob.id, cursor: 0, max_bytes: 1024 } }));
    assert.match(output.structuredContent.text, /mcp persisted output/);
    const canceledMcp = await boundedStep('MCP cancel_job', () => client.callTool({ name: 'cancel_job', arguments: { workspace_id: serverWorkspaceId, job_id: mcpJob.id } }));
    assert.equal(canceledMcp.structuredContent.job.state, 'canceled');
  } finally {
    await boundedStep('MCP close', () => client.close().catch(() => undefined), 7_500);
  }

  // Retention removes only terminal records; unfinished work is never pruned,
  // however old it is or however many terminal records are created.
  const unfinished = [];
  for (const state of ['queued', 'paused', 'interrupted']) {
    const kept = await store.create({ workspace, kind: 'verification' });
    const aged = await store.require(kept.id);
    aged.state = state;
    aged.updatedAt = new Date(Date.now() - 3_600_000).toISOString();
    await store.save(aged);
    unfinished.push([kept.id, state]);
  }
  for (let i = 0; i < 6; i += 1) {
    const old = await store.create({ workspace, kind: 'verification' });
    const at = new Date(Date.now() - (10_000 + i * 1_000)).toISOString();
    await store.saveTerminal(old.id, { schemaVersion: 1, state: 'completed', at, result: { index: i } });
    await store.update(old.id, (record) => { record.state = 'completed'; record.result = { index: i }; record.updatedAt = at; return record; });
  }
  for (const [id, state] of unfinished) {
    const retained = await store.get(id);
    assert(retained, `retention removed an unfinished ${state} job`);
    assert.equal(retained.state, state, `retention changed an unfinished ${state} job`);
  }
  const listed = await store.list(workspace.id);
  assert(listed.length <= 4, 'bounded job listing exceeded maxJobs');
  assert(listed.every((record) => record.workspaceId === workspace.id));

  console.log('jobs smoke passed');
} finally {
  unregister();
  for (const key of envKeys) {
    if (savedEnv[key] === undefined) delete process.env[key];
    else process.env[key] = savedEnv[key];
  }
  console.log("[jobs smoke] cleanup", await removeScratch(scratch));
}