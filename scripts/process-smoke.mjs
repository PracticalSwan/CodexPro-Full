import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fixtureDir } from './smoke-fixtures.mjs';
import { resolveBashRuntime } from '../dist/bashOps.js';
import { loadConfig } from '../dist/config.js';
import { PathGuard } from '../dist/guard.js';
import { OperationStore } from '../dist/operations/store.js';
import { OperationManager } from '../dist/operations/manager.js';
import { WorkspaceProcessManager } from '../dist/processOps.js';
import { HostExecutionBackend } from '../dist/execution/hostBackend.js';
import { once } from 'node:events';

const rootRaw = await fixtureDir('codexpro-process-smoke-');
const root = await fs.realpath(rootRaw);
const opDir = path.join(root, '.ops');
const keys = ['CODEXPRO_ROOT','CODEXPRO_ALLOWED_ROOTS','CODEXPRO_BASH_MODE','CODEXPRO_OPERATION_DIR','CODEXPRO_ALLOW_NO_HTTP_TOKEN','CODEXPRO_MAX_PROCESS_OUTPUT_BYTES','CODEXPRO_MAX_PROCESS_READ_BYTES','CODEXPRO_EXECUTION_BACKEND','CODEXPRO_HOME'];
const saved = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
process.env.CODEXPRO_ROOT = root;
process.env.CODEXPRO_HOME = path.join(root, '.state');
process.env.CODEXPRO_EXECUTION_BACKEND = 'host';
process.env.CODEXPRO_ALLOWED_ROOTS = root;
process.env.CODEXPRO_BASH_MODE = 'full';
process.env.CODEXPRO_OPERATION_DIR = opDir;
process.env.CODEXPRO_ALLOW_NO_HTTP_TOKEN = '1';
// Keep the exited-retention cap well below the live retention cap so the
// exited-process trimming has a binding constraint to assert against.
process.env.CODEXPRO_MAX_PROCESS_OUTPUT_BYTES = '65536';
process.env.CODEXPRO_MAX_PROCESS_READ_BYTES = '8000';
const config = loadConfig([]);
const workspace = { id: 'ws_process_smoke', root, openedAt: new Date().toISOString() };
const guard = new PathGuard(config);
const operations = new OperationManager(new OperationStore({ baseDir: opDir, maxReceipts: 64 }), workspace);
const manager = new WorkspaceProcessManager({ config, guard, workspace, operationManager: operations, maxProcesses: 4 });
try {
  await assert.rejects(
    manager.start({ command: 'node -e "console.log(1)"', cwd: '..' }),
    /escapes workspace root/i
  );

  const noisy = await manager.start({
    command: "node -e \"for(let i=0;i<4000;i++) console.log('line-'+i); setTimeout(()=>{},1500)\""
  });
  assert.match(noisy.id, /^proc_/);
  assert.equal(noisy.workspaceId, workspace.id);
  assert.equal('pid' in noisy, false, 'public process record exposed an OS PID');
  assert.ok(noisy.operationId?.startsWith('op_'));

  const outputDeadline = Date.now() + 8000;
  let first = manager.readOutput(noisy.id, { maxBytes: 4096 });
  while ((first.nextCursor <= first.cursor || (!first.truncated && !first.hasMore)) && Date.now() < outputDeadline) {
    await new Promise((resolve) => setTimeout(resolve, 50));
    first = manager.readOutput(noisy.id, { maxBytes: 4096 });
  }
  assert.ok(first.nextCursor > first.cursor, 'workspace process did not produce readable output within 8 seconds');
  assert.ok(Buffer.byteLength(first.stdout + first.stderr, 'utf8') <= 5000);
  assert.equal(first.truncated || first.hasMore, true, 'workspace process did not produce enough output to exercise cursor paging within 8 seconds');
  const second = manager.readOutput(noisy.id, { cursor: first.nextCursor, maxBytes: 4096 });
  assert.ok(second.cursor >= first.nextCursor);
  // An exited workspace process must not retain more output than one live read
  // window; its exit code and record identity stay intact.
  const exitedDeadline = Date.now() + 8000;
  while (manager.status(noisy.id).state !== 'exited' && Date.now() < exitedDeadline) {
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  const exited = manager.status(noisy.id);
  assert.equal(exited.state, 'exited');
  assert.equal(exited.exitCode, 0);
  assert.equal(exited.cleanupDurationMs, undefined, 'a self-exit without any stop request must not report teardown timing');
  assert.equal(exited.settleDurationMs, undefined, 'a self-exit without any stop request must not report settle timing');
  assert.ok(
    exited.retainedOutputBytes <= config.maxProcessReadBytes,
    `exited process retained ${exited.retainedOutputBytes} bytes beyond the live read cap ${config.maxProcessReadBytes}`
  );
  const tail = manager.readOutput(noisy.id, { maxBytes: config.maxProcessReadBytes });
  assert.match(tail.stdout, /line-3999/, 'exited process must keep its readable output tail');
  assert.throws(() => manager.status('proc_not_owned'), /Unknown process id/i);
  await assert.rejects(manager.stop('12345'), /Unknown process id/i);
  const long = await manager.start({
    command: "node -e \"setInterval(()=>console.log('alive'),50)\""
  });
  assert.equal(manager.status(long.id).state, 'running');
  // Observe the actual child, not just its launcher record, before testing shutdown.
  // On a loaded Windows runner, immediate tree termination can race shell startup.
  const readyDeadline = Date.now() + 8000;
  while (manager.status(long.id).observedOutputBytes === 0 && manager.status(long.id).state === 'running' && Date.now() < readyDeadline) {
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.match(manager.readOutput(long.id, { maxBytes: 4096 }).stdout, /alive/, 'long-running child did not become ready');
  // Interactive owned process: bounded stdin delivery, authority revalidation
  // per call, and refusal for non-interactive or non-running entries.
  const repl = await manager.start({
    command: "node -e \"console.log('repl-ready');let n=0;require('node:readline').createInterface({input:process.stdin}).on('line',(c)=>{n+=Number(c.trim())||0;console.log('sum:'+n);});\"",
    interactive: true
  });
  assert.equal(manager.status(repl.id).interactive, true, 'interactive flag missing from the record');
  await assert.rejects(manager.sendInput(long.id, 'x'), /not started as interactive/i, 'non-interactive process accepted input');
  // The child announces readiness on stdout before it reads stdin, so input is
  // never sent to a process that has not reached its read loop yet.
  const replReadyDeadline = Date.now() + 15000;
  while (!/repl-ready/.test(manager.readOutput(repl.id, { maxBytes: 8192 }).stdout) && Date.now() < replReadyDeadline) {
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.match(manager.readOutput(repl.id, { maxBytes: 8192 }).stdout, /repl-ready/, 'interactive child never became ready');
  // A writable stream returning true only means the queue is below its
  // high-water mark. Delay the actual native write to expose early success.
  const inputStream = manager.entries.get(repl.id).child.stdin;
  const realWrite = inputStream.write;
  let delivered = false;
  let settledWrite;
  try {
    inputStream.write = function(...args) {
      settledWrite = new Promise(resolve => setTimeout(() => {
        delivered = true;
        realWrite.apply(this, args);
        resolve();
      }, 100));
      return true;
    };
    await manager.sendInput(repl.id, '2\n');
    assert.equal(delivered, true, 'input claimed delivered before native write callback');
  } finally {
    inputStream.write = realWrite;
    await settledWrite;
  }
  await manager.sendInput(repl.id, '3\n');
  const replDeadline = Date.now() + 15000;
  while (!/sum:5/.test(manager.readOutput(repl.id, { maxBytes: 8192 }).stdout) && Date.now() < replDeadline) {
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.match(manager.readOutput(repl.id, { maxBytes: 8192 }).stdout, /sum:5/, 'interactive input was not applied');
  assert.equal(manager.status(repl.id).inputBytesWritten, 4, 'cumulative input accounting is wrong');
  await assert.rejects(manager.sendInput('proc_missing', 'x'), /Unknown process id/i);
  await assert.rejects(manager.sendInput(repl.id, 'x'.repeat(config.maxProcessReadBytes + 1)), /Input is too large/i, 'oversized input was accepted');
  await manager.stop(repl.id);
  assert.equal(manager.status(repl.id).state === 'running', false);
  // Inject a refusal for one self-terminating native fixture only.
  const stubborn = await manager.start({ command: "node -e \"console.log('stubborn-ready');setTimeout(()=>{},8000)\"" });
  const ownedChild = manager.entries.get(stubborn.id).child;
  const observedClose = once(ownedChild, 'close');
  const stubbornDeadline = Date.now() + 8000;
  while (!manager.readOutput(stubborn.id).stdout.includes('stubborn-ready') && Date.now() < stubbornDeadline) {
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.match(manager.readOutput(stubborn.id).stdout, /stubborn-ready/);
  const originalStop = HostExecutionBackend.prototype.stop;
  const attempts = [];
  let pendingStops, pendingReceipt;
  try {
    HostExecutionBackend.prototype.stop = function(handle, signal) {
      if (handle.child !== ownedChild) return originalStop.call(this, handle, signal);
      attempts.push(signal);
      handle.cleanupError = 'fixture stop refused';
    };
    pendingStops = await Promise.all([manager.stop(stubborn.id), manager.stop(stubborn.id)]);
    pendingReceipt = await operations.status(stubborn.operationId);
  } finally {
    HostExecutionBackend.prototype.stop = originalStop;
    await observedClose;
  }
  assert.ok(pendingStops.every(record => record.state === 'stopping' && !record.endedAt), 'unverified stop reported terminal state');
  assert.equal(pendingReceipt.state, 'started', 'receipt finalized before observed exit');
  assert.ok(attempts.length <= 2, 'concurrent stop requests duplicated signals');
  const actualExit = manager.status(stubborn.id);
  assert.equal(actualExit.state, 'exited', 'later actual exit was lost');
  assert.equal(actualExit.exitCode, 0);
  assert.equal(actualExit.terminationReason, 'exit', 'refused stop was reported as successful termination');
  assert.equal(typeof actualExit.cleanupDurationMs, 'number', 'a refused stop still measured its teardown attempts');
  assert.equal(typeof actualExit.settleDurationMs, 'number', 'the eventual exit after a refused stop still reports the settle span');
  // A managed stop must terminate the whole spawned tree. On Windows the
  // msys fork layer orphans grandchildren — their OS parent chain breaks at
  // an intermediate that exits immediately — so taskkill /t alone leaves a
  // survivor holding the inherited stdio handles, and keying the record to
  // the close event made a successful stop report a full-command duration
  // with unverified-exit errors. The stop must settle on the OS exit event
  // with a truthful "stopped" record, and the MSYS-table sweep must kill the
  // survivor the OS walk cannot reach.
  const stopMarker = `stop-tree-${Date.now()}`;
  const sleeper = await manager.start({ command: `sleep 2971 && echo NEVER-PRINTED # ${stopMarker}` });
  const runtime = resolveBashRuntime(config);
  assert.ok(runtime.available && runtime.executable, 'bash runtime unavailable for the stop-tree regression');
  // Windows derives the Git-for-Windows msys ps from the bash runtime; other
  // platforms expose the same table through the native ps.
  const psPath = process.platform === 'win32'
    ? runtime.executable.replace(/[\\/]bin[\\/]bash\.exe$/i, '\\usr\\bin\\ps.exe')
    : 'ps';
  const countMarkerRows = () => (spawnSync(psPath, ['-ef'], { encoding: 'utf8', timeout: 15000, windowsHide: true }).stdout || '')
    .split(/\r?\n/).filter((line) => line.includes(stopMarker)).length;
  let beforeRows = 0;
  const treeDeadline = Date.now() + 8000;
  while (Date.now() < treeDeadline && (beforeRows = countMarkerRows()) < 1) {
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.ok(beforeRows >= 1, `the spawned tree was not visible in the msys table (${beforeRows} rows)`);
  // The sleep's own ps -ef row shows only its argv, so the survivor check
  // counts "sleep 2971" rows: our spawn adds exactly one.
  const sleepRowsBefore = (spawnSync(psPath, ['-ef'], { encoding: 'utf8', timeout: 15000, windowsHide: true }).stdout || '')
    .split(/\r?\n/).filter((line) => line.includes('sleep 2971')).length;
  assert.ok(sleepRowsBefore >= 1, 'the sleep grandchild was not visible before the stop');
  const stopStartMs = Date.now();
  const stoppedSleeper = await manager.stop(sleeper.id);
  const stopDurationMs = Date.now() - stopStartMs;
  assert.equal(stoppedSleeper.state, 'exited', `managed stop did not settle the record: ${JSON.stringify(stoppedSleeper)}`);
  assert.equal(stoppedSleeper.terminationReason, 'stopped', 'a successful stop must record the requested termination');
  assert.equal(stoppedSleeper.cleanupError, undefined, `a successful stop must not carry a refusal: ${stoppedSleeper.cleanupError}`);
  assert.equal(stoppedSleeper.error, undefined, `a successful stop must not report an unverified exit: ${stoppedSleeper.error}`);
  assert.ok(stopDurationMs < 15_000, `managed stop took ${stopDurationMs}ms — the record waited out a survivor instead of the OS exit`);
  assert.equal(typeof stoppedSleeper.cleanupDurationMs, 'number', 'a stopped record must report the measured teardown duration');
  assert.equal(typeof stoppedSleeper.settleDurationMs, 'number', 'a stopped record must report the request-to-exit settle span');
  assert.ok(stoppedSleeper.settleDurationMs <= stopDurationMs + 50, 'settle span must fit inside the observed stop wall time');
  const sleepRowsAfter = (spawnSync(psPath, ['-ef'], { encoding: 'utf8', timeout: 15000, windowsHide: true }).stdout || '')
    .split(/\r?\n/).filter((line) => line.includes('sleep 2971')).length;
  assert.ok(sleepRowsAfter < sleepRowsBefore, `stop left the sleep grandchild alive (${sleepRowsAfter} rows after, ${sleepRowsBefore} before)`);
  // The msys table reaps killed pids asynchronously; under chain load a row can
  // linger one ps listing past the product's own cleared-table verification.
  // Poll the reap window before declaring a survivor.
  const markerRowsDeadline = Date.now() + 5000;
  let markerRowsAfter = countMarkerRows();
  while (markerRowsAfter > 0 && Date.now() < markerRowsDeadline) {
    await new Promise(resolve => setTimeout(resolve, 150));
    markerRowsAfter = countMarkerRows();
  }
  assert.equal(markerRowsAfter, 0, `stop left tree processes alive: ${markerRowsAfter} rows (survivor sweep failed)`);
  // The receipt completion is an async write; poll for it within a bound
  // instead of asserting on a snapshot that raced the write.
  let stopReceipt = await operations.status(sleeper.operationId);
  const receiptDeadline = Date.now() + 8000;
  while (stopReceipt.state !== 'completed' && Date.now() < receiptDeadline) {
    await new Promise(resolve => setTimeout(resolve, 100));
    stopReceipt = await operations.status(sleeper.operationId);
  }
  assert.match(JSON.stringify(stopReceipt), /"terminationReason":"stopped"/, `stop receipt did not record the requested termination: ${JSON.stringify(stopReceipt).slice(0, 400)}`);
  assert.equal(stopReceipt.state, 'completed', 'stop receipt did not finalize on the observed exit');
  assert.equal(typeof stopReceipt.summary?.cleanupDurationMs, 'number', 'the stop receipt must carry the measured teardown duration');
  assert.equal(typeof stopReceipt.summary?.settleDurationMs, 'number', 'the stop receipt must carry the request-to-exit settle span');
  // Live-acceptance regression (nested invocation): a nested bash forks the
  // sleeps, so the survivors are grandchildren of the recorded spawn, and ps
  // renders the spawn's argv without its quote characters — the sweep must
  // still find the recorded root and clear every descendant before the stop
  // reports a plain "stopped" record.
  const nestedSleeper = await manager.start({ command: 'bash -c "sleep 2971 & sleep 2971"' });
  const nestedRows = () => (spawnSync(psPath, ['-ef'], { encoding: 'utf8', timeout: 15000, windowsHide: true }).stdout || '')
    .split(/\r?\n/).filter((line) => line.includes('sleep 2971')).length;
  let nestedBefore = 0;
  const nestedDeadline = Date.now() + 8000;
  while (Date.now() < nestedDeadline && (nestedBefore = nestedRows()) < 1) {
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.ok(nestedBefore >= 1, `the nested sleep tree was not visible before the stop (${nestedBefore} rows)`);
  const nestedStopStartMs = Date.now();
  const stoppedNested = await manager.stop(nestedSleeper.id);
  assert.equal(stoppedNested.state, 'exited', `nested managed stop did not settle the record: ${JSON.stringify(stoppedNested)}`);
  assert.equal(stoppedNested.terminationReason, 'stopped', 'a successful nested stop must record the requested termination');
  assert.equal(stoppedNested.cleanupError, undefined, `a successful nested stop must not carry a refusal: ${stoppedNested.cleanupError}`);
  assert.ok(Date.now() - nestedStopStartMs < 15_000, `nested managed stop took ${Date.now() - nestedStopStartMs}ms — the record waited out a survivor`);
  assert.equal(typeof stoppedNested.cleanupDurationMs, 'number', 'a stopped nested record must report teardown timing');
  assert.equal(typeof stoppedNested.settleDurationMs, 'number', 'a stopped nested record must report settle timing');
  // Sample the reap window with the same bounded polling the product's own
  // sweep uses: a single ps listing can lag the verified cleared table under
  // chain load, and 'sleep 2971' rows from earlier fixtures match this filter.
  const nestedAfterDeadline = Date.now() + 5000;
  let nestedAfter = nestedRows();
  while (nestedAfter > 0 && Date.now() < nestedAfterDeadline) {
    await new Promise(resolve => setTimeout(resolve, 150));
    nestedAfter = nestedRows();
  }
  const nestedSurvivorLines = () => (spawnSync(psPath, ['-ef'], { encoding: 'utf8', timeout: 15000, windowsHide: true }).stdout || '')
    .split(/\r?\n/).filter((line) => line.includes('sleep 2971')).map((line) => line.trim()).join(" | ");
  assert.equal(nestedAfter, 0, `nested stop left sleep survivors alive (${nestedAfter} rows): ${nestedSurvivorLines()}`);
  // Ambient-superstring regression: an unrelated `sleep 29710` contains the
  // child's `sleep 2971` command text as a raw substring. Boundary-aware match
  // must reject it, or the sweep sees two tree roots, stands down, and
  // degrades a stop that actually cleared the whole tree.
  const shortSleeper = await manager.start({ command: 'sleep 2971' });
  const decoy = await manager.start({ command: 'sleep 29710' });
  const superstringRows = () => (spawnSync(psPath, ['-ef'], { encoding: 'utf8', timeout: 15000, windowsHide: true }).stdout || '')
    .split(/\r?\n/).filter((line) => line.includes('sleep 2971')).length;
  let superstringBefore = 0;
  const superstringDeadline = Date.now() + 8000;
  while (Date.now() < superstringDeadline && (superstringBefore = superstringRows()) < 2) {
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.ok(superstringBefore >= 2, `the short sleeper and its superstring decoy were not both visible (${superstringBefore} rows)`);
  const stoppedShort = await manager.stop(shortSleeper.id);
  assert.equal(stoppedShort.state, 'exited', `the superstring decoy degraded the stop record: ${JSON.stringify(stoppedShort)}`);
  assert.equal(stoppedShort.terminationReason, 'stopped', `an ambient superstring must not stand the sweep down: ${stoppedShort.cleanupError}`);
  assert.equal(stoppedShort.cleanupError, undefined, `boundary matching must reject the ambient superstring row: ${stoppedShort.cleanupError}`);
  assert.equal(typeof stoppedShort.settleDurationMs, 'number', 'the decoy-scenario stop must still report settle timing');
  const superstringAfterDeadline = Date.now() + 5000;
  let superstringAfter = superstringRows();
  while (superstringAfter > 1 && Date.now() < superstringAfterDeadline) {
    await new Promise(resolve => setTimeout(resolve, 150));
    superstringAfter = superstringRows();
  }
  assert.equal(superstringAfter, 1, `expected only the decoy sleep 29710 to survive (got ${superstringAfter} rows — wrong-kill or survivor)`);
  const stoppedDecoy = await manager.stop(decoy.id);
  assert.equal(stoppedDecoy.state, 'exited', `the decoy did not stop cleanly: ${JSON.stringify(stoppedDecoy)}`);
  await manager.close();
  // Direct shell timeout with refused termination: a finite owned child
  // must not force the request to wait for its eventual exit.
  const { runBash } = await import('../dist/bashOps.js');
  const originalStart = HostExecutionBackend.prototype.start;
  let directChild, directClose, directResult, directClosed = false, returnedBeforeClose;
  try {
    HostExecutionBackend.prototype.start = function(request) {
      const handle = originalStart.call(this, request);
      directChild = handle.child;
      directClose = once(directChild, 'close').then(() => { directClosed = true; });
      return handle;
    };
    HostExecutionBackend.prototype.stop = function(handle, signal) {
      if (handle.child !== directChild) return originalStop.call(this, handle, signal);
      handle.cleanupError = 'fixture direct stop refused';
    };
    directResult = await runBash(config, guard, workspace, "node -e \"setTimeout(()=>{},8000)\"", { timeoutMs: 1000 });
    returnedBeforeClose = !directClosed;
  } finally {
    HostExecutionBackend.prototype.start = originalStart;
    HostExecutionBackend.prototype.stop = originalStop;
    await directClose;
  }
  assert.equal(returnedBeforeClose, true, 'direct shell waited until actual exit despite timeout and refused stop');
  assert.equal(directResult.exitObserved, false);
  assert.equal(directResult.exitCode, null);
  assert.equal(directResult.terminationReason, 'timeout');
  assert.equal(directResult.cleanupUnverified, true);
  const stopped = manager.status(long.id);
  assert.equal(stopped.state, 'exited', 'shutdown must observe owned process exit');
  assert.equal(stopped.terminationReason, 'shutdown');
  assert.equal(typeof stopped.cleanupDurationMs, 'number', 'a shutdown termination must report teardown timing');
  assert.equal(typeof stopped.settleDurationMs, 'number', 'a shutdown termination must report settle timing');

} finally {
  console.log('[process smoke] test fixture teardown');
  await manager.close().catch(() => {});
  console.log('[process smoke] managed termination states:', manager.list().map(({ state, terminationReason }) => ({ state, terminationReason })));
  for (const key of keys) {
    if (saved[key] === undefined) delete process.env[key];
    else process.env[key] = saved[key];
  }
  // Windows hosted runners may hold the test-owned directory briefly after child teardown.
  // Keep cleanup mandatory, with bounded retries instead of a timing-based sleep.
  // fixtureDir owns validated teardown; do not remove an unchecked path.
  console.log('[process smoke] test fixture teardown complete');
}
console.log('process smoke passed');
