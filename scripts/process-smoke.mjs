import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fixtureDir } from './smoke-fixtures.mjs';
import { loadConfig } from '../dist/config.js';
import { PathGuard } from '../dist/guard.js';
import { OperationStore } from '../dist/operations/store.js';
import { OperationManager } from '../dist/operations/manager.js';
import { WorkspaceProcessManager } from '../dist/processOps.js';

const rootRaw = await fixtureDir('codexpro-process-smoke-');
const root = await fs.realpath(rootRaw);
const opDir = path.join(root, '.ops');
const keys = ['CODEXPRO_ROOT','CODEXPRO_ALLOWED_ROOTS','CODEXPRO_BASH_MODE','CODEXPRO_OPERATION_DIR','CODEXPRO_ALLOW_NO_HTTP_TOKEN','CODEXPRO_MAX_PROCESS_OUTPUT_BYTES','CODEXPRO_MAX_PROCESS_READ_BYTES'];
const saved = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
process.env.CODEXPRO_ROOT = root;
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
  await manager.sendInput(repl.id, '2\n');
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
  await manager.close();
  const stopped = manager.status(long.id);
  assert.equal(stopped.state, 'exited', 'shutdown must observe owned process exit');
  assert.equal(stopped.terminationReason, 'shutdown');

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
  await fs.rm(rootRaw, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  console.log('[process smoke] test fixture teardown complete');
}
console.log('process smoke passed');
