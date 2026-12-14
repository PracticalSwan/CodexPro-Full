import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fixtureDir } from './smoke-fixtures.mjs';
import { loadConfig } from '../dist/config.js';
import { HostExecutionBackend } from '../dist/execution/hostBackend.js';
import { buildDockerRunArgs, containerWorkdir, probeDockerBackend } from '../dist/execution/dockerBackend.js';
import { resolveExecutionBackend } from '../dist/execution/index.js';
import { toolNamesForMode } from '../dist/server.js';

const root = await fixtureDir('codexpro-execution-backend-');
const keys = ['CODEXPRO_ROOT','CODEXPRO_ALLOWED_ROOTS','CODEXPRO_EXECUTION_BACKEND','CODEXPRO_DOCKER_IMAGE','CODEXPRO_ALLOW_NO_HTTP_TOKEN'];
const saved = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
try {
  process.env.CODEXPRO_ROOT = root;
  process.env.CODEXPRO_ALLOWED_ROOTS = root;
  process.env.CODEXPRO_ALLOW_NO_HTTP_TOKEN = '1';
  delete process.env.CODEXPRO_EXECUTION_BACKEND;
  delete process.env.CODEXPRO_DOCKER_IMAGE;
  const host = loadConfig([]);
  assert.equal(host.executionBackend, 'host');
  assert.equal(resolveExecutionBackend(host).kind, 'host');
  process.env.CODEXPRO_EXECUTION_BACKEND = 'docker';
  assert.throws(() => loadConfig([]), /requires CODEXPRO_DOCKER_IMAGE/i);
  delete process.env.CODEXPRO_EXECUTION_BACKEND;
  process.env.CODEXPRO_EXECUTION_BACKEND = 'docker';
  process.env.CODEXPRO_DOCKER_IMAGE = '--privileged';
  assert.throws(() => loadConfig([]), /image reference|option prefix/i);
  delete process.env.CODEXPRO_EXECUTION_BACKEND;
  delete process.env.CODEXPRO_DOCKER_IMAGE;

  const docker = { ...host, executionBackend: 'docker', dockerExecutable: 'codexpro-does-not-exist',
    dockerImage: 'local/test:latest', dockerMemoryMb: 256, dockerCpus: 1.5, dockerPidsLimit: 64 };
  const dockerTools=toolNamesForMode({...docker,bashMode:'full',toolMode:'full',writeMode:'workspace',goalsEnabled:true,goalDir:root});
  for(const name of ['start_checks','start_verification','resume_job','start_goal','resume_goal']) assert(!dockerTools.includes(name),name+' must not advertise host-only execution in Docker mode');
  for(const name of ['run_checks','start_workspace_process','job_status','cancel_job']) assert(dockerTools.includes(name),name+' must remain available');
  assert.equal(probeDockerBackend(docker).available, false);
  const args = buildDockerRunArgs(docker, {
    workspaceRoot: root, workspaceId: 'ws_test', command: 'printf hello', cwdRel: 'sub/dir', containerName: 'codexpro-test-123'
  });
  assert.ok(args.includes('--rm') && args.includes('--init'));
  assert.ok(args.includes('--network') && args.includes('none'));
  assert.ok(args.includes('--memory') && args.includes('256m'));
  assert.ok(args.includes('--cpus') && args.includes('1.5'));
  assert.ok(args.includes('--pids-limit') && args.includes('64'));
  assert.ok(args.includes('codexpro.owner=codexpro'));
  assert.ok(args.includes('codexpro.container=codexpro-test-123'));
  assert.ok(args.includes('--entrypoint') && args.includes('/bin/sh'));
  assert.equal(resolveExecutionBackend(docker).kind, 'docker');
  assert.throws(() => resolveExecutionBackend(docker).start({ config: docker, workspace: { id: 'ws_test', root, openedAt: new Date().toISOString() }, command: 'printf hello', cwdAbs: root, cwdRel: '.' }), /unavailable/i, 'explicit docker selection must fail closed without host fallback');
  const fakeHandle = { kind: 'docker', child: { pid: undefined }, containerName: 'foreign-container' };
  resolveExecutionBackend(docker).stop(fakeHandle, 'SIGTERM');
  assert.match(fakeHandle.cleanupError, /refused/i, 'unowned container cleanup must be rejected');
  const mounts = args.filter((value) => value.startsWith('type=bind,'));
  assert.equal(mounts.length, 1);
  assert.ok(mounts[0].includes('dst=/workspace'));
  assert.equal(containerWorkdir('sub/dir'), '/workspace/sub/dir');
  assert.throws(() => containerWorkdir('../escape'), /inside|relative|escape/i);
  assert.ok(!args.includes('--privileged'));
  assert.ok(!args.some((value) => /docker\.sock|\.ssh|id_rsa|USERPROFILE|HOME/i.test(value)));
  assert.equal(args.at(-3), 'local/test:latest');
  assert.equal(args.at(-2), '-lc');
  assert.equal(args.at(-1), 'printf hello');

  // Workspace process stop must revalidate the recorded OS start identity
  // before signaling: a stale handle PID must never signal whoever owns it now.
  const hostBackend = new HostExecutionBackend();
  const workspace = { id: 'ws_execution_backend', root, openedAt: new Date().toISOString() };
  const hostStart = (script) => hostBackend.start({
    config: { ...host, executionBackend: 'host' }, workspace, command: script,
    cwdAbs: root, cwdRel: '.', hostExecutable: process.execPath, hostArgs: ['-e', script],
    hostEnv: { ...process.env }
  });
  const victimScript = 'setInterval(()=>{},250);';
  const victim = spawn(process.execPath, ['-e', victimScript], { cwd: root, stdio: 'ignore', windowsHide: true });
  const fixtureChildren = [victim];
  try {
    const settleHandle = hostStart(victimScript);
    fixtureChildren.push(settleHandle.child);
    await new Promise((resolve) => setTimeout(resolve, 300));
    assert(settleHandle.child.exitCode === null && settleHandle.child.signalCode === null, 'host fixture child exited early');
    await hostBackend.stop(settleHandle, 'SIGTERM');
    const stopDeadline = Date.now() + 8000;
    while (settleHandle.child.exitCode === null && settleHandle.child.signalCode === null && Date.now() < stopDeadline) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    assert(settleHandle.child.exitCode !== null || settleHandle.child.signalCode !== null, 'verified stop must still terminate its recorded child');
    assert.equal(settleHandle.cleanupError, undefined, 'verified stop must not report an identity refusal');

    const staleHandle = hostStart('setTimeout(()=>{},150);');
    const staleExitDeadline = Date.now() + 8000;
    while (staleHandle.child.exitCode === null && staleHandle.child.signalCode === null && Date.now() < staleExitDeadline) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    assert(staleHandle.child.exitCode !== null || staleHandle.child.signalCode !== null, 'stale fixture child did not exit');
    // Simulate a stale handle: the recorded spawn identity belongs to a process
    // that no longer holds this PID.
    staleHandle.child.pid = victim.pid;
    hostBackend.stop(staleHandle, 'SIGTERM');
    assert.match(String(staleHandle.cleanupError), /refused/i, 'a stale handle identity must be refused before signaling');
    let victimAlive = true;
    try { process.kill(victim.pid, 0); } catch (error) { victimAlive = error.code === 'EPERM'; }
    assert(victimAlive, 'a refused stop must not signal the unrelated process now holding the PID');
  } finally {
    for (const child of fixtureChildren) {
      try { child.kill('SIGKILL'); } catch {}
    }
    await Promise.all(fixtureChildren.map((child) => new Promise((resolve) => {
      if (child.exitCode !== null || child.signalCode !== null) resolve();
      else child.once('close', () => resolve());
    })));
  }
} finally {
  for (const key of keys) saved[key] === undefined ? delete process.env[key] : process.env[key] = saved[key];
  await fs.rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }).catch(() => {});
}
console.log('execution backend smoke passed');
