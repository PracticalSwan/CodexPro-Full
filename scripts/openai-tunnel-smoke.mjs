import { execFile, spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { runOpenAiKeyCommand } from './openai-key-store.mjs';
import { fixtureDir as createFixtureDir } from './smoke-fixtures.mjs';

function run(args, env) {
  const result = spawnSync(process.execPath, ['scripts/codexpro.mjs', ...args], {
    cwd: path.resolve('.'),
    env,
    encoding: 'utf8'
  });
  if (result.status !== 0) {
    throw new Error(`codexpro ${args.join(' ')} failed\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`);
  }
  return `${result.stdout}\n${result.stderr}`;
}

function runFail(args, env) {
  const result = spawnSync(process.execPath, ['scripts/codexpro.mjs', ...args], {
    cwd: path.resolve('.'), env, encoding: 'utf8'
  });
  if (result.status === 0) throw new Error(`expected failure: codexpro ${args.join(' ')}`);
  return `${result.stdout}\n${result.stderr}`;
}

function runWithInput(args, env, input) {
  const result = spawnSync(process.execPath, ['scripts/codexpro.mjs', ...args], {
    cwd: path.resolve('.'), env, input, encoding: 'utf8'
  });
  if (result.status !== 0) {
    throw new Error(`codexpro ${args.join(' ')} failed\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`);
  }
  return `${result.stdout}\n${result.stderr}`;
}

// One bounded shutdown path for owned test launchers, including already-exited
// children. A closed pipe is expected only after launcher teardown.
async function settleFixtureLauncher(child, requestQuit = true) {
  const live = () => child.exitCode === null && child.signalCode === null;
  if (!live()) return;
  const closed = new Promise(resolve => child.once('close', resolve));
  let pipeError;
  child.stdin?.on('error', error => { pipeError = error; });
  if (requestQuit && child.stdin?.writable) child.stdin.end('q' + String.fromCharCode(10));
  const wait = async () => {
    let timer;
    try { await Promise.race([closed, new Promise(resolve => { timer = setTimeout(resolve, 5000); })]); }
    finally { clearTimeout(timer); }
  };
  await wait();
  if (live()) { child.kill('SIGTERM'); await wait(); }
  if (live()) throw new Error('Owned tunnel fixture launcher did not exit');
  if (pipeError && pipeError.code !== 'EPIPE' && pipeError.code !== 'ERR_STREAM_DESTROYED') throw pipeError;
}

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address ? address.port : undefined;
      server.close(() => port ? resolve(port) : reject(new Error('no free port')));
    });
    server.on('error', reject);
  });
}

async function writeNodeExecutable(filePath, lines) {
  await fs.writeFile(filePath, lines.join('\n'), { mode: 0o700 });
  if (process.platform !== 'win32') return filePath;
  const cmdPath = path.join(path.dirname(filePath), `${path.basename(filePath, path.extname(filePath))}.cmd`);
  await fs.writeFile(cmdPath, `@echo off\r\n"${process.execPath}" "${filePath}" %*\r\n`, 'utf8');
  return cmdPath;
}

async function readProfile(root, home) {
  const realRoot = await fs.realpath(root);
  const id = createHash('sha256').update(realRoot).digest('hex').slice(0, 24);
  return JSON.parse(await fs.readFile(path.join(home, 'profiles', `${id}.json`), 'utf8'));
}

async function runtimeStatusPath(root, home) {
  const realRoot = await fs.realpath(root);
  const id = createHash('sha256').update(realRoot).digest('hex').slice(0, 24);
  return path.join(home, 'runtime', `${id}.json`);
}

async function waitForJson(filePath, predicate, label, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  let lastError;
  while (Date.now() < deadline) {
    try {
      const data = JSON.parse(await fs.readFile(filePath, 'utf8'));
      if (predicate(data)) return data;
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`timed out waiting for ${label}: ${lastError?.message ?? 'predicate not met'}`);
}

async function waitForFile(filePath, label, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try { return await fs.readFile(filePath, 'utf8'); } catch {}
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`timed out waiting for ${label}`);
}

const root = await createFixtureDir('codexpro-openai-root-');
const duplicateRoot = await createFixtureDir('codexpro-openai-duplicate-root-');
const home = await createFixtureDir('codexpro-openai-home-');
const fixtureDir = await createFixtureDir('codexpro-openai-fixture-');
// Confine launcher-owned health scratch to the validated fixture tree.
const env = { ...process.env, CODEXPRO_HOME: home, TMP: fixtureDir, TEMP: fixtureDir, TMPDIR: fixtureDir };
const noProfileRoot = await createFixtureDir('codexpro-openai-default-root-');
const noProfileHome = await createFixtureDir('codexpro-openai-default-home-');
const defaultFailure = runFail(['start', '--root', noProfileRoot, '--no-profile', '--headless'], {
  ...process.env,
  CODEXPRO_HOME: noProfileHome,
  CONTROL_PLANE_API_KEY: 'fake-default-key'
});
if (!/--openai-tunnel-id must match tunnel_<32 lowercase hexadecimal/i.test(defaultFailure)) {
  throw new Error(`no-profile codexpro start did not default to OpenAI tunnel mode:
${defaultFailure}`);
}

const promptHome = await createFixtureDir('codexpro-openai-prompt-home-');
const promptInput = new PassThrough();
promptInput.isTTY = true;
promptInput.isRaw = false;
promptInput.setRawMode = (enabled) => { promptInput.isRaw = enabled; return promptInput; };
let promptOutput = '';
const promptSave = runOpenAiKeyCommand({
  homeDir: promptHome,
  argv: ['save'],
  env: { ...process.env, CONTROL_PLANE_API_KEY: '', OPENAI_API_KEY: '' },
  input: promptInput,
  output: { write: (chunk) => { promptOutput += String(chunk); } }
});
promptInput.write('abc');
promptInput.write('\b');
promptInput.end('d\n');
await promptSave;
if (!promptOutput.includes('OpenAI runtime API key (masked): ***\b \b*\n')) {
  throw new Error(`interactive openai-key prompt did not render masked input/backspace: ${JSON.stringify(promptOutput)}`);
}
if (promptOutput.includes('abd')) throw new Error('interactive openai-key prompt echoed the runtime key');

const storedRuntimeKey = 'runtime-key-stored-securely-for-smoke';
const saveOutput = runWithInput(['openai-key', 'save'], { ...process.env, CODEXPRO_HOME: home, CONTROL_PLANE_API_KEY: '', OPENAI_API_KEY: '' }, `${storedRuntimeKey}\n`);
const storedRuntimeKeyPath = path.join(home, 'secrets', 'openai-runtime-key');
if ((await fs.readFile(storedRuntimeKeyPath, 'utf8')).trim() !== storedRuntimeKey) {
  throw new Error('openai-key save did not persist the supplied runtime key');
}
if (saveOutput.includes(storedRuntimeKey)) throw new Error('openai-key save echoed the runtime key');
if (process.platform !== 'win32') {
  const mode = (await fs.stat(storedRuntimeKeyPath)).mode & 0o777;
  if (mode !== 0o600) throw new Error(`openai-key file mode must be 0600, got ${mode.toString(8)}`);
}

// Exercise the real save operation using only a synthetic, owned key file.
{
  const { saveOpenAiRuntimeKey, openAiRuntimeKeyFile } = await import('./openai-key-store.mjs');
  const { default: fsSync } = await import('node:fs');
  const { default: assert } = await import('node:assert/strict');
  const rotationHome = await createFixtureDir('codexpro-key-rotation-');
  const rotationFile = openAiRuntimeKeyFile(rotationHome);
  saveOpenAiRuntimeKey(rotationHome, 'fixture-old-value');
  const originalRename = fsSync.renameSync;
  try {
    fsSync.renameSync = (source, target) => {
      if (path.resolve(target) === path.resolve(rotationFile)) {
        throw Object.assign(new Error('fixture rename refused'), { code: 'EACCES' });
      }
      return originalRename(source, target);
    };
    assert.throws(() => saveOpenAiRuntimeKey(rotationHome, 'fixture-new-value'), { code: 'EACCES' });
  } finally {
    fsSync.renameSync = originalRename;
  }
  assert.equal((await fs.readFile(rotationFile, 'utf8')).trim(), 'fixture-old-value');
  saveOpenAiRuntimeKey(rotationHome, 'fixture-new-value');
  assert.equal((await fs.readFile(rotationFile, 'utf8')).trim(), 'fixture-new-value');
  console.log('key rotation preserves previous value on refused rename and replaces on success');
}

const tunnelId = 'tunnel_0123456789abcdef0123456789abcdef';
const fallbackHost = 'codexpro-fallback.ngrok-free.app';
const token = 'codexpro-openai-local-token-0123456789abcdef';
const argsFile = path.join(fixtureDir, 'tunnel-client-args.json');
const envFile = path.join(fixtureDir, 'tunnel-client-env.json');
const duplicateArgsFile = path.join(fixtureDir, 'duplicate-tunnel-client-args.json');
const duplicateEnvFile = path.join(fixtureDir, 'duplicate-tunnel-client-env.json');
const launchCountFile = path.join(fixtureDir, 'tunnel-client-launch-count.txt');
const unhealthyTriggerFile = path.join(fixtureDir, 'tunnel-client-unhealthy.trigger');
const fakeExitTrigger = path.join(fixtureDir, 'cross-stop-fixture.exit');
const fakePidFile = path.join(fixtureDir, 'cross-stop-fixture.pid');

const fakeTunnelClient = await writeNodeExecutable(path.join(fixtureDir, 'fake-tunnel-client.mjs'), [
  '#!/usr/bin/env node',
  "import fs from 'node:fs';",
  "import http from 'node:http';",
  "const args = process.argv.slice(2);",
  "if (args.includes('--version')) { console.log('0.0.11+fake'); process.exit(0); }",
  "if (args[0] !== 'run') { console.error('expected run'); process.exit(2); }",
  "fs.writeFileSync(process.env.CODEXPRO_FAKE_TUNNEL_ARGS, JSON.stringify(args));",
  "fs.writeFileSync(process.env.CODEXPRO_FAKE_TUNNEL_ENV, JSON.stringify({ auth: process.env.CODEXPRO_TUNNEL_MCP_AUTH_HEADER, runtimeKeyPresent: Boolean(process.env.CONTROL_PLANE_API_KEY) }));",
  "const launchCountFile = process.env.CODEXPRO_FAKE_TUNNEL_LAUNCH_COUNT || '';",
  "let launchCount = 1;",
  "if (launchCountFile) { try { launchCount = Number(fs.readFileSync(launchCountFile, 'utf8')) + 1 || 1; } catch {} fs.writeFileSync(launchCountFile, String(launchCount)); }",
  "let logProbe = process.env.CODEXPRO_FAKE_LOG_PROBE === '1';",
  "if (logProbe) process.stdout.write('split-probe eyJmaXh0dXJl.aW5lcnRvbmx5.');",
  "const healthIndex = args.indexOf('--health.url-file');",
  "if (healthIndex < 0 || !args[healthIndex + 1]) process.exit(3);",
  "const healthUrlFile = args[healthIndex + 1];",
  "if (process.env.CODEXPRO_FAKE_TUNNEL_PID_FILE) fs.writeFileSync(process.env.CODEXPRO_FAKE_TUNNEL_PID_FILE, String(process.pid));",
  "const server = http.createServer((req, res) => {",
  "  if (logProbe && req.url === '/readyz') { logProbe = false; console.log('synthetic-split-signature'); console.error('log-probe-complete'); }",
  "  const unhealthy = launchCount === 1 && process.env.CODEXPRO_FAKE_TUNNEL_UNHEALTHY_TRIGGER && fs.existsSync(process.env.CODEXPRO_FAKE_TUNNEL_UNHEALTHY_TRIGGER);",
  "  if (req.url === '/readyz' && unhealthy) { res.writeHead(503, { 'content-type': 'text/plain' }); res.end('not ready'); return; }",
  "  if (req.url === '/metrics') { res.writeHead(200, { 'content-type': 'text/plain' }); res.end(`commands_poll_last_successful_timestamp_seconds ${Date.now() / 1000}\n`); return; }",
  "  res.writeHead(200, { 'content-type': 'text/plain' }); res.end(req.url === '/readyz' ? 'ready' : 'live');",
  "});",
  "server.listen(0, '127.0.0.1', () => { const address = server.address(); fs.writeFileSync(healthUrlFile, `http://127.0.0.1:${address.port}`); });",
  "const healthWatch = setInterval(() => { if (!fs.existsSync(healthUrlFile) || (process.env.CODEXPRO_FAKE_TUNNEL_EXIT_TRIGGER && fs.existsSync(process.env.CODEXPRO_FAKE_TUNNEL_EXIT_TRIGGER))) { clearInterval(healthWatch); server.close(() => process.exit(0)); } }, 100);",
  "process.on('SIGTERM', () => { clearInterval(healthWatch); server.close(() => process.exit(0)); });",
  "const delayedExitMs = Number(process.env.CODEXPRO_FAKE_TUNNEL_DELAYED_EXIT_MS || 0);",
  "if (delayedExitMs > 0) setTimeout(() => process.exit(7), delayedExitMs);",
  ''
]);


const fakeNgrok = await writeNodeExecutable(path.join(fixtureDir, 'fake-ngrok.mjs'), [
  '#!/usr/bin/env node',
  "if (process.argv.includes('version')) { console.log('ngrok version fake'); process.exit(0); }",
  "process.exit(0);",
  ''
]);

run([
  'settings', 'set', '--root', root,
  '--tunnel', 'ngrok',
  '--hostname', fallbackHost,
  '--ngrok-config', 'fallback-ngrok.yml'
], env);

run([
  'settings', 'set', '--root', root,
  '--tunnel', 'openai',
  '--openai-tunnel-id', tunnelId,
  '--tunnel-client', fakeTunnelClient
], { ...env, CONTROL_PLANE_API_KEY: 'runtime-key-must-not-be-saved' });

const profile = await readProfile(root, home);
if (profile.tunnel !== 'openai' || profile.openaiTunnelId !== tunnelId || profile.tunnelClient !== fakeTunnelClient) {
  throw new Error(`OpenAI settings were not persisted correctly: ${JSON.stringify(profile)}`);
}
if (profile.ngrokFallbackHostname !== fallbackHost || !profile.ngrokFallbackConfig?.endsWith('fallback-ngrok.yml')) {
  throw new Error(`ngrok fallback was not preserved during migration: ${JSON.stringify(profile)}`);
}
if (JSON.stringify(profile).includes('runtime-key-must-not-be-saved')) {
  throw new Error('OpenAI runtime API key leaked into the CodexPro profile');
}
if (JSON.stringify(profile).includes(storedRuntimeKey)) throw new Error('persisted OpenAI runtime API key leaked into the CodexPro profile');

const invalid = runFail(['settings', 'set', '--root', root, '--tunnel', 'openai', '--openai-tunnel-id', 'tunnel_BAD'], env);
if (!/tunnel_<32 lowercase hexadecimal/i.test(invalid)) throw new Error(`invalid tunnel id failed unclearly:\n${invalid}`);


const fallbackDoctorPort = await getFreePort();
const fallbackDoctor = run(['doctor', '--root', root, '--tunnel', 'ngrok', '--ngrok', fakeNgrok, '--port', String(fallbackDoctorPort)], env);
if (!fallbackDoctor.includes(fallbackHost)) {
  throw new Error(`ngrok fallback hostname was not reused by doctor:
${fallbackDoctor}`);
}

const leasePath = path.join(home, 'runtime', 'openai-tunnels', `${tunnelId}.json`);
await fs.mkdir(path.dirname(leasePath), { recursive: true });
// Stale ownership is reclaimable only with concrete process-exit evidence.
const exitedChild=spawn(process.execPath,['-e','process.exit(0)'],{stdio:'ignore',windowsHide:true});
const exitedPid=exitedChild.pid;
await new Promise((resolve,reject)=>{exitedChild.once('error',reject);exitedChild.once('close',resolve)});
if(!Number.isInteger(exitedPid))throw new Error('Fixture process identity missing');
const priorRoot=await fs.realpath(duplicateRoot);
const staleOwnerRuntimePath=await runtimeStatusPath(duplicateRoot,home);
const staleRuntime={version:1,root:priorRoot,pid:exitedPid,pidStartKey:'exited-fixture',
  runtimePid:exitedPid,runtimePidStartKey:'exited-fixture',tunnelPid:exitedPid,tunnelPidStartKey:'exited-fixture',
  transportState:'ready',tunnel:'openai',endpoint:tunnelId,localBase:'http://127.0.0.1:1'};
await fs.writeFile(staleOwnerRuntimePath,JSON.stringify(staleRuntime));
const staleLease={version:1,tunnelId,pid:exitedPid,pidStartKey:'exited-fixture',root:priorRoot,
  tunnelPid:exitedPid,tunnelPidStartKey:'exited-fixture',port:'1',createdAt:new Date().toISOString()};
async function rejectLease(bytes,pattern){
  await fs.writeFile(leasePath,bytes);
  const old=new Date(Date.now()-600000);await fs.utimes(leasePath,old,old);
  const probePort=await getFreePort();
  const probe=spawn(process.execPath,['scripts/codexpro.mjs','start','--root',root,'--tunnel','openai',
    '--openai-tunnel-id',tunnelId,'--tunnel-client',fakeTunnelClient,'--port',String(probePort),
    '--token',token,'--no-copy-url','--auto-update','off'],{
    cwd:path.resolve('.'),env:{...env,CONTROL_PLANE_API_KEY:'',OPENAI_API_KEY:'',
      CODEXPRO_FAKE_TUNNEL_ARGS:duplicateArgsFile,CODEXPRO_FAKE_TUNNEL_ENV:duplicateEnvFile},
    stdio:['pipe','pipe','pipe'],windowsHide:true});
  let output='';probe.stdout.on('data',d=>output+=d);probe.stderr.on('data',d=>output+=d);
  probe.stdin.on('error',()=>{});
  const closed=new Promise(resolve=>probe.once('close',resolve));
  // If a regression permits startup, the fixture still quits normally.
  probe.stdin.end('q\n');
  const code=await closed;
  if(code===0||!pattern.test(output))throw new Error('Unverified lease accepted: '+output);
  if(await fs.readFile(leasePath,'utf8')!==bytes)throw new Error('Unverified lease evidence was changed');
}
await rejectLease('{malformed',/settings file is malformed/i);
await rejectLease(JSON.stringify({...staleLease,tunnelPid:process.pid,tunnelPidStartKey:undefined}),/ownership is unverified|already active/i);
// A lease with no recorded tunnel client is reconcilable after the owner identity checks.
async function acceptLease(bytes,label){
  await fs.writeFile(leasePath,bytes);
  const old=new Date(Date.now()-600000);await fs.utimes(leasePath,old,old);
  const probePort=await getFreePort();
  const probe=spawn(process.execPath,['scripts/codexpro.mjs','start','--root',root,'--tunnel','openai',
    '--openai-tunnel-id',tunnelId,'--tunnel-client',fakeTunnelClient,'--port',String(probePort),
    '--token',token,'--no-copy-url','--auto-update','off'],{
    cwd:path.resolve('.'),env:{...env,CONTROL_PLANE_API_KEY:'',OPENAI_API_KEY:'',
      CODEXPRO_FAKE_TUNNEL_ARGS:duplicateArgsFile,CODEXPRO_FAKE_TUNNEL_ENV:duplicateEnvFile},
    stdio:['pipe','pipe','pipe'],windowsHide:true});
  let output='';probe.stdout.on('data',d=>output+=d);probe.stderr.on('data',d=>output+=d);
  probe.stdin.on('error',()=>{});
  const closed=new Promise(resolve=>probe.once('close',resolve));
  const ready=waitForJson(await runtimeStatusPath(root,home),data=>data.tunnel==='openai'&&data.endpoint===tunnelId,label);
  try {
    return await Promise.race([ready,closed.then(()=>Promise.reject(new Error(`${label} takeover exited early: ${output}`)))]);
  } finally { await settleFixtureLauncher(probe); }
}
await acceptLease(JSON.stringify({...staleLease,tunnelPid:null,tunnelPidStartKey:null}),'null-child lease takeover');
await fs.writeFile(leasePath,JSON.stringify(staleLease));
const port = await getFreePort();
const runtimePath = await runtimeStatusPath(root, home);
const child = spawn(process.execPath, [
  'scripts/codexpro.mjs', 'start',
  '--root', root,
  '--tunnel', 'openai',
  '--openai-tunnel-id', tunnelId,
  '--tunnel-client', fakeTunnelClient,
  '--port', String(port),
  '--token', token,
  '--no-copy-url'
], {
  cwd: path.resolve('.'),
  env: {
    ...env,
    CONTROL_PLANE_API_KEY: '',
    OPENAI_API_KEY: '',
    CODEXPRO_FAKE_TUNNEL_ARGS: argsFile,
    CODEXPRO_FAKE_TUNNEL_ENV: envFile,
    CODEXPRO_FAKE_LOG_PROBE: '1',
    CODEXPRO_LOG_REQUESTS: '1',
    CODEXPRO_FAKE_TUNNEL_LAUNCH_COUNT: launchCountFile,
    CODEXPRO_FAKE_TUNNEL_UNHEALTHY_TRIGGER: unhealthyTriggerFile,
    CODEXPRO_OPENAI_TUNNEL_HEARTBEAT_MS: '100',
    NO_COLOR: '1'
  },
  stdio: ['pipe', 'pipe', 'pipe']
});
let output = '';
child.stdout.on('data', (chunk) => { output += chunk; });
child.stderr.on('data', (chunk) => { output += chunk; });

try {
  const runtime = await waitForJson(
    runtimePath,
    (data) => data.tunnel === 'openai' && data.endpoint === tunnelId,
    'OpenAI runtime status'
  );
  if (!Number.isInteger(runtime.runtimePid)) throw new Error(`runtime child pid missing: ${JSON.stringify(runtime)}`);

  const liveLease = JSON.parse(await fs.readFile(leasePath, 'utf8'));
  const [leaseRoot, expectedLeaseRoot] = await Promise.all([fs.realpath(liveLease.root), fs.realpath(root)]);
  const leaseRootMatches = process.platform === 'win32'
    ? leaseRoot.toLowerCase() === expectedLeaseRoot.toLowerCase()
    : leaseRoot === expectedLeaseRoot;
  if (liveLease.pid !== child.pid || liveLease.pidStartKey !== runtime.pidStartKey || liveLease.tunnelId !== tunnelId || !leaseRootMatches) {
    throw new Error(`OpenAI tunnel lease did not replace stale ownership correctly: expected pid=${child.pid} start=${runtime.pidStartKey} root=${expectedLeaseRoot}; actual=${JSON.stringify(liveLease)}`);
  }

  const tunnelArgs = JSON.parse(await waitForFile(argsFile, 'fake tunnel-client args'));
  const tunnelEnv = JSON.parse(await waitForFile(envFile, 'fake tunnel-client env'));
  const joinedArgs = tunnelArgs.join(' ');
  for (const expected of [
    'run', '--control-plane.tunnel-id', tunnelId,
    '--control-plane.api-key', `file:${storedRuntimeKeyPath}`,
    '--mcp.server-url', `channel=main,url=http://127.0.0.1:${port}/mcp`,
    '--mcp.extra-headers', 'Authorization: env:CODEXPRO_TUNNEL_MCP_AUTH_HEADER',
    '--mcp.discovery-extra-headers', 'Authorization: env:CODEXPRO_TUNNEL_MCP_AUTH_HEADER',
    '--mcp.connection-max-ttl', '65m',
    '--health.listen-addr', '127.0.0.1:0', '--health.url-file'
  ]) {
    if (!joinedArgs.includes(expected)) throw new Error(`tunnel-client argv missing ${expected}: ${JSON.stringify(tunnelArgs)}`);
  }
  if (joinedArgs.includes(token)) throw new Error(`raw CodexPro token leaked into tunnel-client argv: ${joinedArgs}`);
  // PI-2 credential separation: the tunnel presents its own per-run 256-bit
  // token, distinct from the saved CODEXPRO_HTTP_TOKEN. The server accepts it
  // as the tunnel-scoped credential class — proven by the authenticated MCP
  // calls below succeeding through the fake tunnel-client.
  if (typeof tunnelEnv.auth !== 'string' || !/^Bearer [0-9a-f]{64}$/.test(tunnelEnv.auth) ||
      tunnelEnv.auth === `Bearer ${token}` || tunnelEnv.runtimeKeyPresent !== false) {
    throw new Error(`tunnel-client environment contract mismatch: ${JSON.stringify(tunnelEnv)}`);
  }

  const originalRuntimePid = runtime.runtimePid;
  await fs.writeFile(unhealthyTriggerFile, 'unhealthy');
  const recoveryDeadline = Date.now() + 8000;
  let launchCount = 1;
  let recoveredRuntime = null;
  while (Date.now() < recoveryDeadline) {
    try { launchCount = Number(await fs.readFile(launchCountFile, 'utf8')) || 1; } catch {}
    if (launchCount >= 2) {
      try {
        const candidate = JSON.parse(await fs.readFile(runtimePath, 'utf8'));
        if (candidate.transportState === 'ready') {
          recoveredRuntime = candidate;
          break;
        }
      } catch {}
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  if (launchCount < 2) throw new Error('OpenAI tunnel supervisor did not restart a persistently unhealthy tunnel child');
  if (!recoveredRuntime) throw new Error('OpenAI tunnel supervisor did not restore ready transport state after recovery');
  if (child.exitCode !== null) throw new Error('OpenAI tunnel recovery exited the CodexPro launcher');
  if (recoveredRuntime.runtimePid !== originalRuntimePid) throw new Error('OpenAI tunnel recovery restarted the local MCP server instead of only the tunnel child');
  if (recoveredRuntime.runtimeGenerationId !== runtime.runtimeGenerationId) throw new Error('OpenAI tunnel recovery changed the CodexPro runtime generation');
  const duplicatePort = await getFreePort();
  // Earlier startup probes share the general duplicate witness files. Use
  // fresh names for this specific rejected launch to avoid stale evidence.
  const rejectedArgsFile = path.join(fixtureDir, 'rejected-duplicate-client-args.json');
  const rejectedEnvFile = path.join(fixtureDir, 'rejected-duplicate-client-env.json');
  const duplicate = spawn(process.execPath, [
    'scripts/codexpro.mjs', 'start', '--root', duplicateRoot, '--no-profile', '--headless',
    '--tunnel', 'openai', '--openai-tunnel-id', tunnelId, '--tunnel-client', fakeTunnelClient,
    '--port', String(duplicatePort), '--token', token, '--no-copy-url'
  ], {
    cwd: path.resolve('.'),
    env: { ...env, CODEXPRO_FAKE_TUNNEL_ARGS: rejectedArgsFile, CODEXPRO_FAKE_TUNNEL_ENV: rejectedEnvFile, NO_COLOR: '1' },
    stdio: ['pipe', 'pipe', 'pipe']
  });
  let duplicateOutput = '';
  duplicate.stdout.on('data', (chunk) => { duplicateOutput += chunk; });
  duplicate.stderr.on('data', (chunk) => { duplicateOutput += chunk; });
  // Windows performs multiple bounded process-start identity probes before
  // refusing a duplicate lease. A 2.5 s observation window is not evidence
  // that a duplicate actually started. Keep the wait bounded and check the
  // persistent fake-client launch witness and the original lease as well.
  let duplicateTimer;
  let duplicateExit;
  try {
    duplicateExit = await Promise.race([
      new Promise((resolve) => duplicate.once('close', (code, signal) => resolve({ code, signal }))),
      new Promise((resolve) => { duplicateTimer = setTimeout(() => resolve(null), 15000); })
    ]);
  } finally {
    clearTimeout(duplicateTimer);
    if (duplicate.exitCode === null && duplicate.signalCode === null) await settleFixtureLauncher(duplicate);
  }
  if (!duplicateExit) throw new Error('duplicate OpenAI tunnel refusal did not finish within the bounded observation window');
  if (duplicateExit.code === 0 || !/tunnel.*already active|already.*tunnel|tunnel.*in use/i.test(duplicateOutput)) {
    throw new Error(`duplicate OpenAI tunnel launch did not fail clearly: ${duplicateOutput}`);
  }
  for (const witness of [rejectedArgsFile, rejectedEnvFile]) {
    try {
      await fs.access(witness);
      throw new Error('duplicate OpenAI tunnel client actually started');
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
    }
  }
  const leaseAfterDuplicate = JSON.parse(await fs.readFile(leasePath, 'utf8'));
  if (leaseAfterDuplicate.leaseId !== liveLease.leaseId || leaseAfterDuplicate.pid !== child.pid ||
      leaseAfterDuplicate.pidStartKey !== liveLease.pidStartKey || leaseAfterDuplicate.runtimeGenerationId !== runtime.runtimeGenerationId) {
    throw new Error('duplicate launch changed the original tunnel lease ownership');
  }
  if (child.exitCode !== null) throw new Error('duplicate tunnel attempt disrupted the original runtime');

  const alternateTunnelId = 'tunnel_fedcba9876543210fedcba9876543210';
  const alternatePort = await getFreePort();
  const alternate = spawn(process.execPath, ['scripts/codexpro.mjs', 'start', '--root', duplicateRoot, '--no-profile', '--tunnel', 'openai', '--openai-tunnel-id', alternateTunnelId, '--tunnel-client', fakeTunnelClient, '--port', String(alternatePort), '--token', token, '--no-copy-url'], { cwd: path.resolve('.'), env: { ...env, CODEXPRO_FAKE_TUNNEL_ARGS: duplicateArgsFile, CODEXPRO_FAKE_TUNNEL_ENV: duplicateEnvFile, NO_COLOR: '1' }, stdio: ['pipe', 'pipe', 'pipe'] });
  try {
    await waitForJson(await runtimeStatusPath(duplicateRoot, home), (data) => data.tunnel === 'openai' && data.endpoint === alternateTunnelId, 'distinct OpenAI tunnel runtime');
    if (child.exitCode !== null) throw new Error('distinct tunnel runtime disrupted the original runtime');
  } finally {
    await settleFixtureLauncher(alternate);
  }

  await new Promise((resolve) => setTimeout(resolve, 100));
  for (const expected of ['OpenAI Secure MCP Tunnel', 'Connection: Tunnel', tunnelId, 'ready']) {
    if (!output.toLowerCase().includes(expected.toLowerCase())) {
      throw new Error(`OpenAI ready output missing ${expected}\n${output}`);
    }
  }
  // The launcher warms the /mcp admission path (a sessionless initialize)
  // before spawning the tunnel client, so the client's fixed-deadline probe
  // never meets a cold server. Verbose mode surfaces the trace; assert both
  // existence and ordering against the tunnel startup now that the launcher
  // has fully settled and every line it printed is captured.
  const warmUpAt = output.indexOf('MCP warm-up initialize accepted');
  const tunnelStartAt = output.indexOf('Starting OpenAI Secure MCP Tunnel');
  if (warmUpAt < 0) throw new Error(`launcher MCP warm-up trace missing: ${output.slice(0, 2000)}`);
  if (tunnelStartAt < 0 || warmUpAt > tunnelStartAt) throw new Error(`launcher MCP warm-up must precede the tunnel-client spawn: ${output.slice(0, 2000)}`);
  if (!output.includes('log-probe-complete') || !output.includes('split-probe [REDACTED_SECRET]') ||
      output.includes('synthetic-split-signature') || output.includes('eyJmaXh0dXJl')) {
    throw new Error('split synthetic credential was not safely redacted in launcher output');
  }
  if (output.includes(storedRuntimeKey) || output.includes(token)) {
    throw new Error(`launcher output leaked a secret\n${output}`);
  }
} finally {
  await settleFixtureLauncher(child);
}

try {
  await fs.access(leasePath);
  throw new Error('OpenAI tunnel lease remained after the owning launcher exited');
} catch (error) {
  if (error?.code !== 'ENOENT') throw error;
}

const reusePort = await getFreePort();
const reuseRuntimePath = await runtimeStatusPath(duplicateRoot, home);
const reuse = spawn(process.execPath, [
  'scripts/codexpro.mjs', 'start', '--root', duplicateRoot, '--no-profile',
  '--tunnel', 'openai', '--openai-tunnel-id', tunnelId, '--tunnel-client', fakeTunnelClient,
  '--port', String(reusePort), '--token', token, '--no-copy-url'
], {
  cwd: path.resolve('.'),
  env: { ...env, CODEXPRO_FAKE_TUNNEL_ARGS: duplicateArgsFile, CODEXPRO_FAKE_TUNNEL_ENV: duplicateEnvFile, NO_COLOR: '1' },
  stdio: ['pipe', 'pipe', 'pipe']
});
try {
  await waitForJson(reuseRuntimePath, (data) => data.tunnel === 'openai' && data.endpoint === tunnelId, 'reused OpenAI tunnel runtime');
} finally {
  await settleFixtureLauncher(reuse);
}

// A cross-process stop verifies recorded identity, settles the recorded tunnel
// client, and reconciles the runtime record even though the health scratch can
// only be retained for review, not deleted, by this process.
function processStartKey(pid) {
  if (!Number.isInteger(Number(pid)) || Number(pid) <= 0) return null;
  const probe = process.platform === 'win32'
    ? spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', `$p=Get-Process -Id ${pid} -ErrorAction Stop; $p.StartTime.ToUniversalTime().Ticks`], { encoding: 'utf8', timeout: 5000, windowsHide: true })
    : spawnSync('ps', ['-o', 'lstart=', '-p', String(pid)], { encoding: 'utf8', timeout: 5000 });
  const value = String(probe.stdout || '').trim();
  return probe.status === 0 && value ? `${process.platform}:${value}` : null;
}
const stillAlive = (pid) => { try { process.kill(pid, 0); return true; } catch (error) { return error.code === 'EPERM'; } };
const stopPort = await getFreePort();
const stopRuntimePath = await runtimeStatusPath(duplicateRoot, home);
const stoppable = spawn(process.execPath, [
  'scripts/codexpro.mjs', 'start', '--root', duplicateRoot, '--no-profile',
  '--tunnel', 'openai', '--openai-tunnel-id', tunnelId, '--tunnel-client', fakeTunnelClient,
  '--port', String(stopPort), '--token', token, '--no-copy-url'
], {
  cwd: path.resolve('.'),
  env: { ...env, CODEXPRO_FAKE_TUNNEL_ARGS: duplicateArgsFile, CODEXPRO_FAKE_TUNNEL_ENV: duplicateEnvFile, CODEXPRO_FAKE_TUNNEL_PID_FILE: fakePidFile, CODEXPRO_FAKE_TUNNEL_EXIT_TRIGGER: fakeExitTrigger, NO_COLOR: '1' },
  stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true
});
let stopTunnelPid;
let stopTunnelKey;
try {
  const stopRuntime = await waitForJson(stopRuntimePath, (data) => data.tunnel === 'openai' && data.endpoint === tunnelId, 'stoppable OpenAI runtime');
  stopTunnelPid = stopRuntime.tunnelPid;
  if (!Number.isInteger(stopTunnelPid)) throw new Error(`stoppable runtime tunnel pid missing: ${JSON.stringify(stopRuntime)}`);
  stopTunnelKey = processStartKey(stopTunnelPid);
  const healthRelative = path.relative(fixtureDir, String(stopRuntime.openAiHealthRoot || ''));
  if (!healthRelative || path.isAbsolute(healthRelative) || healthRelative === '..' || healthRelative.startsWith('..' + path.sep)) {
    throw new Error('Launcher health scratch is outside its owned fixture');
  }
  // Keep the parent event loop free to reap its owned launcher on POSIX.
  const stopResult = await new Promise(resolve => execFile(process.execPath, ['scripts/codexpro.mjs', 'stop', '--root', duplicateRoot], {
    cwd: path.resolve('.'), env: { ...env, CONTROL_PLANE_API_KEY: '', OPENAI_API_KEY: '' }, encoding: 'utf8', timeout: 60000, windowsHide: true
  }, (error, stdout, stderr) => resolve({ status: error ? (error.code ?? 1) : 0, stdout, stderr: stderr || error?.message })));
  if (stopResult.status !== 0) throw new Error(`cross-process OpenAI stop failed: ${stopResult.stderr || stopResult.stdout}`);
  await fs.access(stopRuntimePath).then(() => { throw new Error('cross-process stop retained the runtime record'); }, (error) => { if (error.code !== 'ENOENT') throw error; });
  await fs.access(leasePath).then(() => { throw new Error('cross-process stop retained the tunnel lease'); }, (error) => { if (error.code !== 'ENOENT') throw error; });
  let tunnelGone = false;
  const tunnelDeadline = Date.now() + 8000;
  while (Date.now() < tunnelDeadline) {
    tunnelGone = !stillAlive(stopTunnelPid);
    if (tunnelGone) break;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  if (!tunnelGone) throw new Error('cross-process stop left the recorded tunnel client alive');
} finally {
  // Cross-process stop may already have closed the pipe. Never send a second quit request.
  await settleFixtureLauncher(stoppable, false);
  if (Number.isInteger(stopTunnelPid) && stopTunnelKey && processStartKey(stopTunnelPid) === stopTunnelKey && stillAlive(stopTunnelPid)) {
    if (process.platform === 'win32') spawnSync('taskkill.exe', ['/PID', String(stopTunnelPid), '/T', '/F'], { stdio: 'ignore', windowsHide: true, timeout: 5000 });
    else { try { process.kill(-stopTunnelPid, 'SIGKILL'); } catch {} try { process.kill(stopTunnelPid, 'SIGKILL'); } catch {} }
  }
  // A Windows .cmd fixture can leave its synthetic Node child waiting for the
  // health file even after the recorded wrapper exits. Release that test-only
  // child via its own marker and observe actual exit before fixture cleanup.
  await fs.writeFile(fakeExitTrigger, 'exit');
  const fakePid = Number(await fs.readFile(fakePidFile, 'utf8').catch(error => {
    if (error.code === 'ENOENT') return '';
    throw error;
  }));
  if (Number.isInteger(fakePid) && fakePid > 0) {
    const deadline = Date.now() + 5000;
    while (stillAlive(fakePid) && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 100));
    if (stillAlive(fakePid)) throw new Error('Synthetic tunnel fixture child did not exit');
  }
}

// A readiness-class tunnel failure — the fake client reports /readyz 503 with
// a body for the whole window — must surface the readyz body prefix and the
// truthful readiness guidance, and must NOT mislabel itself as a one-time
// Platform configuration problem.
await fs.writeFile(unhealthyTriggerFile, 'unhealthy');
{
  const readinessPort = await getFreePort();
  const readinessCount = path.join(fixtureDir, 'readiness-launch-count');
  const probe = spawn(process.execPath, ['scripts/codexpro.mjs', 'start', '--root', root, '--tunnel', 'openai',
    '--openai-tunnel-id', tunnelId, '--tunnel-client', fakeTunnelClient, '--port', String(readinessPort),
    '--token', token, '--no-copy-url', '--auto-update', 'off'], {
    cwd: path.resolve('.'), env: { ...env, CONTROL_PLANE_API_KEY: '', OPENAI_API_KEY: '',
      CODEXPRO_FAKE_TUNNEL_ARGS: argsFile, CODEXPRO_FAKE_TUNNEL_ENV: envFile,
      CODEXPRO_FAKE_TUNNEL_LAUNCH_COUNT: readinessCount,
      CODEXPRO_FAKE_TUNNEL_UNHEALTHY_TRIGGER: unhealthyTriggerFile, NO_COLOR: '1' },
    stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true
  });
  let output = ''; probe.stdout.on('data', d => output += d); probe.stderr.on('data', d => output += d);
  probe.stdin.on('error', () => {});
  try {
    const code = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`readiness-class launcher did not exit within 90s; output tail: ${output.slice(-1200)}`)), 90000);
      probe.once('close', c => { clearTimeout(timer); resolve(c); });
    });
    await fs.rm(unhealthyTriggerFile, { force: true });
    await fs.rm(readinessCount, { force: true });
    if (output.includes('OpenAI tunnel-client ready')) throw new Error(`readiness-class scenario observed a ready tunnel: ${output.slice(-2000)}`);
    if (code !== 1) throw new Error(`readiness-class start did not fail (exit ${code}): ${output.slice(-2000)}`);
    if (!output.includes('/readyz returned HTTP 503: not ready')) throw new Error(`readyz body prefix missing from the readiness failure: ${output.slice(-2000)}`);
    if (!output.includes('dependency probes failed')) throw new Error(`readiness guidance missing: ${output.slice(-2000)}`);
    if (output.includes('one-time Platform setup')) throw new Error(`readiness failure mislabeled as a configuration problem: ${output.slice(-2000)}`);
  } finally {
    // Failure-path settle mirroring the suite's other launcher scenarios: a
    // graceful quit first, then a hard kill for a launcher wedged past both.
    // Swallowed so neither can mask the original rejection; on the normal
    // path the launcher already exited and both steps no-op.
    try { await settleFixtureLauncher(probe); } catch {}
    try { if (probe.exitCode === null && probe.signalCode === null) probe.kill('SIGKILL'); } catch {}
  }
}

// A client that exits before ready (after its identity is captured, while
// /readyz still reports 503) is a binary/binding problem, not a readiness
// probe failure — it keeps the configuration guidance, pinning the branch
// selection between the two hints. The readiness scenario above removed the
// unhealthy trigger at its close, so this scenario rewrites it: without it
// the client would report ready, the post-ready supervisor would keep
// restarting the perpetually-exiting client forever, and the launcher would
// never exit.
{
  await fs.writeFile(unhealthyTriggerFile, 'unhealthy');
  const exitedCount = path.join(fixtureDir, 'exited-launch-count');
  const exitedPort = await getFreePort();
  const probe = spawn(process.execPath, ['scripts/codexpro.mjs', 'start', '--root', root, '--tunnel', 'openai',
    '--openai-tunnel-id', tunnelId, '--tunnel-client', fakeTunnelClient, '--port', String(exitedPort),
    '--token', token, '--no-copy-url', '--auto-update', 'off'], {
    cwd: path.resolve('.'), env: { ...env, CONTROL_PLANE_API_KEY: '', OPENAI_API_KEY: '',
      CODEXPRO_FAKE_TUNNEL_ARGS: argsFile, CODEXPRO_FAKE_TUNNEL_ENV: envFile,
      CODEXPRO_FAKE_TUNNEL_LAUNCH_COUNT: exitedCount,
      CODEXPRO_FAKE_TUNNEL_UNHEALTHY_TRIGGER: unhealthyTriggerFile,
      CODEXPRO_FAKE_TUNNEL_DELAYED_EXIT_MS: '4000', NO_COLOR: '1' },
    stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true
  });
  let output = ''; probe.stdout.on('data', d => output += d); probe.stderr.on('data', d => output += d);
  probe.stdin.on('error', () => {});
  try {
    const code = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`exited-client launcher did not exit within 90s; output tail: ${output.slice(-1200)}`)), 90000);
      probe.once('close', c => { clearTimeout(timer); resolve(c); });
    });
    await fs.rm(unhealthyTriggerFile, { force: true });
    await fs.rm(exitedCount, { force: true });
    if (output.includes('OpenAI tunnel-client ready')) throw new Error(`exited-client scenario observed a ready tunnel: ${output.slice(-2000)}`);
    if (code !== 1) throw new Error(`exited-client start did not fail (exit ${code}): ${output.slice(-2000)}`);
    if (!output.includes('OpenAI tunnel-client exited before it became ready')) throw new Error(`client-exit evidence missing: ${output.slice(-2000)}`);
    if (!output.includes('one-time Platform setup')) throw new Error(`configuration guidance missing for a client that exited before ready: ${output.slice(-2000)}`);
    if (output.includes('dependency probes failed')) throw new Error(`early client exit mislabeled as readiness-class: ${output.slice(-2000)}`);
  } finally {
    // Failure-path settle mirroring the suite's other launcher scenarios: a
    // graceful quit first, then a hard kill for a launcher wedged past both.
    // Swallowed so neither can mask the original rejection; on the normal
    // path the launcher already exited and both steps no-op.
    try { await settleFixtureLauncher(probe); } catch {}
    try { if (probe.exitCode === null && probe.signalCode === null) probe.kill('SIGKILL'); } catch {}
  }
}

// A runtime that dies after the local health wait — during the warm-up or the
// tunnel bring-up window — must fail promptly with the truthful loss evidence,
// not stall the tunnel readiness window and mislabel a dead server as a
// "retrying usually succeeds" probe failure.
{
  await fs.writeFile(unhealthyTriggerFile, 'unhealthy');
  const lossPort = await getFreePort();
  const probe = spawn(process.execPath, ['scripts/codexpro.mjs', 'start', '--root', root, '--tunnel', 'openai',
    '--openai-tunnel-id', tunnelId, '--tunnel-client', fakeTunnelClient, '--port', String(lossPort),
    '--token', token, '--no-copy-url', '--auto-update', 'off'], {
    cwd: path.resolve('.'), env: { ...env, CONTROL_PLANE_API_KEY: '', OPENAI_API_KEY: '',
      CODEXPRO_FAKE_TUNNEL_ARGS: argsFile, CODEXPRO_FAKE_TUNNEL_ENV: envFile,
      CODEXPRO_FAKE_TUNNEL_UNHEALTHY_TRIGGER: unhealthyTriggerFile, CODEXPRO_LOG_REQUESTS: '1', NO_COLOR: '1' },
    stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true
  });
  let output = ''; probe.stdout.on('data', d => output += d); probe.stderr.on('data', d => output += d);
  probe.stdin.on('error', () => {});
  let killedServerPid = null;
  try {
    const lossRecordPath = await runtimeStatusPath(root, home);
    // Attach the close wait before polling: a launcher that exits early must
    // resolve this, never strand the scenario behind a listener attached too
    // late.
    const closed = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`runtime-loss launcher did not exit within 60s; output tail: ${output.slice(-1200)}`)), 60000);
      probe.once('close', c => { clearTimeout(timer); resolve(c); });
    });
    // Kill the local runtime once this launcher reports the local MCP ready:
    // everything after that point (warm-up, tunnel spawn, readiness wait) is
    // the post-health window the spawn-tick supervisor must cover. The record
    // predicate pins this exact launcher, so a stale record can never steer
    // the kill.
    const killDeadline = Date.now() + 30000;
    while (Date.now() < killDeadline) {
      if (output.includes('Local MCP ready at') && killedServerPid === null) {
        try {
          const record = JSON.parse(await fs.readFile(lossRecordPath, 'utf8'));
          if (record.pid === probe.pid && Number.isInteger(record.runtimePid)) {
            killedServerPid = record.runtimePid;
            if (process.platform === 'win32') {
              const kill = spawnSync('taskkill.exe', ['/PID', String(killedServerPid), '/T', '/F'], { encoding: 'utf8', windowsHide: true, timeout: 5000 });
              if (kill.status !== 0) output += `\n[scenario] taskkill ${killedServerPid} failed: ${(kill.stderr || '').trim()}`;
            } else { try { process.kill(-killedServerPid, 'SIGKILL'); } catch {} try { process.kill(killedServerPid, 'SIGKILL'); } catch {} }
          }
        } catch {}
      }
      if (probe.exitCode !== null) break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    const code = await closed;
    await fs.rm(unhealthyTriggerFile, { force: true });
    if (killedServerPid === null) throw new Error(`runtime-loss scenario never killed the fixture server: ${output.slice(-2000)}`);
    if (output.includes('OpenAI tunnel-client ready')) throw new Error(`runtime-loss scenario observed a ready tunnel: ${output.slice(-2000)}`);
    if (code !== 1) throw new Error(`runtime-loss start did not fail (exit ${code}): ${output.slice(-2000)}`);
    if (!output.includes('exited unexpectedly')) throw new Error(`loss evidence missing from the runtime-loss failure: ${output.slice(-2000)}`);
    if (output.includes('dependency probes failed')) throw new Error(`dead runtime mislabeled as readiness-class: ${output.slice(-2000)}`);
  } finally {
    // Failure-path settle mirroring the suite's other launcher scenarios: a
    // graceful quit first, then a hard kill for a launcher wedged past both.
    // Swallowed so neither can mask the original rejection; on the normal
    // path the launcher already exited and both steps no-op.
    try { await settleFixtureLauncher(probe); } catch {}
    try { if (probe.exitCode === null && probe.signalCode === null) probe.kill('SIGKILL'); } catch {}
    await fs.rm(unhealthyTriggerFile, { force: true });
  }
}

// A runtime that dies while the launcher is HOLDING a healthy interactive
// runtime must still be supervised: the hold path adopts the spawn-tick loss
// promise, so the launcher exits non-zero with the truthful loss error
// instead of holding (and tunnel-restarting) against a dead server forever.
{
  const holdPort = await getFreePort();
  const probe = spawn(process.execPath, ['scripts/codexpro.mjs', 'start', '--root', root, '--tunnel', 'openai',
    '--openai-tunnel-id', tunnelId, '--tunnel-client', fakeTunnelClient, '--port', String(holdPort),
    '--token', token, '--no-copy-url', '--auto-update', 'off'], {
    cwd: path.resolve('.'), env: { ...env, CONTROL_PLANE_API_KEY: '', OPENAI_API_KEY: '',
      CODEXPRO_FAKE_TUNNEL_ARGS: argsFile, CODEXPRO_FAKE_TUNNEL_ENV: envFile, NO_COLOR: '1' },
    stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true
  });
  let output = ''; probe.stdout.on('data', d => output += d); probe.stderr.on('data', d => output += d);
  probe.stdin.on('error', () => {});
  let killedServerPid = null;
  try {
    const holdRecordPath = await runtimeStatusPath(root, home);
    // Wait until the tunnel is ready (the launcher is inside holdRuntime),
    // then kill the recorded server and require a prompt, truthful exit.
    const readyDeadline = Date.now() + 30000;
    while (Date.now() < readyDeadline && !output.includes('OpenAI tunnel-client ready')) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    if (!output.includes('OpenAI tunnel-client ready')) throw new Error(`hold scenario never reached a ready tunnel: ${output.slice(-2000)}`);
    const killDeadline = Date.now() + 10000;
    while (Date.now() < killDeadline && killedServerPid === null) {
      try {
        const record = JSON.parse(await fs.readFile(holdRecordPath, 'utf8'));
        if (record.pid === probe.pid && Number.isInteger(record.runtimePid)) {
          killedServerPid = record.runtimePid;
          if (process.platform === 'win32') spawnSync('taskkill.exe', ['/PID', String(killedServerPid), '/T', '/F'], { stdio: 'ignore', windowsHide: true, timeout: 5000 });
          else { try { process.kill(-killedServerPid, 'SIGKILL'); } catch {} try { process.kill(killedServerPid, 'SIGKILL'); } catch {} }
        }
      } catch {}
      if (killedServerPid === null) await new Promise((resolve) => setTimeout(resolve, 50));
    }
    // Arm the exit bound only once the kill landed: bring-up time must not
    // consume the post-loss budget, and an early throw must not leave a
    // pending un-awaited timer rejection behind.
    const code = probe.exitCode !== null ? probe.exitCode : await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`held launcher did not exit within 30s of the runtime loss; output tail: ${output.slice(-1200)}`)), 30000);
      probe.once('close', c => { clearTimeout(timer); resolve(c); });
    });
    if (killedServerPid === null) throw new Error(`hold scenario never killed the fixture server: ${output.slice(-2000)}`);
    if (code !== 1) throw new Error(`held launcher did not fail after the runtime loss (exit ${code}): ${output.slice(-2000)}`);
    if (!output.includes('exited unexpectedly')) throw new Error(`loss evidence missing from the hold-window failure: ${output.slice(-2000)}`);
    if (output.includes('tunnel recovery failed')) throw new Error(`hold supervisor looped tunnel restarts against a dead runtime: ${output.slice(-2000)}`);
  } finally {
    try { await settleFixtureLauncher(probe); } catch {}
    try { if (probe.exitCode === null && probe.signalCode === null) probe.kill('SIGKILL'); } catch {}
    await fs.rm(unhealthyTriggerFile, { force: true });
  }
}

const fallbackProfile = await readProfile(root, home);
if (fallbackProfile.ngrokFallbackHostname !== fallbackHost) {
  throw new Error(`ngrok fallback metadata disappeared: ${JSON.stringify(fallbackProfile)}`);
}

console.log('âœ“ OpenAI Secure MCP Tunnel smoke test passed');
