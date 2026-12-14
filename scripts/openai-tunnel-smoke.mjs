import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, lstatSync, realpathSync, rmSync } from 'node:fs';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { runOpenAiKeyCommand } from './openai-key-store.mjs';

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

const ownedTempRoots = [];
async function trackedMkdtemp(prefix) {
  const root = await fs.mkdtemp(prefix);
  ownedTempRoots.push(root);
  return root;
}
const equalPath = (a, b) => process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
// Deferred helpers delete only a directory that still carries the dev/ino/
// birthtimeNs identity recorded at defer time and still resolves to the exact
// original path; anything else is retained and reported, never deleted.
const DEFERRED_REMOVAL_HELPER = [
  "const fs=require('node:fs');const path=require('node:path');",
  "const root=process.argv[1];const dev=BigInt(process.argv[2]);const ino=BigInt(process.argv[3]);const birth=BigInt(process.argv[4]);const log=process.argv[5];",
  "const eq=(a,b)=>process.platform==='win32'?a.toLowerCase()===b.toLowerCase():a===b;",
  "const note=(line)=>{try{fs.appendFileSync(log,line+' '+new Date().toISOString()+'\\n');}catch{}};",
  "setTimeout(()=>{",
  "let stat;try{stat=fs.lstatSync(root,{bigint:true});}catch(e){",
  "if(e&&e.code==='ENOENT'){note(path.basename(root)+' already-absent');process.exit(0);}",
  "note(path.basename(root)+' RETAINED identity-changed '+String(e));process.exit(0);}",
  "let canonical=false;try{canonical=eq(fs.realpathSync.native(root),root);}catch{canonical=false;}",
  "if(!stat.isDirectory()||stat.isSymbolicLink()||stat.ino===0n||stat.dev!==dev||stat.ino!==ino||stat.birthtimeNs!==birth||!canonical){",
  "note(path.basename(root)+' RETAINED identity-changed');process.exit(0);}",
  "note(path.basename(root)+' removing');",
  "try{fs.rmSync(root,{recursive:true,force:true,maxRetries:40,retryDelay:250});note(path.basename(root)+' removed');}",
  "catch(e){note(path.basename(root)+' FAILED '+String(e));}",
  "process.exit(0);},750);",
  "setTimeout(()=>process.exit(0),30000);"
].join(' ');
function cleanupOwnedTempRoots() {
  const removalsLogPath = path.join(os.tmpdir(), 'codexpro-openai-removals.log');
  const appendRemovalsLog = (line) => { try { appendFileSync(removalsLogPath, line + '\n'); } catch {} };
  for (const root of [...ownedTempRoots].reverse()) {
    try {
      // Windows releases a just-exited child's directory handle asynchronously;
      // give that release a bounded, patient window instead of failing a green run.
      rmSync(root, { recursive: true, force: true, maxRetries: 40, retryDelay: 250 });
    } catch (error) {
      console.error(`OpenAI smoke fixture cleanup failed for ${root}: ${error instanceof Error ? error.message : String(error)}`);
      // The holder dies with this process (stdin-pipe children exit only when
      // these handles close), so removal cannot succeed inside the exit hook.
      // Hand the exact fixture root plus its filesystem identity snapshot to a
      // detached helper that finishes the removal after this process exits,
      // re-validates that identity before deleting, and records every step.
      try {
        let stat;
        try {
          stat = lstatSync(root, { bigint: true });
        } catch (captureError) {
          if (captureError?.code === 'ENOENT') {
            appendRemovalsLog(`${path.basename(root)} already-absent`);
            continue;
          }
          throw captureError;
        }
        if (!stat.isDirectory() || stat.isSymbolicLink() || stat.ino === 0n) {
          throw new Error('deferred root is not a plain directory with a filesystem identity');
        }
        if (!equalPath(realpathSync.native(root), root)) {
          throw new Error('deferred root path is linked or noncanonical');
        }
        const helper = spawn(process.execPath, ['-e', DEFERRED_REMOVAL_HELPER, root,
          String(stat.dev), String(stat.ino), String(stat.birthtimeNs), removalsLogPath],
          { detached: true, stdio: 'ignore', windowsHide: true });
        helper.unref();
        console.error(`fixture removal deferred to detached helper: ${root}`);
      } catch (deferError) {
        appendRemovalsLog(`${path.basename(root)} RETAINED identity-unverifiable ${deferError instanceof Error ? deferError.message : String(deferError)}`);
        console.error(`fixture retained without a deferred helper: ${root}`);
        process.exitCode = 1;
      }
    }
  }
}
process.on('exit', cleanupOwnedTempRoots);

const root = await trackedMkdtemp(path.join(os.tmpdir(), 'codexpro-openai-root-'));
const duplicateRoot = await trackedMkdtemp(path.join(os.tmpdir(), 'codexpro-openai-duplicate-root-'));
const home = await trackedMkdtemp(path.join(os.tmpdir(), 'codexpro-openai-home-'));
const fixtureDir = await trackedMkdtemp(path.join(os.tmpdir(), 'codexpro-openai-fixture-'));
const env = { ...process.env, CODEXPRO_HOME: home };
const noProfileRoot = await trackedMkdtemp(path.join(os.tmpdir(), 'codexpro-openai-default-root-'));
const noProfileHome = await trackedMkdtemp(path.join(os.tmpdir(), 'codexpro-openai-default-home-'));
const defaultFailure = runFail(['start', '--root', noProfileRoot, '--no-profile', '--headless'], {
  ...process.env,
  CODEXPRO_HOME: noProfileHome,
  CONTROL_PLANE_API_KEY: 'fake-default-key'
});
if (!/--openai-tunnel-id must match tunnel_<32 lowercase hexadecimal/i.test(defaultFailure)) {
  throw new Error(`no-profile codexpro start did not default to OpenAI tunnel mode:
${defaultFailure}`);
}

const promptHome = await trackedMkdtemp(path.join(os.tmpdir(), 'codexpro-openai-prompt-home-'));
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

const tunnelId = 'tunnel_0123456789abcdef0123456789abcdef';
const fallbackHost = 'codexpro-fallback.ngrok-free.app';
const token = 'codexpro-openai-local-token-0123456789abcdef';
const argsFile = path.join(fixtureDir, 'tunnel-client-args.json');
const envFile = path.join(fixtureDir, 'tunnel-client-env.json');
const duplicateArgsFile = path.join(fixtureDir, 'duplicate-tunnel-client-args.json');
const duplicateEnvFile = path.join(fixtureDir, 'duplicate-tunnel-client-env.json');
const launchCountFile = path.join(fixtureDir, 'tunnel-client-launch-count.txt');
const unhealthyTriggerFile = path.join(fixtureDir, 'tunnel-client-unhealthy.trigger');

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
  "const healthIndex = args.indexOf('--health.url-file');",
  "if (healthIndex < 0 || !args[healthIndex + 1]) process.exit(3);",
  "const healthUrlFile = args[healthIndex + 1];",
  "const server = http.createServer((req, res) => {",
  "  const unhealthy = launchCount === 1 && process.env.CODEXPRO_FAKE_TUNNEL_UNHEALTHY_TRIGGER && fs.existsSync(process.env.CODEXPRO_FAKE_TUNNEL_UNHEALTHY_TRIGGER);",
  "  if (req.url === '/readyz' && unhealthy) { res.writeHead(503, { 'content-type': 'text/plain' }); res.end('not ready'); return; }",
  "  if (req.url === '/metrics') { res.writeHead(200, { 'content-type': 'text/plain' }); res.end(`commands_poll_last_successful_timestamp_seconds ${Date.now() / 1000}\n`); return; }",
  "  res.writeHead(200, { 'content-type': 'text/plain' }); res.end(req.url === '/readyz' ? 'ready' : 'live');",
  "});",
  "server.listen(0, '127.0.0.1', () => { const address = server.address(); fs.writeFileSync(healthUrlFile, `http://127.0.0.1:${address.port}`); });",
  "const healthWatch = setInterval(() => { if (!fs.existsSync(healthUrlFile)) { clearInterval(healthWatch); server.close(() => process.exit(0)); } }, 100);",
  "process.on('SIGTERM', () => { clearInterval(healthWatch); server.close(() => process.exit(0)); });",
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
  const taken=await Promise.race([ready,closed.then(()=>Promise.reject(new Error(`${label} takeover exited early: ${output}`)))]);
  probe.stdin.end('q\n');
  await Promise.race([closed,new Promise(resolve=>setTimeout(()=>{probe.kill('SIGTERM');resolve();},5000))]);
  return taken;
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
  if (tunnelEnv.auth !== `Bearer ${token}` || tunnelEnv.runtimeKeyPresent !== false) {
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
  const duplicate = spawn(process.execPath, [
    'scripts/codexpro.mjs', 'start', '--root', duplicateRoot, '--no-profile', '--headless',
    '--tunnel', 'openai', '--openai-tunnel-id', tunnelId, '--tunnel-client', fakeTunnelClient,
    '--port', String(duplicatePort), '--token', token, '--no-copy-url'
  ], {
    cwd: path.resolve('.'),
    env: { ...env, CODEXPRO_FAKE_TUNNEL_ARGS: duplicateArgsFile, CODEXPRO_FAKE_TUNNEL_ENV: duplicateEnvFile, NO_COLOR: '1' },
    stdio: ['pipe', 'pipe', 'pipe']
  });
  let duplicateOutput = '';
  duplicate.stdout.on('data', (chunk) => { duplicateOutput += chunk; });
  duplicate.stderr.on('data', (chunk) => { duplicateOutput += chunk; });
  const duplicateExit = await Promise.race([
    new Promise((resolve) => duplicate.once('close', (code, signal) => resolve({ code, signal }))),
    new Promise((resolve) => setTimeout(() => resolve(null), 2500))
  ]);
  if (!duplicateExit) {
    duplicate.stdin.end('q\n');
    duplicate.kill('SIGTERM');
    throw new Error('second runtime with the same OpenAI tunnel ID was allowed to remain active');
  }
  if (duplicateExit.code === 0 || !/tunnel.*already active|already.*tunnel|tunnel.*in use/i.test(duplicateOutput)) {
    throw new Error(`duplicate OpenAI tunnel launch did not fail clearly: ${duplicateOutput}`);
  }
  if (child.exitCode !== null) throw new Error('duplicate tunnel attempt disrupted the original runtime');

  const alternateTunnelId = 'tunnel_fedcba9876543210fedcba9876543210';
  const alternatePort = await getFreePort();
  const alternate = spawn(process.execPath, ['scripts/codexpro.mjs', 'start', '--root', duplicateRoot, '--no-profile', '--tunnel', 'openai', '--openai-tunnel-id', alternateTunnelId, '--tunnel-client', fakeTunnelClient, '--port', String(alternatePort), '--token', token, '--no-copy-url'], { cwd: path.resolve('.'), env: { ...env, CODEXPRO_FAKE_TUNNEL_ARGS: duplicateArgsFile, CODEXPRO_FAKE_TUNNEL_ENV: duplicateEnvFile, NO_COLOR: '1' }, stdio: ['pipe', 'pipe', 'pipe'] });
  try {
    await waitForJson(await runtimeStatusPath(duplicateRoot, home), (data) => data.tunnel === 'openai' && data.endpoint === alternateTunnelId, 'distinct OpenAI tunnel runtime');
    if (child.exitCode !== null) throw new Error('distinct tunnel runtime disrupted the original runtime');
  } finally {
    alternate.stdin.end('q\n');
    await Promise.race([new Promise((resolve) => alternate.once('close', resolve)), new Promise((resolve) => setTimeout(() => { alternate.kill('SIGTERM'); resolve(); }, 5000))]);
  }

  await new Promise((resolve) => setTimeout(resolve, 100));
  for (const expected of ['OpenAI Secure MCP Tunnel', 'Connection: Tunnel', tunnelId, 'ready']) {
    if (!output.toLowerCase().includes(expected.toLowerCase())) {
      throw new Error(`OpenAI ready output missing ${expected}\n${output}`);
    }
  }
  if (output.includes(storedRuntimeKey) || output.includes(token)) {
    throw new Error(`launcher output leaked a secret\n${output}`);
  }
} finally {
  child.stdin.end('q\n');
  await Promise.race([
    new Promise((resolve) => child.once('close', resolve)),
    new Promise((resolve) => setTimeout(() => { child.kill('SIGTERM'); resolve(); }, 5000))
  ]);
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
  reuse.stdin.end('q\n');
  await Promise.race([
    new Promise((resolve) => reuse.once('close', resolve)),
    new Promise((resolve) => setTimeout(() => { reuse.kill('SIGTERM'); resolve(); }, 5000))
  ]);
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
  env: { ...env, CODEXPRO_FAKE_TUNNEL_ARGS: duplicateArgsFile, CODEXPRO_FAKE_TUNNEL_ENV: duplicateEnvFile, NO_COLOR: '1' },
  stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true
});
let stopTunnelPid;
let stopTunnelKey;
let stopScratchRoot = '';
try {
  const stopRuntime = await waitForJson(stopRuntimePath, (data) => data.tunnel === 'openai' && data.endpoint === tunnelId, 'stoppable OpenAI runtime');
  stopTunnelPid = stopRuntime.tunnelPid;
  if (!Number.isInteger(stopTunnelPid)) throw new Error(`stoppable runtime tunnel pid missing: ${JSON.stringify(stopRuntime)}`);
  stopTunnelKey = processStartKey(stopTunnelPid);
  stopScratchRoot = String(stopRuntime.openAiHealthRoot || '');
  const stopResult = spawnSync(process.execPath, ['scripts/codexpro.mjs', 'stop', '--root', duplicateRoot], {
    cwd: path.resolve('.'), env: { ...env, CONTROL_PLANE_API_KEY: '', OPENAI_API_KEY: '' }, encoding: 'utf8', timeout: 60000, windowsHide: true
  });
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
  stoppable.stdin.end('q\n');
  await Promise.race([
    new Promise((resolve) => stoppable.once('close', resolve)),
    new Promise((resolve) => setTimeout(() => { stoppable.kill('SIGTERM'); resolve(); }, 5000))
  ]);
  if (Number.isInteger(stopTunnelPid) && stopTunnelKey && processStartKey(stopTunnelPid) === stopTunnelKey && stillAlive(stopTunnelPid)) {
    if (process.platform === 'win32') spawnSync('taskkill.exe', ['/PID', String(stopTunnelPid), '/T', '/F'], { stdio: 'ignore', windowsHide: true, timeout: 5000 });
    else { try { process.kill(-stopTunnelPid, 'SIGKILL'); } catch {} try { process.kill(stopTunnelPid, 'SIGKILL'); } catch {} }
  }
  if (stopScratchRoot) await fs.rm(stopScratchRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }).catch(() => {});
}

const fallbackProfile = await readProfile(root, home);
if (fallbackProfile.ngrokFallbackHostname !== fallbackHost) {
  throw new Error(`ngrok fallback metadata disappeared: ${JSON.stringify(fallbackProfile)}`);
}

console.log('âœ“ OpenAI Secure MCP Tunnel smoke test passed');
