// Hosted-runner diagnostic v3: replicate the adversarial fixture (launcher +
// MCP session + pending approval + disconnect) and run the FORMAL stop while
// printing, for the recorded server PID, the raw kill(0) liveness AND the
// ps-based start-identity probe separately. This discriminates a genuinely
// alive child from a probe failure or a zombie.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { processStartIdentity, processIsGone } from '../dist/processIdentity.js';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'codexpro-diag-teardown-'));
fs.mkdirSync(path.join(home, 'workspace'), { recursive: true });
const workspace = fs.realpathSync(path.join(home, 'workspace'));
fs.writeFileSync(path.join(workspace, 'approve-me-diag.txt'), 'fixture witness\n');
const token = 'diag-token-0123456789abcdef';
const port = 41000 + (process.pid % 20000);
const env = { ...process.env, CODEXPRO_HOME: home, NO_COLOR: '1' };

const launcher = spawn(process.execPath, ['scripts/codexpro.mjs', 'start', '--root', workspace, '--no-profile', '--auto-update', 'off',
  '--tunnel', 'none', '--port', String(port), '--token', token, '--no-copy-url', '--access-profile', 'full',
  '--bash', 'full', '--write', 'workspace', '--tool-mode', 'full', '--headless'],
  { env, cwd: process.cwd(), stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
let launcherOutput = '';
launcher.stdout.on('data', c => { launcherOutput = (launcherOutput + String(c)).slice(-16000); });
launcher.stderr.on('data', c => { launcherOutput = (launcherOutput + String(c)).slice(-16000); });
const ready = new Promise((resolve, reject) => {
  const timer = setTimeout(() => reject(new Error('launcher never became ready')), 30000);
  const onData = c => {
    launcherOutput = (launcherOutput + String(c)).slice(-16000);
    if (launcherOutput.includes('CODEXPRO_READY')) { clearTimeout(timer); launcher.stdout.off('data', onData); launcher.stderr.off('data', onData); resolve(); }
  };
  launcher.stdout.on('data', onData);
  launcher.stderr.on('data', onData);
});

const profileId = createHash('sha256').update(workspace).digest('hex').slice(0, 24);
const recordPath = path.join(home, 'runtime', `${profileId}.json`);
let record = null;
const waitStart = Date.now();
while (Date.now() - waitStart < 30000) {
  try { record = JSON.parse(fs.readFileSync(recordPath, 'utf8')); if (record.runtimePid) break; } catch { /* not yet */ }
  await new Promise(r => setTimeout(r, 100));
}
if (!record || !record.runtimePid) {
  console.log('[diag] runtime record/server pid never appeared; launcher tail:\n' + launcherOutput.slice(-2000));
  spawnSync(process.execPath, ['scripts/codexpro.mjs', 'stop', '--root', workspace, '--json'], { env, timeout: 30000, windowsHide: true });
  process.exit(1);
}
await ready;
console.log(`[diag] launcher ready; record pid=${record.pid} runtimePid=${record.runtimePid}`);

let clientClosed = false;
try {
  const transport = new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`), { requestInit: { headers: { Authorization: 'Bearer ' + token } } });
  const client = new Client({ name: 'diag-teardown', version: '1.0' });
  await client.connect(transport);
  const result = await client.callTool({ name: 'bash', arguments: { command: 'rm approve-me-diag.txt' } });
  const structured = result.structuredContent ?? {};
  console.log(`[diag] bash rm result: approval_required=${structured.approval_required ?? false} isError=${Boolean(result.isError)}`);
  await client.close();
  clientClosed = true;
  console.log('[diag] MCP client closed with the pending approval retained');
} catch (error) {
  console.log(`[diag] MCP phase failed: ${error instanceof Error ? error.message : String(error)}`);
}

const probeState = () => {
  let killAlive = null;
  try { process.kill(record.runtimePid, 0); killAlive = true; } catch (error) { killAlive = error.code === 'EPERM' ? true : false; }
  const identity = processStartIdentity(record.runtimePid);
  return { killAlive, identity };
};
console.log(`[diag] pre-stop server probe: ${JSON.stringify(probeState())}`);

const t0 = Date.now();
const stopChild = spawn(process.execPath, ['scripts/codexpro.mjs', 'stop', '--root', workspace, '--json'], { env, cwd: process.cwd(), stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
let stopOutput = '';
stopChild.stdout.on('data', c => { stopOutput += String(c); });
stopChild.stderr.on('data', c => { stopOutput += String(c); });
const stopExit = new Promise(resolve => stopChild.once('exit', (code, signal) => resolve({ code, signal })));

const timeline = [];
let last = '';
while (Date.now() - t0 < 60000) {
  const state = { t: Date.now() - t0, ...probeState(), launcherGone: processIsGone(record.pid) };
  const key = `${state.killAlive}|${state.identity}|${state.launcherGone}`;
  if (key !== last) { timeline.push(state); last = key; }
  const done = await Promise.race([stopExit.then(v => ({ done: true, v })), new Promise(r => setTimeout(() => r(null), 400))]);
  if (done?.done) { timeline.push({ t: Date.now() - t0, stopExit: done.v }); break; }
}
for (const entry of timeline) console.log(`[diag] ${JSON.stringify(entry)}`);
const final = probeState();
console.log(`[diag] final server probe: ${JSON.stringify(final)}; zombie check ppid via ps:`);
const psLine = spawnSync('ps', ['-o', 'pid,ppid,stat,lstart=', '-p', String(record.runtimePid)], { encoding: 'utf8', timeout: 5000 });
console.log(`[diag] ps output (status=${psLine.status}):\n${psLine.stdout ?? psLine.stderr}`);
console.log(`[diag] stop output:\n${stopOutput.slice(0, 800)}`);
console.log(`[diag] launcher tail (end):\n${launcherOutput.slice(-2500)}`);
try { fs.rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch { /* retained for review on removal failure */ }
console.log('diag teardown probe v3 completed');
