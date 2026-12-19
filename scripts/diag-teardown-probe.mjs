// Hosted-runner diagnostic: replicate the headless launcher fixture and print
// the full teardown timeline (launcher exit, recorded server liveness, runtime
// record evolution) after SIGTERM. Evidence-only; no assertions about speed.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { processStartIdentity, processIsGone } from '../dist/processIdentity.js';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'codexpro-diag-teardown-'));
const workspace = path.join(home, 'workspace');
fs.mkdirSync(workspace, { recursive: true });
const token = 'diag-token-0123456789abcdef';
const port = 41000 + (process.pid % 20000);
const env = { ...process.env, CODEXPRO_HOME: home, NO_COLOR: '1' };

const launcher = spawn(process.execPath, ['scripts/codexpro.mjs', 'start', '--root', workspace, '--no-profile', '--auto-update', 'off',
  '--tunnel', 'none', '--port', String(port), '--token', token, '--no-copy-url', '--access-profile', 'full',
  '--bash', 'full', '--write', 'workspace', '--tool-mode', 'full', '--headless'],
  { env, cwd: process.cwd(), stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
let launcherOutput = '';
launcher.stdout.on('data', c => { launcherOutput = (launcherOutput + String(c)).slice(-8000); });
launcher.stderr.on('data', c => { launcherOutput = (launcherOutput + String(c)).slice(-8000); });

// The launcher records under the canonicalized root: os.tmpdir() on macOS
// resolves through the /private/var symlink, so the profileId must match.
const profileId = createHash('sha256').update(fs.realpathSync(workspace)).digest('hex').slice(0, 24);
const recordPath = path.join(home, 'runtime', `${profileId}.json`);

let record = null;
const waitStart = Date.now();
while (Date.now() - waitStart < 30000) {
  try { record = JSON.parse(fs.readFileSync(recordPath, 'utf8')); break; } catch { /* not yet */ }
  await new Promise(r => setTimeout(r, 100));
}
if (!record) {
  console.log('[diag] runtime record never appeared; launcher tail:\n' + launcherOutput.slice(-2000));
  spawnSync(process.execPath, ['scripts/codexpro.mjs', 'stop', '--root', workspace, '--json'], { env, timeout: 30000, windowsHide: true });
  process.exit(1);
}
console.log(`[diag] record appeared after ${Date.now() - waitStart}ms: pid=${record.pid} runtimePid=${record.runtimePid} phase=${record.phase ?? 'none'}`);
const serverStartKey = record.runtimePidStartKey;
const serverAlive = async () => {
  try { process.kill(record.runtimePid, 0); return true; } catch (error) { return error.code === 'EPERM'; }
};
const serverIdentity = () => { try { return processStartIdentity(record.runtimePid); } catch { return null; } };

console.log(`[diag] server alive before signal: ${await serverAlive()}; startKey present: ${Boolean(serverStartKey)}`);
const t0 = Date.now();
process.kill(record.pid, 'SIGTERM');
console.log('[diag] SIGTERM sent to launcher');
const timeline = [];
let launcherGone = false;
while (Date.now() - t0 < 60000) {
  const launcherAliveNow = !processIsGone(record.pid);
  const serverAliveNow = await serverAlive();
  let recordState = 'absent';
  try { const r = JSON.parse(fs.readFileSync(recordPath, 'utf8')); recordState = `phase=${r.phase ?? 'none'} transportState=${r.transportState ?? 'none'}`; } catch (error) { recordState = error.code === 'ENOENT' ? 'deleted' : 'unreadable'; }
  const entry = { t: Date.now() - t0, launcherAliveNow, serverAliveNow, recordState, serverStartKeyMatch: serverIdentity() === serverStartKey };
  const last = timeline[timeline.length - 1];
  if (!last || last.launcherAliveNow !== entry.launcherAliveNow || last.serverAliveNow !== entry.serverAliveNow || last.recordState !== entry.recordState || entry.t - last.t > 5000) timeline.push(entry);
  if (!launcherAliveNow && !serverAliveNow) { timeline.push({ t: Date.now() - t0, note: 'both gone' }); break; }
  if (!launcherAliveNow) launcherGone = true;
  await new Promise(r => setTimeout(r, 250));
}
for (const entry of timeline) console.log(`[diag] t=${entry.t}ms ${JSON.stringify(entry)}`);
if (launcherGone) {
  const stopped = spawnSync(process.execPath, ['scripts/codexpro.mjs', 'stop', '--root', workspace, '--json'], { env, cwd: process.cwd(), encoding: 'utf8', timeout: 60000, windowsHide: true });
  console.log(`[diag] formal stop exit=${stopped.status} stdout=${String(stopped.stdout ?? '').slice(0, 200)} stderr=${String(stopped.stderr ?? '').slice(0, 500)}`);
}
if (!launcherGone) spawnSync(process.execPath, ['scripts/codexpro.mjs', 'stop', '--root', workspace, '--json'], { env, timeout: 30000, windowsHide: true });
console.log(`[diag] launcher tail:\n${launcherOutput.slice(-3000)}`);
fs.rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
console.log('diag teardown probe completed');
