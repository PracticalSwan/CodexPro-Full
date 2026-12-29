import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { loadConfig } from '../dist/config.js';
import { ENV_REFERENCE_ENTRIES, envReferenceRows } from '../dist/envReference.js';
import { fixtureDir } from './smoke-fixtures.mjs';

function assert(condition, message) { if (!condition) throw new Error(message); }

// Deterministic env-posture pins: strip operator environment overrides for the
// variables this suite asserts defaults against.
for (const name of [
  'CODEXPRO_ROOT', 'CODEXPRO_ALLOWED_ROOTS', 'CODEXPRO_ALLOWED_ROOTS_JSON', 'CODEXPRO_ALLOW_HOME',
  'CODEXPRO_HOME', 'CODEXPRO_HTTP_TOKEN', 'CODEXPRO_TUNNEL_MCP_TOKEN', 'CODEXPRO_TUNNEL_MODE',
  'CODEXPRO_ALLOW_NO_HTTP_TOKEN', 'CODEXPRO_REQUIRE_HTTP_TOKEN', 'CODEXPRO_MCP_ALLOW_QUERY_TOKEN',
  'CODEXPRO_MCP_ALLOWED_ORIGINS', 'CODEXPRO_IMPORT_ALLOWED_HOSTS', 'CODEXPRO_IMPORT_ALLOW_LOOPBACK',
  'CODEXPRO_BLOCKED_GLOBS', 'CODEXPRO_LOG_REQUESTS', 'CODEXPRO_LOG_TOOL_CALLS', 'CODEXPRO_DEBUG',
  'CODEXPRO_EXECUTION_BACKEND', 'CODEXPRO_DOCKER_IMAGE', 'CODEXPRO_REQUIRE_BASH_SESSION',
  'CODEXPRO_BASH_SESSION_ID'
]) delete process.env[name];

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address ? address.port : undefined;
      server.close(() => (port ? resolve(port) : reject(new Error('no free port'))));
    });
    server.on('error', reject);
  });
}

function waitForListening(child) {
  return new Promise((resolve, reject) => {
    let stderr = '';
    const timer = setTimeout(() => reject(new Error(`timeout waiting for HTTP server\n${stderr}`)), 15000);
    timer.unref();
    child.stderr.on('data', (chunk) => {
      stderr += String(chunk);
      if (stderr.includes('HTTP MCP listening')) {
        clearTimeout(timer);
        resolve();
      }
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`HTTP server exited before listening: ${code}\n${stderr}`));
    });
  });
}

async function stopHttpFixture(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  const exited = new Promise((resolve) => { child.on('exit', resolve); });
  child.kill('SIGTERM');
  await exited;
}

// --- Fixture config for the render checks. ---
const fixtureRoot = await fixtureDir('codexpro-env-reference-');
const profileHome = path.join(fixtureRoot, 'state-home');
await fs.mkdir(profileHome, { recursive: true });
const loadConfigFixture = loadConfig([
  '--root', fixtureRoot,
  '--allow-root', fixtureRoot,
  '--bash', 'safe',
  '--write', 'handoff',
  '--tool-mode', 'standard'
]);
const allRows = envReferenceRows(loadConfigFixture);
const byVar = new Map(allRows.map(row => [row.envVar, row]));
const registryVars = new Set(ENV_REFERENCE_ENTRIES.map(entry => entry.envVar));

// --- Check 1: the registry covers every CODEXPRO_* variable dist/config.js reads. ---
const configSource = await fs.readFile('dist/config.js', 'utf8');
const configVars = [...new Set(configSource.match(/CODEXPRO_[A-Z0-9_]+/g) ?? [])];
const INTENTIONALLY_EXCLUDED = new Set([
  // Credential-shaped rows are never listed; the launcher mints the tunnel token per run.
  'CODEXPRO_HTTP_TOKEN',
  'CODEXPRO_TUNNEL_MCP_TOKEN',
  // Removed in 0.34.0: loadConfig hard-errors when these are still set.
  'CODEXPRO_SYNC_CALL_DEADLINE_MODE',
  'CODEXPRO_SYNC_CALL_DEADLINE_MS',
  // The removal notice prints the family wildcard "CODEXPRO_SYNC_CALL_DEADLINE_*",
  // whose leading portion matches the scan regex as its own token.
  'CODEXPRO_SYNC_CALL_DEADLINE_',
  // Internal handshake and trace internals outside the operator-facing surface.
  'CODEXPRO_JOB_WORKER_NONCE',
  'CODEXPRO_RUNTIME_GENERATION_ID',
  'CODEXPRO_TRACE_STOP',
  'CODEXPRO_TRACE_CANCEL',
  'CODEXPRO_REMOTE_MUTATIONS'
]);
// Scope note: this scan enforces every variable dist/config.js reads. Variables read only
// elsewhere — src/http.ts (MCP allowed origins / query token), src/importOps.ts (import
// hosts / loopback), the launcher script (logging and debug flags) — are covered
// voluntarily by registry rows, so a future env var of that kind needs a manual entry here.
const missing = configVars.filter(name => !registryVars.has(name) && !INTENTIONALLY_EXCLUDED.has(name));
assert(missing.length === 0, `config-read environment variables missing from the registry: ${missing.join(', ')}`);
// Legacy CODEBASE_BRIDGE_* aliases (CODEBASE_BRIDGE_HTTP_TOKEN, CODEBASE_BRIDGE_REPO_ROOT,
// CODEBASE_BRIDGE_ALLOWED_ROOTS) are covered by the CODEXPRO_*-shaped scan itself: they cannot
// match, and the registry must not carry them under any spelling.
assert(!allRows.some(row => row.envVar.startsWith('CODEBASE_BRIDGE_')), 'legacy CODEBASE_BRIDGE_* aliases must stay out of the registry');
console.log(`[env-reference smoke] coverage: ${configVars.length} config-read variables, ${registryVars.size} registry rows`);

// --- Check 2: GUI-covered variables are present, flagged, and carry no launch recipe. ---
const GUI_COVERED = [
  'CODEXPRO_SCRIPT_EXECUTION_APPROVAL',
  'CODEXPRO_LOCAL_SERVICE_PROBE',
  'CODEXPRO_BASH_MODE',
  'CODEXPRO_TOOL_MODE',
  'CODEXPRO_WRITE_MODE',
  'CODEXPRO_TOOL_CARDS',
  'CODEXPRO_BASH_TRANSCRIPT',
  'CODEXPRO_CODEX_SESSIONS',
  'CODEXPRO_CODEX_DIR',
  'CODEXPRO_BASH_SESSION_ID',
  'CODEXPRO_REQUIRE_BASH_SESSION',
  'CODEXPRO_PORT',
  'CODEXPRO_WIDGET_DOMAIN',
  'CODEXPRO_INHERIT_ENV',
  'CODEXPRO_ALLOW_GIT_PUSH',
  'CODEXPRO_CONNECTION_TEST',
  'CODEXPRO_CODEGRAPH',
  'CODEXPRO_CODEGRAPH_EXECUTABLE',
  'CODEXPRO_CODEGRAPH_ARGS',
  'CODEXPRO_LSP',
  'CODEXPRO_LSP_EXECUTABLE',
  'CODEXPRO_LSP_ARGS',
  'CODEXPRO_ANALYSIS',
  'CODEXPRO_ARTIFACT_EXPORT',
  'CODEXPRO_GOALS',
  'CODEXPRO_BASH_RUNTIME',
  'CODEXPRO_BASH_EXECUTABLE',
  'CODEXPRO_GIT_EXECUTABLE'
];
for (const envVar of GUI_COVERED) {
  const entry = ENV_REFERENCE_ENTRIES.find(candidate => candidate.envVar === envVar);
  assert(entry, `GUI-covered variable ${envVar} missing from the registry`);
  assert(entry.guiCovered === true, `GUI-covered variable ${envVar} must be flagged guiCovered`);
  const row = byVar.get(envVar);
  assert(row && row.bashRecipe === '' && row.powerShellRecipe === '', `GUI-covered row ${envVar} must not carry a launch recipe`);
}

// --- Check 3: no secret-shaped rows, values or recipes. ---
const secretShape = /token|secret|password|api[_-]?key|bearer/i;
// Auth-posture flags carry TOKEN in their names but hold 0/1 enforcement
// switches, never credential material; the credential-holding variables
// themselves stay out of the registry entirely.
const POSTURE_FLAG_ALLOWLIST = new Set(['CODEXPRO_REQUIRE_HTTP_TOKEN', 'CODEXPRO_ALLOW_NO_HTTP_TOKEN', 'CODEXPRO_MCP_ALLOW_QUERY_TOKEN']);
for (const row of allRows) {
  if (!POSTURE_FLAG_ALLOWLIST.has(row.envVar)) {
    assert(!secretShape.test(row.envVar), `registry row ${row.envVar} looks credential-shaped`);
  }
  assert(!secretShape.test(row.current), `row ${row.envVar} carries credential-shaped current value`);
  // Recipes embed the variable name, so only their value portion can carry secret material.
  assert(!secretShape.test(row.bashRecipe.slice(`export ${row.envVar}=`.length)), `row ${row.envVar} carries credential-shaped bash recipe`);
  assert(!secretShape.test(row.powerShellRecipe.slice(`$env:${row.envVar}=`.length)), `row ${row.envVar} carries credential-shaped PowerShell recipe`);
}
for (const excluded of ['CODEXPRO_HTTP_TOKEN', 'CODEXPRO_TUNNEL_MCP_TOKEN']) {
  assert(!registryVars.has(excluded), `credential variable ${excluded} must stay out of the registry`);
}
console.log(`[env-reference smoke] secrets: ${allRows.length} rows scanned, no credential-shaped content`);

// --- Check 4: rendered rows are complete and truthful against the fixture config. ---
const REQUIRED_FIELDS = ['group', 'envVar', 'description', 'default', 'range', 'kind'];
for (const row of allRows) {
  for (const field of REQUIRED_FIELDS) {
    assert(typeof row[field] === 'string' && row[field].length > 0, `row ${row.envVar} field ${field} must be a non-empty string`);
  }
  // current is the raw effective value: "" legitimately means unset, and the panel renders "(unset)".
  assert(typeof row.current === 'string', `row ${row.envVar} current must be a string`);
  assert(typeof row.bashRecipe === 'string' && typeof row.powerShellRecipe === 'string', `row ${row.envVar} recipes must be strings`);
  assert(['number', 'enum', 'path', 'list', 'flag'].includes(row.kind), `row ${row.envVar} has unknown kind ${row.kind}`);
}
assert(byVar.get('CODEXPRO_DOCKER_IMAGE').current === '', 'unset docker image must render an empty current (the panel shows "(unset)")');
assert(byVar.get('CODEXPRO_MAX_READ_BYTES').current === '180000', 'CODEXPRO_MAX_READ_BYTES current drifted from the built-in default');
assert(byVar.get('CODEXPRO_MAX_READ_BYTES').bashRecipe === "export CODEXPRO_MAX_READ_BYTES='180000'", 'bash recipe format drifted');
assert(byVar.get('CODEXPRO_MAX_READ_BYTES').powerShellRecipe === '$env:CODEXPRO_MAX_READ_BYTES="180000"', 'PowerShell recipe format drifted');
// PowerShell recipes escape the backtick (PowerShell's escape character), `$`
// expansion and the quote itself; exercise all three through one hostile value.
const hostileRows = envReferenceRows({ ...loadConfigFixture, dockerImage: 'repo/img`x $HOME a"b' });
const hostile = hostileRows.find(row => row.envVar === 'CODEXPRO_DOCKER_IMAGE');
assert(hostile.powerShellRecipe === '$env:CODEXPRO_DOCKER_IMAGE="repo/img``x `$HOME a`"b"', 'PowerShell recipe must escape backtick, $ and quote');
assert(hostile.bashRecipe === "export CODEXPRO_DOCKER_IMAGE='repo/img`x $HOME a\"b'", 'bash single-quote recipe must carry hostile text literally');
assert(byVar.get('CODEXPRO_MAX_SEARCH_RESULTS').current === '200', 'CODEXPRO_MAX_SEARCH_RESULTS current drifted');
assert(byVar.get('CODEXPRO_HTTP_SESSION_TTL_MS').default.startsWith('1800000'), 'session TTL default drifted');
assert(byVar.get('CODEXPRO_CODEGRAPH_MAX_STALE_MS').current === '900000', 'CodeGraph stale default drifted');
assert(byVar.get('CODEXPRO_LSP_TIMEOUT_MS').current === '5000', 'LSP timeout default drifted');
assert(byVar.get('CODEXPRO_MAX_BASH_OBSERVED_OUTPUT_BYTES').range.includes('CODEXPRO_MAX_OUTPUT_BYTES'), 'bash observed ceiling must document its dependency');
assert(byVar.get('CODEXPRO_MAX_CHECK_OUTPUT_BYTES').current === '120000', 'check output default must follow maxOutputBytes');
assert(byVar.get('CODEXPRO_MAX_DOCUMENT_OUTPUT_BYTES').current === '180000', 'document output default must follow maxReadBytes');
assert(byVar.get('CODEXPRO_ANALYSIS_MAX_INVENTORY_FILES').current === '20000', 'analysis inventory default drifted');
assert(byVar.get('CODEXPRO_ANALYSIS_MAX_RELATIONSHIPS').current === '250000', 'analysis relationships default drifted');
assert(byVar.get('CODEXPRO_EXECUTION_BACKEND').current === 'host', 'execution backend default drifted');
assert(byVar.get('CODEXPRO_DOCKER_CPUS').range === '0.1..32', 'docker cpus range drifted');
assert(byVar.get('CODEXPRO_CONTEXT_DIR').current === '.ai-bridge', 'context dir default drifted');
assert(byVar.get('CODEXPRO_HOME').current === String(loadConfigFixture.stateHome), 'state home row must show the live CODEXPRO_HOME resolution');
assert(byVar.get('CODEXPRO_MCP_ALLOW_QUERY_TOKEN').current === '1', 'MCP query-token default drifted');
assert(byVar.get('CODEXPRO_IMPORT_ALLOW_LOOPBACK').current === '0', 'import loopback default drifted');
assert(byVar.get('CODEXPRO_TUNNEL_MODE').current === '0', 'tunnel mode default drifted');
assert(byVar.get('CODEXPRO_REQUIRE_HTTP_TOKEN').current === '1', 'loopback without a token and without ALLOW_NO_HTTP_TOKEN must require token auth');
assert(byVar.get('CODEXPRO_ALLOWED_ROOTS').current.includes(fixtureRoot), 'allowed roots row must show the live admitted roots');
assert(byVar.get('CODEXPRO_BLOCKED_GLOBS').current === '', 'blocked globs row must show only operator additions');
console.log(`[env-reference smoke] render: ${allRows.length} rows carry complete live fields`);

// --- Check 5: strict-style robustness — missing or unknown config fields must not crash current(). ---
const fragile = envReferenceRows(Object.assign(Object.create(null)));
assert(Array.isArray(fragile) && fragile.length === allRows.length, 'rendering against an empty config must still yield every row');
assert(fragile.find(row => row.envVar === 'CODEXPRO_MAX_READ_BYTES').current === '180000', 'missing numeric fields must fall back to documented defaults');
envReferenceRows(Object.assign(Object.create(null), { maxReadBytes: 'not-a-number', analysisLimits: 'corrupt', unknownField: 42 }));
console.log('[env-reference smoke] robustness: empty and malformed configs render without crashing');

// --- Check 6: the live endpoint authenticates like /admin/diagnostics and returns rows. ---
const token = 'env-reference-smoke-token-0123456789abcdef';
const port = await getFreePort();
const child = spawn('node', ['dist/http.js'], {
  cwd: path.resolve('.'),
  env: {
    ...process.env,
    CODEXPRO_ROOT: fixtureRoot,
    CODEXPRO_ALLOWED_ROOTS: fixtureRoot,
    CODEXPRO_HOST: '127.0.0.1',
    CODEXPRO_PORT: String(port),
    CODEXPRO_HOME: profileHome,
    CODEXPRO_HTTP_TOKEN: token,
    CODEXPRO_BASH_MODE: 'safe',
    CODEXPRO_WRITE_MODE: 'handoff',
    CODEXPRO_ANALYSIS: '0'
  },
  stdio: ['ignore', 'pipe', 'pipe']
});
try {
  await waitForListening(child);
  const baseUrl = `http://127.0.0.1:${port}`;
  const denied = await fetch(`${baseUrl}/admin/env-reference`);
  assert(denied.status === 401, `expected unauthenticated env-reference to return 401, got ${denied.status}`);
  const authorized = await fetch(`${baseUrl}/admin/env-reference`, { headers: { Authorization: `Bearer ${token}` } });
  assert(authorized.status === 200, `expected authenticated env-reference to return 200, got ${authorized.status}`);
  const payload = await authorized.json();
  assert(Array.isArray(payload.rows) && payload.rows.length === allRows.length, 'live endpoint returned an unexpected row count');
  const liveByVar = new Map(payload.rows.map(row => [row.envVar, row]));
  assert(liveByVar.get('CODEXPRO_MAX_WORKSPACE_PROCESSES').current === '8', 'live endpoint drifted from the process ceiling default');
  assert(liveByVar.get('CODEXPRO_HOME').current === path.resolve(profileHome), 'live endpoint must report the running state home');
  assert(liveByVar.get('CODEXPRO_PORT').current === String(port), 'live endpoint must report the running port');
  assert(!JSON.stringify(payload).includes(token), 'live endpoint echoed the bearer token');

  const setupPage = await fetch(`${baseUrl}/setup`, { headers: { Authorization: `Bearer ${token}` } });
  assert(setupPage.status === 200, `expected /setup to render, got ${setupPage.status}`);
  const setupText = await setupPage.text();
  assert(setupText.includes('Advanced environment reference'), 'setup page omitted the environment reference panel');
  assert(setupText.includes('data-env-reference') && setupText.includes('data-refresh-env-reference'), 'setup page omitted the panel wiring');
  assert(setupText.includes('fetch("/admin/env-reference"'), 'setup page client does not fetch the env reference endpoint');
  assert(setupText.includes('data-copy-env'), 'setup page client does not wire per-row copy buttons');
  assert(setupText.includes('$env:NAME="value"'), 'setup page omitted the PowerShell recipe hint');
  assert(setupText.includes('next launcher start'), 'setup page omitted the next-launch hint');
  console.log('[env-reference smoke] endpoint: 401 without credential, 200 + rows with credential, setup panel wired');
} finally {
  await stopHttpFixture(child);
}
assert(child.exitCode !== null || child.signalCode !== null, 'HTTP fixture did not stop cleanly');

console.log('✓ env reference smoke test passed');
