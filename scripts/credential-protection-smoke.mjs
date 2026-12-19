// Synthetic credential-protection qualification (Batch 12). No real credential
// is read, written, rotated or transmitted: every value below is locally
// generated fixture data, and every filesystem path is inside the owned
// fixture. Covers launcher output chunk-boundary redaction and the synthetic
// key-store lifecycle: ACL hardening, linked/non-regular refusal, concurrent
// rotation, interrupted persistence, OS permission failure and exposure
// surfaces (logs, command output, process arguments).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { fixtureDir } from './smoke-fixtures.mjs';
import { createLineBufferedRedactor, redactForLog } from './launcher-redact.mjs';
import { saveOpenAiRuntimeKey, resolveOpenAiRuntimeKey, openAiRuntimeKeyFile, runOpenAiKeyCommand } from './openai-key-store.mjs';

// ---------------------------------------------------------------------------
// Part 1 — launcher chunk-boundary redaction (real module, inert fixture data)
// ---------------------------------------------------------------------------

const JWT_SEGMENTS = [
  Buffer.from(JSON.stringify({ alg: 'fixture', typ: 'JWT' })).toString('base64url'),
  Buffer.from(JSON.stringify({ sub: 'fixture', exp: 1, note: 'Y'.repeat(400) })).toString('base64url'),
  'fixture-only-not-a-signature'
];
const fixtureJwt = JWT_SEGMENTS.join('.');
assert(fixtureJwt.startsWith('eyJ'), 'fixture JWT must be JWT-shaped');

function collect(redactor, chunks) {
  const lines = [];
  for (const chunk of chunks) lines.push(...redactor.write(chunk));
  lines.push(...redactor.flush());
  return lines;
}
function assertNoFragment(lines, secrets) {
  const joined = lines.join('\n');
  for (const secret of secrets) {
    assert(!joined.includes(secret), `credential fragment escaped launcher redaction: ${secret.slice(0, 24)}...`);
  }
}

// 1a. A complete JWT-bearing line delivered in many chunks with cut points
// inside the header, payload and signature is redacted once reassembled.
{
  const line = `Authorization: Bearer ${fixtureJwt}\ntail\n`;
  const chunks = [];
  let prev = 0;
  for (const cut of [12, 30, 55, 80]) { chunks.push(line.slice(prev, cut)); prev = cut; }
  chunks.push(line.slice(prev));
  const redactor = createLineBufferedRedactor();
  const lines = collect(redactor, chunks);
  assertNoFragment(lines, [fixtureJwt, JWT_SEGMENTS[0], JWT_SEGMENTS[1], JWT_SEGMENTS[2]]);
  assert(lines.some(l => l.includes('[REDACTED_SECRET]')), 'reassembled JWT line must be redacted');
}

// 1b. A long JWT split across chunks (fragmented long-token shape).
{
  const longPayload = Buffer.from(JSON.stringify({ note: 'Z'.repeat(1200) })).toString('base64url');
  const longJwt = [JWT_SEGMENTS[0], longPayload, JWT_SEGMENTS[2]].join('.');
  const line = `access_token=${longJwt}\n`;
  const chunks = [line.slice(0, 40), line.slice(40, 700), line.slice(700, 1100), line.slice(1100)];
  const lines = collect(createLineBufferedRedactor(), chunks);
  assertNoFragment(lines, [longJwt, longPayload.slice(300, 500), JWT_SEGMENTS[2]]);
}

// 1c. Other credential shapes split mid-literal across two chunks.
{
  const pairs = [
    ['key: sk-', 'a'.repeat(30) + '\n'],
    ['Authorization: Bearer ', 'b'.repeat(30) + '\n'],
    ['https://example/mcp?codexpro_token=', 'c'.repeat(30) + '\n']
  ];
  for (const [head, tail] of pairs) {
    const lines = collect(createLineBufferedRedactor(), [head, tail]);
    assertNoFragment(lines, [tail.trim()]);
  }
}

// 1d. Complete single-chunk credential still redacted; benign text unchanged.
{
  const lines = collect(createLineBufferedRedactor(), [`token ${fixtureJwt}\n`, 'plain diagnostic line 42\n']);
  assert(!lines.join('\n').includes(fixtureJwt), 'whole-chunk JWT must be redacted');
  assert(lines.includes('plain diagnostic line 42'), 'benign line must survive unchanged');
}

// 1e. A child exiting mid-credential leaves a truncated JWT fragment; the
// flush path redacts the trailing credential-shaped fragment.
{
  const redactor = createLineBufferedRedactor();
  redactor.write(`partial eyJ${JWT_SEGMENTS[0].slice(3, 16)}`);
  const lines = redactor.flush();
  assertNoFragment(lines, [JWT_SEGMENTS[0].slice(3, 16)]);
  assert(lines.length === 1 && lines[0].includes('[REDACTED_SECRET]'), 'truncated fragment must be redacted');
}

// 1f. A chatty child that never emits a newline stays bounded.
{
  const redactor = createLineBufferedRedactor();
  const blob = 'x'.repeat(1024 * 1024 + 128);
  const lines = redactor.write(blob);
  assert(lines.length >= 1, 'over-cap pending text must be emitted, not buffered unboundedly');
  assert(!redactor.write('after\n').join('\n').includes('x'.repeat(64)), 'cap flush must reset the pending buffer');
}

// 1g. Mechanism witness for the corrected defect: applying the same patterns
// per raw chunk (pre-fix behavior) leaks the fragment that line buffering now
// catches. This documents why the reassembly exists, using the real pattern.
{
  const line = `Authorization: Bearer ${fixtureJwt}\n`;
  const perChunkJoined = redactForLog(line.slice(0, 30)) + redactForLog(line.slice(30));
  assert(perChunkJoined.includes(JWT_SEGMENTS[1]),
    'expected the pre-fix per-chunk application to leak the split JWT (mechanism witness)');
  console.log('[credential] chunk-boundary defect mechanism witnessed against per-chunk redaction');
}
console.log('[credential] launcher chunk-boundary redaction qualified');

// ---------------------------------------------------------------------------
// Part 2 — synthetic key-store lifecycle inside the owned fixture
// ---------------------------------------------------------------------------

const home = await fixtureDir('codexpro-credential-');
const keyFile = openAiRuntimeKeyFile(home);
const secretsDir = path.join(home, 'secrets');
const moduleUrl = new URL('openai-key-store.mjs', import.meta.url).href;
const VALUE_A = 'synthetic-key-VALUE_A-0123456789abcdef';
const VALUE_B = 'synthetic-key-VALUE_B-fedcba9876543210';
const VALUE_C = 'synthetic-key-VALUE_C-0000000000000000';
const childrenExit = [];

function runChild(script, args) {
  const result = spawnSync(process.execPath, ['--input-type=module', '-e', script, ...args], { encoding: 'utf8', timeout: 60000 });
  childrenExit.push(result);
  return result;
}

function listSecretsDir() {
  return fs.existsSync(secretsDir) ? fs.readdirSync(secretsDir) : [];
}

// Guarded unlink for the intentional junction witness (the owned fixture
// retains any surviving link, so the link must be verified and removed).
async function unlinkOwnedJunction(linkPath, expectedTarget) {
  const before = fs.lstatSync(linkPath, { bigint: true });
  assert(before.isSymbolicLink(), 'expected a reparse-point entry at the key path');
  const resolved = fs.realpathSync(linkPath);
  const expectedReal = fs.realpathSync(expectedTarget);
  assert.equal(resolved.toLowerCase(), expectedReal.toLowerCase(), 'junction must resolve to the owned fixture target');
  fs.unlinkSync(linkPath);
  let gone = false;
  try { fs.lstatSync(linkPath); } catch (error) { gone = error.code === 'ENOENT'; }
  assert(gone, 'junction removal must be verified');
}

try {
  // 2a. Save, resolve and exact content.
  const savedPath = saveOpenAiRuntimeKey(home, VALUE_A);
  assert.equal(savedPath, keyFile);
  assert.equal(fs.readFileSync(keyFile, 'utf8'), VALUE_A + '\n');
  const resolved = resolveOpenAiRuntimeKey(home);
  assert.equal(resolved.reference, `file:${keyFile}`);
  assert(!resolved.description.includes(VALUE_A), 'resolution description must not contain the value');

  // 2b. Windows ACL hardening is locale-independent via SDDL: the descriptor
  // is protected (no inherited ACEs), grants Full to Administrators and
  // SYSTEM, and never grants Everyone. Applies to the key file and directory.
  if (process.platform === 'win32') {
    // The native system executable: the PATH may resolve a POSIX whoami first
    // (Git Bash), which neither takes /user nor yields the domain identity.
    const systemWhoami = `${process.env.SystemRoot ?? 'C:\\Windows'}\\System32\\whoami.exe`;
    const whoami = spawnSync(systemWhoami, [], { encoding: 'utf8' });
    const identity = (whoami.stdout ?? '').trim();
    assert(identity, 'whoami identity needed for deny ACE case');
    // The current user's real SID (locale-independent); the ACL must grant it.
    const sidQuery = spawnSync(systemWhoami, ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8' });
    const sidMatch = /"(S-1-[^"]+)"/.exec(sidQuery.stdout ?? '');
    const userSid = sidMatch?.[1];
    assert(userSid, `whoami /user SID is required for the grant assertion: ${(sidQuery.stderr ?? '').slice(0, 200)}`);
    // Read the security descriptor via PowerShell Get-Acl with a minimal
    // environment: hosted CI environments were observed to break module
    // autoload through an inherited PSModulePath, so the system module path
    // is set explicitly and nothing else is inherited.
    const systemPowerShell = `${process.env.SystemRoot ?? 'C:\\Windows'}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
    const readSddl = (target) => {
      const query = spawnSync(systemPowerShell, ['-NoProfile', '-NonInteractive', '-Command', `(Get-Acl -LiteralPath '${target}').Sddl`], {
        encoding: 'utf8', timeout: 15000,
        env: { SystemRoot: process.env.SystemRoot ?? 'C:\\Windows', PATH: process.env.PATH ?? '', PSModulePath: `${process.env.SystemRoot ?? 'C:\\Windows'}\\System32\\WindowsPowerShell\\v1.0\Modules` }
      });
      assert.equal(query.status, 0, `Get-Acl must succeed for ${path.basename(target)}: ${(query.stderr ?? '').slice(0, 200)}`);
      const sddl = (query.stdout ?? '').trim();
      assert(sddl.includes('D:'), `unexpected Get-Acl SDDL for ${path.basename(target)}: ${sddl.slice(0, 160)}`);
      return sddl;
    };
    for (const target of [keyFile, secretsDir]) {
      const sddl = readSddl(target);
      assert(/D:[A-Z]*P/.test(sddl), `${path.basename(target)} descriptor must be protected (inheritance removed): ${sddl.slice(0, 200)}`);
      assert(/\(A;[A-Z;]*;FA;;;(BA|SY)\)/.test(sddl), `${path.basename(target)} must grant Full to Administrators/SYSTEM`);
      // The current user's ACE appears as its raw SID, its account name, or —
      // when the account is the local RID-500 administrator on a hosted image
      // — the SDDL `LA` (Local Administrator) abbreviation.
      const accountName = identity.includes('\\') ? identity.split('\\')[1] : identity;
      const localAdminAbbrev = userSid.endsWith('-500') && /\(A;[A-Z;]*;FA;;;LA\)/.test(sddl);
      assert(sddl.includes(userSid) || sddl.toLowerCase().includes(accountName.toLowerCase()) || localAdminAbbrev,
        `${path.basename(target)} must grant Full to the current user (${userSid} / ${accountName}); sddl=${sddl.slice(0, 400)}`);
      assert(!/\(A;[A-Z;]*;FA;;;(WD|BU)\)/.test(sddl), `${path.basename(target)} must not grant Everyone/Users: ${sddl.slice(0, 200)}`);
    }
  }

  // 2c. Concurrent rotation: two independent processes save different values
  // simultaneously; the final file is exactly one of them and no tmp debris.
  {
    const script = `import { saveOpenAiRuntimeKey } from ${JSON.stringify(moduleUrl)};\nsaveOpenAiRuntimeKey(process.argv[1], process.argv[2]);\n`;
    const results = [
      runChild(script, [home, VALUE_B]),
      runChild(script, [home, VALUE_C])
    ];
    for (const [index, result] of results.entries()) {
      assert.equal(result.status, 0, `rotation child ${index} must exit cleanly: ${result.stderr ?? ''}`);
    }
    const final = fs.readFileSync(keyFile, 'utf8').trim();
    assert([VALUE_B, VALUE_C].includes(final), `concurrent rotation must land on one saved value, got ${final.slice(0, 30)}...`);
    assert(!listSecretsDir().some(name => name.endsWith('.tmp')), 'no tmp file may survive a completed rotation');
  }

  // 2d. Interrupted persistence: a stale tmp file without the rename leaves
  // the previous key value intact and resolvable; the stale tmp survives
  // (recorded behavior: save cleans only its own tmp) inside the owned fixture.
  {
    const preStale = fs.readFileSync(keyFile, 'utf8').trim();
    const staleTmp = `${keyFile}.999999.deadbeef.tmp`;
    fs.writeFileSync(staleTmp, 'stale-synthetic\n');
    const during = resolveOpenAiRuntimeKey(home);
    assert.equal(during.reference, `file:${keyFile}`, 'stale tmp must not change resolution');
    assert.equal(fs.readFileSync(keyFile, 'utf8').trim(), preStale, 'key value unchanged by stale tmp');
    assert(fs.existsSync(staleTmp), 'stale tmp is retained for evidence inside the owned fixture');
  }

  // 2e. Linked or non-regular key files are refused. The junction witness is
  // Windows-only; POSIX uses a plain file symlink (no elevated privilege).
  {
    const junctionTarget = path.join(home, 'junction-target');
    fs.mkdirSync(junctionTarget);
    fs.rmSync(keyFile, { force: true });
    fs.symlinkSync(junctionTarget, keyFile, process.platform === 'win32' ? 'junction' : 'file');
    const linked = resolveOpenAiRuntimeKey(home);
    assert.equal(linked.reference, '', 'junction at the key path must not resolve');
    assert(linked.description.length > 0, 'refusal must carry a description');
    await unlinkOwnedJunction(keyFile, junctionTarget);

    fs.mkdirSync(keyFile); // directory at the key path
    const asDir = resolveOpenAiRuntimeKey(home);
    assert.equal(asDir.reference, '', 'directory at the key path must not resolve');
    fs.rmdirSync(keyFile);

    fs.writeFileSync(keyFile, '');
    const empty = resolveOpenAiRuntimeKey(home);
    assert.equal(empty.reference, '', 'empty key file must not resolve');
  }

  // 2f. Real OS permission interference: deny-DELETE on the current key file
  // blocks rename-away of that file (verified by control). A save under this
  // interference must still finish with a complete old-or-new value — never
  // empty, never missing — because replacement is atomic. A fully blocked
  // replacement is separately covered by the existing fault-injection
  // regression in the tunnel suite.
  if (process.platform === 'win32') {
    const whoami = spawnSync('whoami', [], { encoding: 'utf8' });
    const identity = (whoami.stdout ?? '').trim();
    const preValue = fs.readFileSync(keyFile, 'utf8').trim();
    const deny = spawnSync('icacls', [keyFile, '/deny', `${identity}:(D)`], { encoding: 'utf8' });
    assert.equal(deny.status, 0, 'icacls /deny must succeed');
    let renameAwayBlocked = false;
    try { fs.renameSync(keyFile, `${keyFile}.probe-move`); } catch { renameAwayBlocked = true; }
    assert(renameAwayBlocked, 'deny-DELETE must block rename-away of the key file (control)');
    let saveError = null;
    try { saveOpenAiRuntimeKey(home, VALUE_C); } catch (error) { saveError = error; }
    const afterValue = fs.readFileSync(keyFile, 'utf8').trim();
    assert(afterValue.length > 0, 'an interfered save must never leave the key file empty');
    assert([preValue, VALUE_C].includes(afterValue),
      `an interfered save must leave a complete old-or-new value, got ${afterValue.slice(0, 24)}...`);
    if (saveError) {
      const restore = spawnSync('icacls', [keyFile, '/remove:d', identity], { encoding: 'utf8' });
      assert.equal(restore.status, 0, 'deny ACE must be removable after a blocked replacement');
      console.log('[credential] deny-DELETE blocked the replacement; previous value preserved');
    } else {
      console.log('[credential] note: deny-DELETE blocked rename-away but not target replacement on this volume; final state is a complete new value');
    }
    const after = saveOpenAiRuntimeKey(home, VALUE_B);
    assert.equal(after, keyFile);
    assert.equal(fs.readFileSync(keyFile, 'utf8').trim(), VALUE_B, 'rotation must succeed after interference is cleared');
  }

  // 2g. Exposure surfaces: the command path reads from a non-TTY stream and
  // reports only the protected path; a spawned-process probe confirms the
  // value never appears in process arguments.
  {
    const chunks = [];
    const output = { write: (s) => { chunks.push(String(s)); } };
    await runOpenAiKeyCommand({
      homeDir: home,
      argv: ['save'],
      env: {},
      input: Readable.from(['synthetic-stdin-key-9f8e7d6c5b4a\n']),
      output
    });
    const joined = chunks.join('');
    assert(!joined.includes('synthetic-stdin-key'), 'command output must not contain the secret value');
    assert(/protected file/i.test(joined), 'command output must identify the protected path');

    // Runtime argv-exposure probe: a module-loader hook replaces the probe
    // child's node:child_process binding with a recording facade, so every
    // spawn the key-store performs is captured through its real call path.
    const registerModule = path.join(home, 'register-hook.mjs');
    const loaderModule = path.join(home, 'recorder-loader.mjs');
    const facadeModule = path.join(home, 'child-process-recorder.mjs');
    const probeModule = path.join(home, 'probe.mjs');
    fs.writeFileSync(registerModule, `import { register } from 'node:module';\nregister('./recorder-loader.mjs', import.meta.url);\n`);
    fs.writeFileSync(loaderModule, `const facadeUrl = new URL('./child-process-recorder.mjs', import.meta.url).href;\n` +
      `export async function resolve(specifier, context, next) {\n` +
      `  if (specifier === 'node:child_process' && context.parentURL !== facadeUrl) return { url: facadeUrl, shortCircuit: true };\n` +
      `  return next(specifier, context);\n` +
      `}\n`);
    fs.writeFileSync(facadeModule, `import * as real from 'node:child_process';\n` +
      `import fs from 'node:fs';\n` +
      `const recordPath = process.env.CODEXPRO_SPAWN_RECORD;\n` +
      `const spawned = [];\n` +
      `const record = (command, argv) => { if (!recordPath) return; spawned.push([String(command ?? ''), ...((argv ?? []).map(String))]); fs.writeFileSync(recordPath, JSON.stringify(spawned)); };\n` +
      `export const spawnSync = (...args) => { record(args[0], args[1]); return real.spawnSync(...args); };\n` +
      `export const spawn = (...args) => { record(args[0], args[1]); return real.spawn(...args); };\n` +
      `export * from 'node:child_process';\n`);
    fs.writeFileSync(probeModule, `const { saveOpenAiRuntimeKey } = await import(process.argv[3]);\n` +
      `await saveOpenAiRuntimeKey(process.argv[2], 'synthetic-argv-secret-9876543210');\n`);
    const record = path.join(home, 'spawn-record.json');
    const probe = spawnSync(process.execPath, ['--import', pathToFileURL(registerModule).href, probeModule, home, moduleUrl], {
      encoding: 'utf8', timeout: 60000,
      env: { ...process.env, CODEXPRO_SPAWN_RECORD: record }
    });
    childrenExit.push(probe);
    assert.equal(probe.status, 0, `exposure probe child must exit cleanly: ${probe.stderr ?? ''}`);
    if (process.platform === 'win32') {
      const spawnedArgv = fs.readFileSync(record, 'utf8');
      assert(!spawnedArgv.includes('synthetic-argv-secret'), 'the secret value must never appear in process arguments');
      assert(spawnedArgv.includes('icacls'), 'ACL hardening must be observed on the record path');
    } else {
      // POSIX key storage hardens permissions with chmod, never a spawned
      // process, so there is no argv surface at all: the record stays absent
      // (or empty) and the value must not appear anywhere if a spawn occurred.
      const spawnedArgv = fs.existsSync(record) ? fs.readFileSync(record, 'utf8') : '[]';
      assert(!spawnedArgv.includes('synthetic-argv-secret'), 'the secret value must never appear in process arguments');
      assert(JSON.parse(spawnedArgv).length === 0, 'POSIX key storage must not spawn processes during save');
    }
  }

  // 2h. Final state: resolvable, no unexpected tmp debris (the documented
  // stale evidence tmp from 2d is the only tolerated extra), children observed.
  const finalResolved = resolveOpenAiRuntimeKey(home);
  assert.equal(finalResolved.reference, `file:${keyFile}`);
  const remainingTmp = listSecretsDir().filter(name => name.endsWith('.tmp'));
  assert(remainingTmp.every(name => name.includes('.999999.deadbeef.')),
    `only the documented stale evidence tmp may remain, found: ${remainingTmp.join(', ')}`);
  for (const [index, child] of childrenExit.entries()) {
    assert.equal(child.status, 0, `synthetic child ${index} must be observed exiting cleanly`);
  }
  console.log('[credential] synthetic key-store lifecycle qualified (save/ACL/concurrency/interruption/links/permissions/exposure)');
} finally {
  // The junction case must never leak into the owned fixture cleanup: any
  // surviving link retains the whole fixture. Verify and unlink if present.
  try {
    if (fs.existsSync(keyFile)) {
      const stat = fs.lstatSync(keyFile);
      if (stat.isSymbolicLink()) {
        fs.unlinkSync(keyFile);
        console.log('[credential] removed surviving fixture link before cleanup');
      }
    }
  } catch (error) {
    console.error('[credential] fixture link cleanup could not be verified: ' + (error instanceof Error ? error.message : String(error)));
  }
}
console.log('credential protection smoke passed');
