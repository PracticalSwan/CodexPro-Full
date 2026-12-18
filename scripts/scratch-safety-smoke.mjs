import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { createScratch, assertReceipt, previewScratch, removeScratch, ScratchRegistry } from '../dist/scratchSafety.js';

const registry = new ScratchRegistry();
const artifact = await registry.create('workspace-a');
await fs.mkdir(path.join(artifact.path, 'nested'));
await fs.writeFile(path.join(artifact.path, 'nested', 'file.txt'), 'owned fixture', { flag: 'wx' });
await assert.rejects(registry.use('workspace-b', artifact.id, true), /Unknown, unavailable/);
assert.equal((await registry.use('workspace-a', artifact.id, false)).files, 1);
assert.equal((await registry.use('workspace-a', artifact.id, true)).removed, true);
await assert.rejects(fs.lstat(artifact.path), { code: 'ENOENT' });
await assert.rejects(registry.use('workspace-a', artifact.id, true), /Unknown, unavailable/);

const outer = await createScratch();
const protectedFixture = await createScratch();
const marker = path.join(protectedFixture.root, 'marker.txt');
await fs.writeFile(marker, 'keep', { flag: 'wx' });
const local = path.join(outer.root, 'local.txt');
await fs.writeFile(local, 'keep until validated', { flag: 'wx' });
const link = path.join(outer.root, 'linked-directory');
let linkCreated = false;
try {
  await fs.symlink(protectedFixture.root, link, process.platform === 'win32' ? 'junction' : 'dir');
  linkCreated = true;
  await assert.rejects(removeScratch(outer), /Scratch safety/);
  assert.equal(await fs.readFile(local, 'utf8'), 'keep until validated');
  assert.equal(await fs.readFile(marker, 'utf8'), 'keep');
} finally {
  if (linkCreated) {
    const info = await fs.lstat(link);
    assert(info.isSymbolicLink());
    await fs.unlink(link);
  }
  await removeScratch(outer);
  await removeScratch(protectedFixture);
}
await assert.rejects(fs.lstat(outer.root), { code: 'ENOENT' });
await assert.rejects(fs.lstat(protectedFixture.root), { code: 'ENOENT' });

const changed = await createScratch();
const moved = changed.root + '-moved';
await fs.rename(changed.root, moved);
let replacement;
try {
  await fs.mkdir(changed.root);
  replacement = await fs.lstat(changed.root, { bigint: true });
  await assert.rejects(previewScratch(changed), /identity changed/);
  await assert.rejects(removeScratch(changed), /identity changed/);
  assert((await fs.lstat(changed.root)).isDirectory());
} finally {
  if (replacement) {
    const now = await fs.lstat(changed.root, { bigint: true });
    assert(now.isDirectory() && !now.isSymbolicLink() && now.dev === replacement.dev && now.ino === replacement.ino && now.birthtimeNs === replacement.birthtimeNs);
    await fs.rmdir(changed.root);
  }
  await fs.rename(moved, changed.root);
  await removeScratch(changed);
}
const health = await createScratch();
try {
  await fs.writeFile(path.join(health.root,'health.url'),'http://127.0.0.1:1');
  await fs.writeFile(path.join(health.root,'unexpected.txt'),'retained');
  await assert.rejects(removeScratch(health,['health.url']),/unexpected scratch contents/);
  assert.equal(await fs.readFile(path.join(health.root,'health.url'),'utf8'),'http://127.0.0.1:1');
  assert.equal(await fs.readFile(path.join(health.root,'unexpected.txt'),'utf8'),'retained');
} finally {
  // Both entries are explicitly test-owned.
  await removeScratch(health,['health.url','unexpected.txt']);
}
await assert.rejects(fs.lstat(health.root),{code:'ENOENT'});
// A fixture writer for the disposable scratch can flush after inventory and
// repopulate a directory before its rmdir: the cleanup must absorb the late
// writer with a bounded re-sweep (identity checks re-run on every pass) and
// remove the late file with everything else.
const raced = await createScratch();
const racedDirectory = path.join(raced.root, 'home', 'runtime');
await fs.mkdir(racedDirectory, { recursive: true });
await fs.writeFile(path.join(racedDirectory, 'early.txt'), 'owned early file', { flag: 'wx' });
const realRmdir = fs.rmdir.bind(fs);
let injected = false;
fs.rmdir = async (target, options) => {
  if (!injected && String(target) === racedDirectory) {
    injected = true;
    await fs.writeFile(path.join(racedDirectory, 'late-flush.json'), '{"phase":"starting"}', { flag: 'wx' });
    const error = new Error('directory not empty, rmdir');
    error.code = 'ENOTEMPTY';
    error.syscall = 'rmdir';
    error.path = String(target);
    return Promise.reject(error);
  }
  return realRmdir(target, options);
};
try {
  const cleaned = await removeScratch(raced);
  assert.ok(injected, 'the ENOTEMPTY injection never fired');
  assert.equal(cleaned.removed, true);
  assert.equal(cleaned.entries, 5, 'count all successful removals, including the earlier pass');
  await assert.rejects(fs.lstat(raced.root), { code: 'ENOENT' }, 'the late-writer race must still end with the scratch fully removed');
} finally {
  fs.rmdir = realRmdir;
}
// A retry must never adopt a replaced object at a previously inventoried path.
// Fault injection is local to this test-owned tree and does not run shell commands.
const retryOwned = await createScratch();
const retryDir = path.join(retryOwned.root, 'original');
const movedDir = path.join(retryOwned.root, 'moved-original');
await fs.mkdir(retryDir);
const retryRmdir = fs.rmdir;
let replaced = false;
try {
  fs.rmdir = async (target, options) => {
    if (!replaced && String(target) === retryDir) {
      replaced = true;
      await fs.rename(retryDir, movedDir);
      await fs.mkdir(retryDir);
      await fs.writeFile(path.join(retryDir, 'replacement.txt'), 'replacement witness', { flag: 'wx' });
      throw Object.assign(new Error('injected directory change'), { code: 'ENOTEMPTY' });
    }
    return retryRmdir(target, options);
  };
  await assert.rejects(removeScratch(retryOwned), /identity changed|replaced/, 'retry must retain a replaced object instead of repinning it');
  assert.equal(replaced, true);
  assert.equal(await fs.readFile(path.join(retryDir, 'replacement.txt'), 'utf8'), 'replacement witness');
  assert((await fs.lstat(movedDir)).isDirectory());
} finally {
  fs.rmdir = retryRmdir;
  // The test owns both synthetic directories. Verify the remaining exact tree
  // before a separate test-fixture cleanup; do not resume the failed operation.
  const remaining = await fs.lstat(retryOwned.root).catch(e => { if (e.code === 'ENOENT') return null; throw e; });
  if (remaining) {
    assert.deepEqual((await fs.readdir(retryOwned.root)).sort(), ['moved-original', 'original']);
    assert.deepEqual(await fs.readdir(movedDir), []);
    assert.deepEqual(await fs.readdir(retryDir), ['replacement.txt']);
    assert.equal(await fs.readFile(path.join(retryDir, 'replacement.txt'), 'utf8'), 'replacement witness');
    await removeScratch(retryOwned);
  }
}

// Registry failures retain read-only inspection but must not silently authorize
// a fresh destructive pass. Use an outer receipt so fixture teardown is independent.
const lifecycle = await createScratch();
const tempKeys = ['TMPDIR', 'TEMP', 'TMP'];
const savedTemps = Object.fromEntries(tempKeys.map(key => [key, process.env[key]]));
const lifecycleRegistry = new ScratchRegistry();
let retainedArtifact;
try {
  for (const key of tempKeys) process.env[key] = lifecycle.root;
  retainedArtifact = await lifecycleRegistry.create('lifecycle-workspace');
  assert.equal(path.dirname(retainedArtifact.path), lifecycle.root);
  const file = path.join(retainedArtifact.path, 'original.txt');
  await fs.writeFile(file, 'test witness', { flag: 'wx' });
  // An overlapping read or removal cannot race the live receipt's preview.
  const realOpenDir = fs.opendir;
  let entered, release;
  const opened = new Promise(resolve => { entered = resolve; });
  const resume = new Promise(resolve => { release = resolve; });
  let pendingPreview;
  try {
    fs.opendir = async (target, options) => {
      if (String(target) === retainedArtifact.path) { entered(); await resume; }
      return realOpenDir(target, options);
    };
    pendingPreview = lifecycleRegistry.use('lifecycle-workspace', retainedArtifact.id, false);
    await Promise.race([opened, pendingPreview.then(() => { throw new Error('preview did not enter inventory'); })]);
    await assert.rejects(lifecycleRegistry.use('lifecycle-workspace', retainedArtifact.id, true), /busy/);
  } finally {
    release();
    fs.opendir = realOpenDir;
    if (pendingPreview) assert.equal((await pendingPreview).files, 1);
  }
  const staleRegistry = new ScratchRegistry();
  await assert.rejects(staleRegistry.use('lifecycle-workspace', retainedArtifact.id, false), /Unknown, unavailable/);
  await assert.rejects(staleRegistry.use('lifecycle-workspace', retainedArtifact.id, true), /Unknown, unavailable/);
  const realRemoveDir = fs.rmdir;
  try {
    fs.rmdir = async (target, options) => {
      if (String(target) === retainedArtifact.path) throw Object.assign(new Error('injected cleanup interruption'), { code: 'EIO' });
      return realRemoveDir(target, options);
    };
    await assert.rejects(lifecycleRegistry.use('lifecycle-workspace', retainedArtifact.id, true), /injected cleanup interruption/);
  } finally { fs.rmdir = realRemoveDir; }
  assert.deepEqual(await fs.readdir(retainedArtifact.path), []);
  const retained = await lifecycleRegistry.use('lifecycle-workspace', retainedArtifact.id, false);
  assert.equal(retained.state, 'retained');
  assert.equal(retained.entries, 1);
  assert.equal(retained.files, 0);
  await assert.rejects(lifecycleRegistry.use('lifecycle-workspace', retainedArtifact.id, true), /reviewed recovery|retained/);
  assert.deepEqual(await fs.readdir(retainedArtifact.path), []);
  await assert.rejects(lifecycleRegistry.use('other-workspace', retainedArtifact.id, false), /Unknown, unavailable/);
} finally {
  for (const key of tempKeys) {
    if (savedTemps[key] === undefined) delete process.env[key];
    else process.env[key] = savedTemps[key];
  }
  if (retainedArtifact) {
    assert.deepEqual(await fs.readdir(lifecycle.root), [path.basename(retainedArtifact.path)]);
    assert.deepEqual(await fs.readdir(retainedArtifact.path), []);
  }
  await removeScratch(lifecycle);
}
// Hardlinks are not ordinary owned file objects; a refused cleanup preserves
// both aliases. Only tear down the intentional fixture link after revalidation.
const linked = await createScratch();
const hardSource = path.join(linked.root, 'source.txt');
const hardAlias = path.join(linked.root, 'alias.txt');
let createdHardlink = false;
try {
  await fs.writeFile(hardSource, 'hardlink witness', { flag: 'wx' });
  const sourceIdentity = await fs.lstat(hardSource, { bigint: true });
  await fs.link(hardSource, hardAlias);
  createdHardlink = true;
  await assert.rejects(previewScratch(linked), /link or unsupported/);
  await assert.rejects(removeScratch(linked), /link or unsupported/);
  assert.equal(await fs.readFile(hardSource, 'utf8'), 'hardlink witness');
  assert.equal(await fs.readFile(hardAlias, 'utf8'), 'hardlink witness');
  await assertReceipt(linked);
  const a = await fs.lstat(hardSource, { bigint: true });
  const b = await fs.lstat(hardAlias, { bigint: true });
  for (const v of [a,b]) {
    assert(v.isFile() && !v.isSymbolicLink() && v.nlink === 2n &&
      v.dev === sourceIdentity.dev && v.ino === sourceIdentity.ino && v.birthtimeNs === sourceIdentity.birthtimeNs);
  }
  await fs.unlink(hardAlias);
  createdHardlink = false;
  assert.equal((await fs.lstat(hardSource, { bigint: true })).nlink, 1n);
  await assert.rejects(fs.lstat(hardAlias), { code: 'ENOENT' });
  await assert.rejects(removeScratch({...linked, root: linked.parent}), /containment/);
  await assert.rejects(removeScratch({...linked, root: 'codexpro-scratch-relative'}), /containment/);
  assert.equal(await fs.readFile(hardSource, 'utf8'), 'hardlink witness');
} finally {
  // On a failed identity check retain rather than unlink an ambiguous alias.
  if (!createdHardlink) await removeScratch(linked, ['source.txt']);
}
// Recovery inspection must be read-only even for a matching temp prefix.
// The child mutation tripwire makes the red test safe against the legacy
// helper: it observes an attempted rmSync without actually deleting anything.
const recovery = await createScratch();
try {
  const { spawnSync } = await import('node:child_process');
  const witness = path.join(recovery.root, 'witness.txt');
  await fs.writeFile(witness, 'recovery evidence', { flag: 'wx' });
  const before = await fs.lstat(witness, { bigint: true });
  const trap = 'data:text/javascript,' + encodeURIComponent('import fs from "node:fs"; fs.rmSync = () => { throw new Error("mutation tripwire: rmSync"); };');
  const run = (...args) => spawnSync(process.execPath, ['--import', trap, 'scripts/temp-fixture-maintenance.mjs', ...args], { encoding: 'utf8', timeout: 15000, windowsHide: true });
  const inspected = run('--inspect', recovery.root);
  assert.equal(inspected.status, 0, inspected.stdout + inspected.stderr);
  const record = JSON.parse(inspected.stdout.trim());
  assert.equal(record.ownership, 'unverified');
  assert.equal(record.mutation_authority, false);
  assert.equal(record.native_inventory_complete, false);
  assert.equal(record.files, 1);
  assert.equal(record.entries, 2);
  const legacy = run(recovery.root);
  assert.notEqual(legacy.status, 0);
  assert.doesNotMatch(legacy.stdout + legacy.stderr, /mutation tripwire/);
  assert.equal(await fs.readFile(witness, 'utf8'), 'recovery evidence');
  const after = await fs.lstat(witness, { bigint: true });
  assert.equal(after.ino, before.ino);
  assert.equal(after.dev, before.dev);
  assert.equal(after.birthtimeNs, before.birthtimeNs);
  assert.equal(after.mtimeNs, before.mtimeNs);
} finally {
  await removeScratch(recovery, ['witness.txt']);
}
// Actual process exit: the parent owns the enclosing fixture, not the
// child's stale registry receipt. The next process has no old authority.
const restart = await createScratch();
try {
  const { spawnSync } = await import('node:child_process');
  const env = { ...process.env, TMPDIR: restart.root, TEMP: restart.root, TMP: restart.root };
  const launch = (source, args = []) => spawnSync(process.execPath, ['--input-type=module', '-e', source, ...args], { env, encoding: 'utf8', timeout: 15000, windowsHide: true });
  const created = launch(`import { ScratchRegistry } from './dist/scratchSafety.js'; import fs from 'node:fs/promises'; import path from 'node:path'; const registry = new ScratchRegistry(); const artifact = await registry.create('restart-fixture'); await fs.writeFile(path.join(artifact.path, 'witness.txt'), 'restart witness', {flag:'wx'}); console.log(JSON.stringify(artifact));`);
  assert.equal(created.status, 0, created.stderr);
  const artifact = JSON.parse(created.stdout);
  assert.equal(path.dirname(artifact.path), restart.root);
  assert.equal(await fs.readFile(path.join(artifact.path, 'witness.txt'), 'utf8'), 'restart witness');
  const before = await fs.lstat(artifact.path, {bigint:true});
  const restarted = launch(`import assert from 'node:assert/strict'; import { ScratchRegistry } from './dist/scratchSafety.js'; const registry = new ScratchRegistry(); for (const remove of [false,true]) await assert.rejects(registry.use('restart-fixture', process.argv[1], remove), /Unknown, unavailable/); console.log('stale receipt rejected');`, [artifact.id]);
  assert.equal(restarted.status, 0, restarted.stdout + restarted.stderr);
  assert.match(restarted.stdout, /stale receipt rejected/);
  const inspected = spawnSync(process.execPath, ['scripts/temp-fixture-maintenance.mjs','--inspect',artifact.path], {env,encoding:'utf8',timeout:15000,windowsHide:true});
  assert.equal(inspected.status, 0, inspected.stdout + inspected.stderr);
  const report = JSON.parse(inspected.stdout);
  assert.equal(report.mutation_authority, false);
  assert.equal(report.ownership, 'unverified');
  assert.equal(report.files, 1);
  const after = await fs.lstat(artifact.path, {bigint:true});
  assert.equal(after.ino, before.ino);
  assert.equal(after.dev, before.dev);
  assert.equal(after.birthtimeNs, before.birthtimeNs);
  assert.deepEqual(await fs.readdir(restart.root), [path.basename(artifact.path)]);
  assert.deepEqual(await fs.readdir(artifact.path), ['witness.txt']);
  assert.equal(await fs.readFile(path.join(artifact.path, 'witness.txt'), 'utf8'), 'restart witness');
} finally {
  // Only the original enclosing receipt owns this test tree. No stale child
  // receipt is restored or reconstructed from the inspection result.
  await removeScratch(restart);
}
console.log('owned scratch safety smoke passed');
