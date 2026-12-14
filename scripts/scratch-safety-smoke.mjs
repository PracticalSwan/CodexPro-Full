import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { createScratch, previewScratch, removeScratch, ScratchRegistry } from '../dist/scratchSafety.js';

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
const realRmdir = fs.rmdir.bind(fs);
let injected = false;
fs.rmdir = (target, options) => {
  if (!injected && String(target) === racedDirectory) {
    injected = true;
    fs.writeFile(path.join(racedDirectory, 'late-flush.json'), '{"phase":"starting"}', { flag: 'wx' }).catch(() => {});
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
  await assert.rejects(fs.lstat(raced.root), { code: 'ENOENT' }, 'the late-writer race must still end with the scratch fully removed');
} finally {
  fs.rmdir = realRmdir;
}
console.log('owned scratch safety smoke passed');
