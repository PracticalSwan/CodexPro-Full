// Run-owned fixtures for the smoke suites. Every directory is created here with its canonical
// path and filesystem identity, then removed when the process exits, whether the suite passed,
// failed or was interrupted. Nothing is deleted by name, age or prefix: a directory that no
// longer matches the identity recorded at creation is retained and reported instead. Removal is
// descendant-safe: before deleting, the fixture's whole tree is re-validated with a bounded
// readdir/lstat walk (at most 20,000 entries and 5,000 ms per fixture; a tree past either bound
// is retained whole with "tree too large to validate" instead of being deleted unverified), and
// a symbolic link or junction anywhere in the tree retains the fixture whole, reported with the
// first offending fixture-relative path, because a link makes recursive deletion ambiguous.
// rmSync still unlinks contained links without following them: the walk exists to report the
// ambiguity fail-closed, never to follow it.
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";

const equalPath = (a, b) => process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
const parent = fs.realpathSync.native(os.tmpdir());
const owned = new Map();
let installed = false;

function identity(stat) {
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.ino === 0n) throw new Error("not a plain directory with a filesystem identity");
  return { dev: stat.dev, ino: stat.ino, birth: stat.birthtimeNs };
}
function inspectSync(dir) {
  if (!equalPath(fs.realpathSync.native(dir), dir)) throw new Error("path is linked or noncanonical");
  return identity(fs.lstatSync(dir, { bigint: true }));
}
async function inspect(dir) {
  if (!equalPath(await fsp.realpath(dir), dir)) throw new Error("path is linked or noncanonical");
  return identity(await fsp.lstat(dir, { bigint: true }));
}
const same = (a, b) => a.dev === b.dev && a.ino === b.ino && a.birth === b.birth;
const parentIdentity = inspectSync(parent);

// Bounds for the exit hook's whole-tree validation: at most 20,000 entries and
// 5,000 ms per fixture tree. A tree past either bound cannot be validated
// cheaply, so it is retained whole ("tree too large to validate") rather than
// removed unverified — fail closed. setFixtureValidationLimits() exists only so
// tests can shrink the bounds; production callers never need it.
const treeWalkBounds = { maxEntries: 20000, budgetMs: 5000 };

/** Shrink the bounded whole-tree validation limits (testing only). */
export function setFixtureValidationLimits({ maxEntries, budgetMs } = {}) {
  if (maxEntries !== undefined) {
    if (!Number.isInteger(maxEntries) || maxEntries < 1) throw new Error("tree walk entry bound must be a positive integer");
    treeWalkBounds.maxEntries = maxEntries;
  }
  if (budgetMs !== undefined) {
    if (!Number.isInteger(budgetMs) || budgetMs < 1) throw new Error("tree walk time bound must be a positive integer of milliseconds");
    treeWalkBounds.budgetMs = budgetMs;
  }
}

// Bounded walk of a whole fixture tree, counting the fixture root and every
// child entry. Every entry is lstat'ed once and never followed: the first
// symbolic link or junction anywhere in the tree stops the walk and is reported
// with its fixture-relative path (depth-1 entries keep the historical
// "top-level link <name>" wording). Entries that vanish mid-scan are skipped;
// any other stat or readdir failure fails the tree closed.
function scanTreeForLinks(root) {
  const deadline = Date.now() + treeWalkBounds.budgetMs;
  let visited = 0;
  const bounded = () => {
    if (visited >= treeWalkBounds.maxEntries) {
      throw new Error(`tree too large to validate: more than ${treeWalkBounds.maxEntries} entries`);
    }
    if ((visited & 255) === 0 && Date.now() > deadline) {
      throw new Error(`tree too large to validate: validation exceeded ${treeWalkBounds.budgetMs}ms`);
    }
  };
  const walk = (abs, rel) => {
    bounded();
    visited += 1;
    let names;
    try { names = fs.readdirSync(abs); }
    catch (error) { if (error.code === "ENOENT") return; throw error; }
    for (const name of names) {
      bounded();
      visited += 1;
      const childRel = rel === "" ? name : `${rel}/${name}`;
      let stat;
      try { stat = fs.lstatSync(path.join(abs, name)); }
      catch (error) { if (error.code === "ENOENT") continue; throw error; }
      if (stat.isSymbolicLink()) {
        throw new Error(rel === "" ? `top-level link ${name}` : `nested link at ${childRel}`);
      }
      if (stat.isDirectory()) walk(path.join(abs, name), childRel);
    }
  };
  walk(root, "");
}

function install() {
  if (installed) return;
  installed = true;
  for (const [signal, code] of [["SIGINT", 130], ["SIGBREAK", 130], ["SIGTERM", 143], ["SIGHUP", 129]]) {
    process.once(signal, () => process.exit(code));
  }
  process.once("exit", (code) => {
    let removed = 0;
    const retained = [];
    for (const [dir, created] of [...owned].reverse()) {
      owned.delete(dir);
      try {
        if (!same(inspectSync(parent), parentIdentity)) throw new Error("temporary parent identity changed");
        let current;
        try { current = inspectSync(dir); } catch (error) { if (error.code === "ENOENT") continue; throw error; }
        if (!same(current, created)) throw new Error("directory identity changed");
        // Descendant-safe pre-validation: the whole fixture tree is walked with a
        // bounded readdir/lstat sweep; a link anywhere in it makes recursive
        // deletion ambiguous, so the fixture is retained whole and reported
        // instead of risking a traversal out of its own tree. rmSync would still
        // unlink such links without following them: the walk exists to report the
        // ambiguity fail-closed, not because removal would follow it.
        scanTreeForLinks(dir);
        // Recursive removal never follows a link: the link itself is removed, not its target.
        fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
        removed += 1;
      } catch (error) {
        retained.push(`${path.basename(dir)}: ${error.message}`);
      }
    }
    // Retained fixtures fail a green suite without masking its original failure.
    if (retained.length && code === 0) process.exitCode = 1;
    if (removed || retained.length) {
      console.error(`[fixtures] removed=${removed} retained=${retained.length}${retained.length ? " " + retained.join("; ") : ""}`);
    }
  });
}

/** Create a unique fixture directory under the canonical temporary directory. */
export async function fixtureDir(prefix = "codexpro-fixture-") {
  if (!/^codexpro-[A-Za-z0-9-]*-$/.test(prefix)) throw new Error("fixture prefix must look like codexpro-<name>-");
  if (!same(inspectSync(parent), parentIdentity)) throw new Error("temporary parent identity changed");
  const dir = await fsp.mkdtemp(path.join(parent, prefix));
  owned.set(dir, await inspect(dir));
  install();
  return dir;
}

/** Remove one intentional, task-owned test symlink without following its target. */
export async function removeFixtureLink(root, relative, expectedTarget) {
  const created = owned.get(root);
  if (!created || !same(inspectSync(parent), parentIdentity) || !same(inspectSync(root), created)) throw new Error("fixture identity changed");
  const parts = relative.split("/");
  if (path.isAbsolute(relative) || relative.includes("\\") || parts.some(part => !part || part === "." || part === "..")) throw new Error("invalid fixture link path");
  let directory = root;
  for (const part of parts.slice(0, -1)) {
    directory = path.join(directory, part);
    inspectSync(directory);
  }
  const directoryIdentity = inspectSync(directory);
  const link = path.join(directory, parts.at(-1));
  const before = await fsp.lstat(link, { bigint: true });
  if (!before.isSymbolicLink() || before.ino === 0n || await fsp.readlink(link) !== expectedTarget) throw new Error("unexpected fixture link");
  if (!same(inspectSync(root), created) || !same(inspectSync(parent), parentIdentity) || !same(inspectSync(directory), directoryIdentity)) throw new Error("fixture identity changed before unlink");
  const current = await fsp.lstat(link, { bigint: true });
  if (!current.isSymbolicLink() || current.dev !== before.dev || current.ino !== before.ino || current.birthtimeNs !== before.birthtimeNs) throw new Error("fixture link identity changed");
  await fsp.unlink(link);
  const remaining = await fsp.lstat(link).catch(error => { if (error.code === "ENOENT") return null; throw error; });
  if (remaining) throw new Error("fixture link removal not verified");
}

/** Record that a fixture directory was already removed by the suite itself. */
export function forgetFixture(dir) {
  owned.delete(dir);
}
