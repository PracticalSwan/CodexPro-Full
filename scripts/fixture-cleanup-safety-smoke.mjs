// Evidence suite for descendant-safe fixture cleanup.
//
// Proves, with real child processes, real filesystem state and real exit codes:
//  (a) a helper-owned fixture containing a TOP-LEVEL link (junction on Windows)
//      pointing outside the fixture is retained whole and reported
//      (`top-level link <entry>`) with exit code 1, the outside target surviving
//      untouched, and the recorded identity unchanged;
//  (b) a plain helper-owned fixture is still removed at child exit;
//  (c) a DEEPER junction pointing outside the fixture also fails the tree
//      closed: retained whole, reported with the offending fixture-relative
//      path (`nested link at <relative path>`), exit code 1, outside target
//      intact and identity unchanged; and the maintenance script refuses a
//      non-temporary path, a symlinked directory and a non-codexpro name while
//      touching nothing;
//  (d) the maintenance script removes an exact identity-verified fixture
//      directory of its own, unlinks a contained link and leaves the outside
//      target intact;
//  (e) a deep plain tree (500 nested/flat files) is still removed normally,
//      far below the whole-tree validation bounds;
//  (f) a tree past the whole-tree validation entry bound is retained with the
//      "tree too large to validate" reason instead of being deleted unverified
//      (bounds shrunk for the test via the helper's exported test option).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { fixtureDir, forgetFixture } from "./smoke-fixtures.mjs";

const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
const helperPath = path.join(scriptsDir, "smoke-fixtures.mjs");
const maintenancePath = path.join(scriptsDir, "temp-fixture-maintenance.mjs");
const repoRoot = path.dirname(scriptsDir);
const linkType = process.platform === "win32" ? "junction" : "dir";

const equalPath = (a, b) => process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
const sameIdentity = (stat, recorded) =>
  stat.dev === recorded.dev && stat.ino === recorded.ino && stat.birthtimeNs === recorded.birth;
const captureIdentity = (p) => {
  const stat = fs.lstatSync(p, { bigint: true });
  return { dev: stat.dev, ino: stat.ino, birth: stat.birthtimeNs };
};

// Spawned by this suite: creates one helper-owned fixture, shapes it per mode,
// records its identity in a manifest, then exits so the helper's exit hook makes
// the descendant-safe removal decision in its own process.
const CHILD_SOURCE = [
  '// Spawned by fixture-cleanup-safety-smoke.mjs: creates one helper-owned fixture,',
  '// shapes it per mode, records its identity in a manifest, then exits so the',
  "// helper's exit hook makes the descendant-safe removal decision.",
  'import fs from "node:fs";',
  'import path from "node:path";',
  'import { pathToFileURL } from "node:url";',
  'const [helperPath, mode, manifestPath, outsideTarget, extra] = process.argv.slice(2);',
  'if (!helperPath || !mode || !manifestPath) throw new Error("usage: safety-child <helper> <mode> <manifest> [outsideTarget] [extra]");',
  'const { fixtureDir, setFixtureValidationLimits } = await import(pathToFileURL(helperPath).href);',
  'const dir = await fixtureDir("codexpro-safety-child-");',
  'const stat = fs.lstatSync(dir, { bigint: true });',
  'fs.writeFileSync(manifestPath, JSON.stringify({ fixture: dir, mode, dev: String(stat.dev), ino: String(stat.ino), birth: String(stat.birthtimeNs) }) + "\\n");',
  'if (mode === "toplevel-link") {',
  '  fs.mkdirSync(path.join(dir, "project"));',
  '  fs.mkdirSync(path.join(dir, "state"));',
  '  fs.symlinkSync(outsideTarget, path.join(dir, "outside"), process.platform === "win32" ? "junction" : "dir");',
  '} else if (mode === "nested-link") {',
  '  fs.mkdirSync(path.join(dir, "project", "nested"), { recursive: true });',
  '  fs.writeFileSync(path.join(dir, "project", "nested", "keep.txt"), "nested content\\n");',
  '  fs.symlinkSync(outsideTarget, path.join(dir, "project", "nested", "escape"), process.platform === "win32" ? "junction" : "dir");',
  '} else if (mode === "plain") {',
  '  fs.mkdirSync(path.join(dir, "project"));',
  '  fs.writeFileSync(path.join(dir, "project", "sample.txt"), "sample\\n");',
  '  fs.mkdirSync(path.join(dir, "state"));',
  '  fs.writeFileSync(path.join(dir, "state", "state.txt"), "state\\n");',
  '} else if (mode === "deep-tree") {',
  '  for (let d = 0; d < 10; d += 1) {',
  '    fs.mkdirSync(path.join(dir, "branch", `part-${d}`), { recursive: true });',
  '    for (let i = 0; i < 50; i += 1) fs.writeFileSync(path.join(dir, "branch", `part-${d}`, `file-${String(i).padStart(3, "0")}.txt`), `payload ${d}-${i}\\n`);',
  '  }',
  '} else if (mode === "cap-tree") {',
  '  const cap = Number(extra);',
  '  if (!Number.isInteger(cap) || cap < 1) throw new Error("cap-tree requires a positive integer entry bound");',
  '  setFixtureValidationLimits({ maxEntries: cap });',
  '  fs.mkdirSync(path.join(dir, "many"));',
  '  for (let i = 0; i < cap + 20; i += 1) fs.writeFileSync(path.join(dir, "many", `file-${String(i).padStart(3, "0")}.txt`), "payload\\n");',
  '} else {',
  '  throw new Error(`unknown child mode ${mode}`);',
  '}',
  'process.exit(0);',
].join("\n");

const workspace = await fixtureDir("codexpro-cleanup-safety-");
const workspaceIdentity = captureIdentity(workspace);
let retainedFixture = null;
let retainedIdentity = null;
const cleanupFailures = [];
let succeeded = false;
const PROBE = "outside probe payload\n";

try {
  assert.ok(equalPath(fs.realpathSync.native(workspace), workspace), "suite workspace is canonical");
  const workspaceRel = path.relative(fs.realpathSync.native(os.tmpdir()), fs.realpathSync.native(workspace));
  assert.ok(workspaceRel !== "" && !workspaceRel.startsWith("..") && !path.isAbsolute(workspaceRel), "suite workspace lives under the canonical temp root");

  const outside = path.join(workspace, "outside-target");
  fs.mkdirSync(outside);
  const probePath = path.join(outside, "probe.txt");
  fs.writeFileSync(probePath, PROBE);

  const childPath = path.join(workspace, "safety-child.mjs");
  fs.writeFileSync(childPath, CHILD_SOURCE);

  const runChild = (mode, manifestPath, extra) =>
    spawnSync(
      process.execPath,
      extra === undefined ? [childPath, helperPath, mode, manifestPath, outside] : [childPath, helperPath, mode, manifestPath, outside, extra],
      { encoding: "utf8" }
    );
  const runMaintenance = (...inputs) =>
    spawnSync(process.execPath, [maintenancePath, ...inputs], { encoding: "utf8" });
  const readManifest = (manifestPath) => {
    const info = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    return { fixture: info.fixture, mode: info.mode, dev: BigInt(info.dev), ino: BigInt(info.ino), birth: BigInt(info.birth) };
  };

  // (b) a plain helper-owned fixture is removed at child exit.
  {
    const manifestPath = path.join(workspace, "manifest-plain.json");
    const run = runChild("plain", manifestPath);
    assert.equal(run.status, 0, `plain child must exit 0: ${run.stderr}`);
    const info = readManifest(manifestPath);
    assert.ok(!fs.existsSync(info.fixture), "plain fixture removed at child exit");
    assert.match(run.stderr, /\[fixtures\] removed=1 retained=0/, `plain child reports removal: ${run.stderr}`);
  }

  // (c1) a deeper junction pointing outside the fixture also fails the tree
  // closed: retained whole, reported with the offending fixture-relative path,
  // exit code 1, outside target intact.
  {
    const manifestPath = path.join(workspace, "manifest-nested.json");
    const run = runChild("nested-link", manifestPath);
    const info = readManifest(manifestPath);
    retainedFixture = info.fixture;
    retainedIdentity = { dev: info.dev, ino: info.ino, birth: info.birth };
    assert.equal(run.status, 1, `nested junction must fail an otherwise green run: status=${run.status} stderr=${run.stderr}`);
    assert.match(run.stderr, /\[fixtures\] removed=0 retained=1/, `nested retention reported: ${run.stderr}`);
    assert.match(run.stderr, /nested link at project\/nested\/escape/, `retention names the nested relative path: ${run.stderr}`);
    const statNow = fs.lstatSync(info.fixture, { bigint: true });
    assert.ok(sameIdentity(statNow, retainedIdentity), "nested-link retained fixture keeps its recorded identity");
    assert.ok(fs.lstatSync(path.join(info.fixture, "project", "nested", "escape")).isSymbolicLink(), "nested junction retained in place");
    assert.equal(fs.readFileSync(probePath, "utf8"), PROBE, "outside target survived nested-link retention");
    // The suite releases its own retained scratch afterwards: exact path,
    // recorded identity, junction unlinked without following.
    fs.rmSync(info.fixture, { recursive: true, force: true });
    assert.ok(!fs.existsSync(info.fixture), "retained nested-link fixture released by the suite");
    assert.equal(fs.readFileSync(probePath, "utf8"), PROBE, "outside target intact after release");
    retainedFixture = null;
    retainedIdentity = null;
  }

  // (a) a top-level link pointing outside the fixture fails the tree closed:
  // the whole fixture is retained and reported, exit code 1.
  {
    const manifestPath = path.join(workspace, "manifest-toplevel.json");
    const run = runChild("toplevel-link", manifestPath);
    const info = readManifest(manifestPath);
    retainedFixture = info.fixture;
    retainedIdentity = { dev: info.dev, ino: info.ino, birth: info.birth };
    assert.equal(run.status, 1, `top-level link must fail an otherwise green run: status=${run.status} stderr=${run.stderr}`);
    assert.match(run.stderr, /\[fixtures\] removed=0 retained=1/, `retention reported: ${run.stderr}`);
    assert.ok(run.stderr.includes(path.basename(info.fixture)), `retention names the fixture: ${run.stderr}`);
    assert.match(run.stderr, /top-level link outside/, `retention names the offending entry: ${run.stderr}`);
    const statNow = fs.lstatSync(info.fixture, { bigint: true });
    assert.ok(sameIdentity(statNow, retainedIdentity), "retained fixture keeps its recorded identity");
    assert.ok(fs.lstatSync(path.join(info.fixture, "outside")).isSymbolicLink(), "top-level link retained in place");
    assert.equal(fs.readFileSync(probePath, "utf8"), PROBE, "outside target survived retention");
    // The suite releases its own retained scratch afterwards: exact path,
    // recorded identity, links unlinked without following.
    const statBeforeRelease = fs.lstatSync(info.fixture, { bigint: true });
    assert.ok(sameIdentity(statBeforeRelease, retainedIdentity), "identity unchanged before release");
    fs.rmSync(info.fixture, { recursive: true, force: true });
    assert.ok(!fs.existsSync(info.fixture), "retained fixture released by the suite");
    assert.equal(fs.readFileSync(probePath, "utf8"), PROBE, "outside target intact after release");
    retainedFixture = null;
    retainedIdentity = null;
  }

  // (e) a deep plain tree is still removed normally: 500 nested/flat files sit
  // far below the whole-tree validation bounds and hold no links.
  {
    const manifestPath = path.join(workspace, "manifest-deep.json");
    const run = runChild("deep-tree", manifestPath);
    assert.equal(run.status, 0, `deep-tree child must exit 0: ${run.stderr}`);
    const info = readManifest(manifestPath);
    assert.ok(!fs.existsSync(info.fixture), "deep plain tree removed at child exit");
    assert.match(run.stderr, /\[fixtures\] removed=1 retained=0/, `deep-tree child reports removal: ${run.stderr}`);
    assert.equal(fs.readFileSync(probePath, "utf8"), PROBE, "outside target intact after deep-tree removal");
  }

  // (f) a tree past the whole-tree validation entry bound is retained with the
  // "tree too large to validate" reason instead of being deleted unverified:
  // the bounds are shrunk for this child via the helper's exported test option.
  {
    const cap = 50;
    const manifestPath = path.join(workspace, "manifest-cap.json");
    const run = runChild("cap-tree", manifestPath, String(cap));
    const info = readManifest(manifestPath);
    retainedFixture = info.fixture;
    retainedIdentity = { dev: info.dev, ino: info.ino, birth: info.birth };
    assert.equal(run.status, 1, `over-bound tree must fail an otherwise green run: status=${run.status} stderr=${run.stderr}`);
    assert.match(run.stderr, /\[fixtures\] removed=0 retained=1/, `over-bound retention reported: ${run.stderr}`);
    assert.match(run.stderr, /tree too large to validate/, `over-bound reason names the entry bound: ${run.stderr}`);
    const statNow = fs.lstatSync(info.fixture, { bigint: true });
    assert.ok(sameIdentity(statNow, retainedIdentity), "over-bound retained fixture keeps its recorded identity");
    assert.ok(fs.existsSync(path.join(info.fixture, "many", "file-000.txt")), "over-bound tree retained unremoved");
    assert.equal(fs.readFileSync(probePath, "utf8"), PROBE, "outside target survived over-bound retention");
    // The suite releases its own retained scratch afterwards: exact path,
    // recorded identity, plain files only.
    fs.rmSync(info.fixture, { recursive: true, force: true });
    assert.ok(!fs.existsSync(info.fixture), "over-bound retained fixture released by the suite");
    assert.equal(fs.readFileSync(probePath, "utf8"), PROBE, "outside target intact after release");
    retainedFixture = null;
    retainedIdentity = null;
  }

  // (d) the maintenance script removes an exact identity-verified fixture
  // directory of its own, unlinks a contained link, target intact.
  {
    const dir = fs.mkdtempSync(path.join(workspace, "codexpro-maintenance-self-"));
    fs.writeFileSync(path.join(dir, "payload.txt"), "maintenance payload\n");
    fs.symlinkSync(outside, path.join(dir, "escape"), linkType);
    const run = runMaintenance(dir);
    assert.equal(run.status, 0, `maintenance must remove its own fixture: ${run.stdout} ${run.stderr}`);
    assert.match(run.stdout, /\[fixture-maintenance\] removed=/, `maintenance reports removal: ${run.stdout}`);
    assert.match(run.stdout, /done removed=1 refused=0 failed=0/, `maintenance summary is clean: ${run.stdout}`);
    assert.ok(!fs.existsSync(dir), "maintenance-removed fixture is gone");
    assert.equal(fs.readFileSync(probePath, "utf8"), PROBE, "outside target intact after maintenance removal");
  }

  // (c2) the maintenance script refuses a non-temporary path, a symlinked
  // directory and a non-codexpro name, touching nothing.
  {
    const outsideTempPath = path.join(repoRoot, "fixture-cleanup-safety-absent-refusal-target");
    const run1 = runMaintenance(outsideTempPath);
    assert.notEqual(run1.status, 0, `non-temp path must be refused: ${run1.stdout} ${run1.stderr}`);
    assert.match(run1.stdout + run1.stderr, /refused=/, `non-temp refusal reported: ${run1.stdout} ${run1.stderr}`);
    assert.ok(!fs.existsSync(outsideTempPath), "refused non-temp path was not created");

    const realDir = path.join(workspace, "linked-real");
    fs.mkdirSync(realDir);
    fs.writeFileSync(path.join(realDir, "payload.txt"), "linked payload\n");
    const linkedDir = path.join(workspace, "codexpro-linked-fixture");
    fs.symlinkSync(realDir, linkedDir, linkType);
    const run2 = runMaintenance(linkedDir);
    assert.notEqual(run2.status, 0, `symlinked dir must be refused: ${run2.stdout} ${run2.stderr}`);
    assert.match(run2.stdout + run2.stderr, /refused=/, `symlink refusal reported: ${run2.stdout} ${run2.stderr}`);
    assert.ok(fs.lstatSync(linkedDir).isSymbolicLink(), "refused link still present");
    assert.equal(fs.readFileSync(path.join(realDir, "payload.txt"), "utf8"), "linked payload\n", "refused link target untouched");

    const plainScratch = path.join(workspace, "plain-scratch-no-prefix");
    fs.mkdirSync(plainScratch);
    fs.writeFileSync(path.join(plainScratch, "payload.txt"), "scratch payload\n");
    const run3 = runMaintenance(plainScratch);
    assert.notEqual(run3.status, 0, `non-codexpro name must be refused: ${run3.stdout} ${run3.stderr}`);
    assert.match(run3.stdout + run3.stderr, /refused=/, `prefix refusal reported: ${run3.stdout} ${run3.stderr}`);
    assert.ok(fs.existsSync(plainScratch), "non-codexpro dir untouched");
  }

  succeeded = true;
} finally {
  if (retainedFixture) {
    try {
      if (fs.existsSync(retainedFixture)) {
        const statNow = fs.lstatSync(retainedFixture, { bigint: true });
        if (retainedIdentity && sameIdentity(statNow, retainedIdentity)) {
          fs.rmSync(retainedFixture, { recursive: true, force: true });
        } else {
          cleanupFailures.push(`retained fixture identity changed: ${retainedFixture}`);
        }
      }
    } catch (error) {
      cleanupFailures.push(`retained fixture release failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  if (workspace) {
    try {
      if (fs.existsSync(workspace)) {
        const statNow = fs.lstatSync(workspace, { bigint: true });
        if (sameIdentity(statNow, workspaceIdentity)) {
          fs.rmSync(workspace, { recursive: true, force: true });
          forgetFixture(workspace);
        } else {
          cleanupFailures.push(`suite workspace identity changed: ${workspace}`);
        }
      } else {
        forgetFixture(workspace);
      }
    } catch (error) {
      cleanupFailures.push(`suite workspace release failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  if (cleanupFailures.length) {
    console.error(`[fixture-cleanup-safety-smoke] cleanup failures: ${cleanupFailures.join("; ")}`);
  }
}

if (!succeeded) {
  // Unreachable: a failure above propagates through the finally block. Kept as a
  // guard so a silent try/finally regression can never print the success line.
  process.exitCode = 1;
} else if (cleanupFailures.length === 0) {
  console.log("fixture-cleanup-safety-smoke: PASS (descendant-safe cleanup evidence complete)");
} else {
  process.exitCode = 1;
}
