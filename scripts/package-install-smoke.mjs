import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { join, resolve } from "node:path";
import { CODEXPRO_PACKAGE, assertCodexProReleaseEnvironment, assertReleasePackFiles } from "./release-guard.mjs";
import { fixtureDir } from "./smoke-fixtures.mjs";
import { assertReceipt, createScratch, removeScratch } from "../dist/scratchSafety.js";

const npm = process.platform === "win32" ? "npm.cmd" : "npm";
const npmCli = process.env.npm_execpath;

function runNpm(args, cwd) {
  return spawnSync(npmCli ? process.execPath : npm, npmCli ? [npmCli, ...args] : args, {
    cwd,
    encoding: "utf8",
    env: { ...process.env, INIT_CWD: cwd }
  });
}

function requireSuccess(result, label) {
  if (result.error) throw new Error(`${label} could not start: ${result.error.message}`);
  if (result.status !== 0) {
    throw new Error(`${label} failed:\n${(result.stderr || result.stdout || "no output").trim()}`);
  }
  return result;
}

const release = assertCodexProReleaseEnvironment();
const scratch = realpathSync(await fixtureDir("codexpro-package-smoke-"));
const packDir = join(scratch, "pack");
const consumerDir = join(scratch, "consumer");
mkdirSync(packDir);
mkdirSync(consumerDir);
writeFileSync(join(consumerDir, "package.json"), JSON.stringify({ private: true }, null, 2), "utf8");

try {
  const packed = requireSuccess(
    runNpm(["pack", "--ignore-scripts", "--json", "--pack-destination", packDir], release.root),
    "npm pack"
  );
  const packages = JSON.parse(packed.stdout);
  const tarball = Array.isArray(packages) ? packages[0] : null;
  assert.equal(tarball?.name, CODEXPRO_PACKAGE);
  assert.equal(tarball?.version, release.version);
  assertReleasePackFiles(tarball.files);

  const tarballPath = join(packDir, tarball.filename);
  assert.equal(tarball.filename, `${CODEXPRO_PACKAGE}-${release.version}.tgz`);
  const archive = readFileSync(tarballPath);
  assert.equal(archive.byteLength, tarball.size);
  assert.equal(createHash("sha1").update(archive).digest("hex"), tarball.shasum);
  assert.equal("sha512-" + createHash("sha512").update(archive).digest("base64"), tarball.integrity);
  console.log(`Isolated artifact: ${tarball.filename} sha256=${createHash("sha256").update(archive).digest("hex")} (${archive.byteLength} bytes)`);
  const prefix = requireSuccess(runNpm(["prefix"], consumerDir), "isolated npm prefix");
  assert.equal(resolve(prefix.stdout.trim()), resolve(consumerDir));
  const installed = requireSuccess(
    runNpm(["install", "--prefix", consumerDir, "--ignore-scripts", "--no-audit", "--no-fund", "--no-package-lock", tarballPath], consumerDir),
    "clean package install"
  );
  assert.match(installed.stdout, /added \d+ package/);

  const packageDir = join(consumerDir, "node_modules", CODEXPRO_PACKAGE);
  const manifest = JSON.parse(readFileSync(join(packageDir, "package.json"), "utf8"));
  assert.equal(manifest.version, release.version);

  for (const command of ["codexpro", "codexpro-mcp", "codexpro-mcp-http"]) {
    const entrypoint = manifest.bin?.[command];
    assert.equal(typeof entrypoint, "string", `Missing ${command} package entrypoint.`);
    const result = spawnSync(process.execPath, [resolve(packageDir, entrypoint), "--version"], {
      cwd: consumerDir,
      encoding: "utf8"
    });
    requireSuccess(result, `${command} --version`);
    assert.equal(result.stdout.trim(), release.version, `${command} reported the wrong version.`);
  }

  // npm's cmd-shim only generates node-invoking Windows shims for targets it
  // recognizes as JavaScript (a .js extension or a `#!/usr/bin/env node`
  // shebang). The launcher entry is an .mjs file: without that shebang the
  // generated codexpro.cmd/ps1 executed the file directly, which Windows
  // resolved through its default .mjs file association — `codexpro start`
  // opened an editor instead of running the CLI (the 0.38.0 Windows defect).
  // Every generated Windows shim must reference node.
  if (process.platform === "win32") {
    const binDir = join(consumerDir, "node_modules", ".bin");
    for (const command of Object.keys(manifest.bin ?? {})) {
      const cmdShim = readFileSync(join(binDir, `${command}.cmd`), "utf8");
      assert.match(cmdShim, /node/, `${command}.cmd shim must invoke node, not execute the target directly`);
      const ps1Shim = readFileSync(join(binDir, `${command}.ps1`), "utf8");
      assert.match(ps1Shim, /node/, `${command}.ps1 shim must invoke node, not execute the target directly`);
    }
    console.log(`✓ Windows bin shims invoke node for ${Object.keys(manifest.bin ?? {}).join(", ")}`);
  }

  const localSettingsModule = pathToFileURL(join(packageDir, "scripts", "local-project-settings.mjs")).href;
  const localSettings = requireSuccess(spawnSync(process.execPath, ["--input-type=module", "-e", "const m = await import(" + JSON.stringify(localSettingsModule) + "); if (typeof m.startLocalProjectSettings !== 'function') process.exit(1);"], { cwd: consumerDir, encoding: "utf8" }), "installed local settings editor import");
  assert.equal(localSettings.status, 0);

  const labs = requireSuccess(spawnSync(process.execPath, [resolve(packageDir, manifest.bin.codexpro), "labs", "--help"], { cwd: consumerDir, encoding: "utf8" }), "installed labs help");
  assert.match(labs.stdout, /challenge/);
  assert.match(labs.stdout, /contract/);
  console.log(`✓ installed package smoke test passed for ${CODEXPRO_PACKAGE}@${release.version}`);
  if (process.env.CODEXPRO_RETAIN_RELEASE_PACKAGE === "1") {
    assert.notEqual(process.env.GITHUB_ACTIONS, "true", "retention is for local qualification only");
    const receipt = await createScratch();
    const retainedPath = join(receipt.root, tarball.filename);
    try {
      await assertReceipt(receipt);
      writeFileSync(retainedPath, archive, { flag: "wx", mode: 0o600 });
      assert(readFileSync(retainedPath).equals(archive), "retained archive differs from installed test artifact");
      await assertReceipt(receipt);
      console.log("Retained release artifact: " + JSON.stringify({
        path: retainedPath, bytes: archive.byteLength,
        sha256: createHash("sha256").update(archive).digest("hex"), receipt
      }, (_key, value) => typeof value === "bigint" ? value.toString() : value));
    } catch (error) {
      try { await removeScratch(receipt, [tarball.filename]); } catch (cleanup) { console.error("Retained artifact cleanup refused:", cleanup); }
      throw error;
    }
  }
} finally {
  rmSync(scratch, { recursive: true, force: true, maxRetries: 8, retryDelay: 100 });
}
