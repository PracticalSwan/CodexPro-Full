import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { fixtureDir } from "./smoke-fixtures.mjs";
import { assertPublicPackFiles } from "./release-guard.mjs";

const root = dirname(fileURLToPath(new URL("../package.json", import.meta.url)));
const npm = process.platform === "win32" ? "npm.cmd" : "npm";
const npmCliCandidate = process.env.npm_execpath ||
  (process.platform === "win32" ? join(dirname(process.execPath), "node_modules", "npm", "bin", "npm-cli.js") : undefined);
const npmCli = npmCliCandidate && existsSync(npmCliCandidate) ? npmCliCandidate : undefined;
const manifest = JSON.parse(await (await import("node:fs/promises")).readFile(join(root, "package.json"), "utf8"));

assert.equal(manifest.scripts.prepublishOnly, "node scripts/release-guard.mjs");
assert.equal(manifest.scripts["release:guard"], "node scripts/release-guard.mjs");
assert.equal(manifest.scripts["release:pack"], "node scripts/release-pack.mjs");
assert.equal(manifest.scripts["release:publish"], "node scripts/release-publish.mjs");

function run(command, args, { cwd, env = {} } = {}) {
  const result = spawnSync(command, args, {
    cwd,
    encoding: "utf8",
    env: { ...process.env, ...env }
  });
  return {
    status: result.status,
    output: `${result.stdout ?? ""}${result.stderr ?? ""}`
  };
}

const wrongCwd = await fixtureDir("codexpro-release-guard-");

try {
  const allowed = run(process.execPath, ["scripts/release-guard.mjs"], { cwd: root });
  assert.equal(allowed.status, 0, allowed.output);
  assert.match(allowed.output, /CodexPro Full release guard: codexpro-full@\d+\.\d+\.\d+/);

  const wrongDirectory = run(process.execPath, [join(root, "scripts/release-guard.mjs")], { cwd: wrongCwd });
  assert.notEqual(wrongDirectory.status, 0, wrongDirectory.output);
  assert.match(wrongDirectory.output, /Release commands must run from the CodexPro Full root/);

  const prefixArgs = ["--prefix", root, "run", "release:guard", "--silent"];
  const prefixInvocation = npmCli
    ? run(process.execPath, [npmCli, ...prefixArgs], { cwd: wrongCwd })
    : run(npm, prefixArgs, { cwd: wrongCwd });
  assert.notEqual(prefixInvocation.status, 0, prefixInvocation.output);
  if (prefixInvocation.output.trim()) {
    assert.match(prefixInvocation.output, /Release commands must run from the CodexPro Full root/);
  }

  // Git ignore alone does not exclude nested state from npm's files list.
  // Reproduce the package boundary with synthetic, non-sensitive fixture data.
  mkdirSync(join(wrongCwd, "scripts", ".external-review"), { recursive: true });
  writeFileSync(join(wrongCwd, "package.json"), JSON.stringify({
    name: "codexpro-pack-boundary-fixture", version: "1.0.0", files: manifest.files
  }));
  writeFileSync(join(wrongCwd, "scripts", "local-project-settings.mjs"), "export {};");
  writeFileSync(join(wrongCwd, "scripts", ".external-review", "state.json"), "{}");
  const inventory = run(npmCli ? process.execPath : npm,
    [...(npmCli ? [npmCli] : []), "pack", "--dry-run", "--ignore-scripts", "--json"], { cwd: wrongCwd });
  assert.equal(inventory.status, 0, inventory.output);
  const listed = assertPublicPackFiles(JSON.parse(inventory.output)[0].files);
  assert(listed.includes("scripts/local-project-settings.mjs"));
  assert(!listed.includes("scripts/.external-review/state.json"));
  assert.throws(() => assertPublicPackFiles([{ path: "scripts/.external-review/state.json" }]), /Private or planning files/);
  assert.throws(() => assertPublicPackFiles([{ path: "docs/agentic/private.md" }]), /Private or planning files/);

  const packed = run(process.execPath, ["scripts/release-pack.mjs"], { cwd: root });
  assert.equal(packed.status, 0, packed.output);
  const tarball = JSON.parse(packed.output);
  assert.equal(tarball.name, "codexpro-full");
  assert.match(tarball.version, /^\d+\.\d+\.\d+$/);
  assert.equal(tarball.filename, `codexpro-full-${tarball.version}.tgz`);
} finally {
  rmSync(wrongCwd, { recursive: true, force: true });
}

console.log("✓ release guard smoke test passed");
