import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { loadConfig } from "../dist/config.js";
import { PathGuard } from "../dist/guard.js";
import { gitBlame, gitStatus } from "../dist/gitOps.js";

const rootRaw = await fs.mkdtemp(path.join(os.tmpdir(), "codexpro-git-blame-bounds-"));
const root = await fs.realpath(rootRaw);
const run = (args) => {
  const result = spawnSync("git", args, { cwd: root, encoding: "utf8" });
  if (result.status !== 0) throw new Error(result.stderr || result.stdout);
};

try {
  const text = Array.from({ length: 5000 }, (_, index) => `line-${String(index + 1).padStart(4, "0")} ${"x".repeat(40)}`).join("\n") + "\n";
  await fs.writeFile(path.join(root, "large.txt"), text, "utf8");
  run(["init"]);
  run(["add", "large.txt"]);
  run(["-c", "user.email=blame@example.com", "-c", "user.name=Blame Smoke", "commit", "-m", "large blame fixture"]);

  const config = { ...loadConfig(["--root", root, "--allow-root", root]), maxOutputBytes: 32_000 };
  const workspace = { id: "ws_git_blame_bounds", root, openedAt: new Date().toISOString() };
  const guard = new PathGuard(config);
  const result = gitBlame(config, guard, workspace, { path: "large.txt", maxLines: 5 });
  assert.equal(result.lines.length, 5);
  assert.deepEqual(result.lines.map((line) => line.line), [1, 2, 3, 4, 5]);
  assert.equal(result.truncated, true);

  // A failing Git command must not return its raw stderr: remote errors can echo a credentialed URL.
  const fakeGit = path.join(root, "fixture-git.exe");
  await fs.copyFile(process.execPath, fakeGit);
  // The copied runtime resolves "status" as a script in the fixture repository, standing in for Git.
  const mockCredential = "sk-" + randomBytes(24).toString("hex");
  const fixtureError = `fatal: unable to access https://operator:${mockCredential}@example.invalid/repo.git/: fixture failure` + String.fromCharCode(10);
  await fs.writeFile(path.join(root, "status"), `process.stderr.write(${JSON.stringify(fixtureError)}); process.exit(128);`);
  const failed = gitStatus({ ...loadConfig(["--root", root, "--allow-root", root, "--git-executable", fakeGit]), maxOutputBytes: 32_000 }, workspace);
  assert.match(failed, /fixture failure/i);
  assert.match(failed, /\[REDACTED_SECRET\]/);
  assert.ok(!failed.includes(mockCredential), "mock credential must not appear in Git failure output");
  await fs.unlink(path.join(root, "status"));
  console.log("git blame bounds smoke passed");
} finally {
  await fs.rm(rootRaw, { recursive: true, force: true, maxRetries: 8, retryDelay: 100 });
}
