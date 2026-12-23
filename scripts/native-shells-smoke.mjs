// P1 native terminal support: first-class PowerShell and CMD runtimes on Windows
// alongside Git Bash, explicit WSL and POSIX shells. Verified: runtime discovery,
// invocation shapes, dialect-aware classification, and live execution through the
// shared guarded run path with the existing output limits.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { loadConfig } from "../dist/config.js";
import { PathGuard } from "../dist/guard.js";
import { OperationStore } from "../dist/operations/store.js";
import { OperationManager } from "../dist/operations/manager.js";
import { assertBashCommandAllowed, bashInvocationArgs, prepareBashInvocation, resolveBashRuntime, runBash } from "../dist/bashOps.js";
import { fixtureDir } from "./smoke-fixtures.mjs";

const win32 = process.platform === "win32";
const rootRaw = await fixtureDir("codexpro-native-shells-");
const root = await fs.realpath(rootRaw);
const config = { ...loadConfig(["--root", root, "--allow-root", root, "--access-profile", "full", "--bash", "full", "--tool-mode", "full", "--write", "workspace"]), operationDir: path.join(rootRaw, "ops") };
const operations = new OperationManager(new OperationStore({ baseDir: path.join(rootRaw, "ops"), maxReceipts: 16 }), { id: "ws_native_shells", root, openedAt: new Date().toISOString() });
const guard = new PathGuard(config);
const workspace = { id: "ws_native_shells", root, openedAt: new Date().toISOString() };
let failures = 0;
const ok = (label) => console.log(`  ok ${label}`);
try {
  // Runtime discovery on this platform.
  const psRuntime = resolveBashRuntime({ ...config, bashRuntime: "powershell" });
  const cmdRuntime = resolveBashRuntime({ ...config, bashRuntime: "cmd" });
  if (win32) {
    assert.equal(psRuntime.available, true, `powershell runtime unavailable: ${psRuntime.error}`);
    assert.equal(psRuntime.runtime, "powershell");
    assert(/powershell|pwsh/i.test(psRuntime.executable ?? ""));
    assert.equal(cmdRuntime.available, true, `cmd runtime unavailable: ${cmdRuntime.error}`);
    assert.equal(cmdRuntime.runtime, "cmd");
    assert(/cmd\.exe$/i.test(cmdRuntime.executable ?? ""));
    ok("PowerShell and CMD runtimes discovered on Windows");
  } else {
    assert.equal(psRuntime.available, false);
    assert.match(psRuntime.error ?? "", /only on Windows/i);
    assert.equal(cmdRuntime.available, false);
    ok("PowerShell and CMD refused off Windows");
  }

  // Invocation shapes.
  const psInfo = { available: true, executable: win32 ? "powershell.exe" : "unused", runtime: "powershell", source: "system" };
  const cmdInfo = { available: true, executable: win32 ? "cmd.exe" : "unused", runtime: "cmd", source: "system" };
  assert.deepEqual(bashInvocationArgs(psInfo, "Get-Date"), ["-NoProfile", "-NonInteractive", "-Command", "Get-Date"]);
  assert.deepEqual(bashInvocationArgs(cmdInfo, "ver"), ["/d", "/s", "/c", "ver"]);
  assert.equal(prepareBashInvocation(psInfo, "x".repeat(40_000)).transport, "argv", "PowerShell never uses the Bash framed-stdin bootstrap");
  ok("PowerShell and CMD invocation shapes are native");

  // Dialect-aware classification: a PowerShell pipeline is advisory, and a
  // reserved-variable mutation is denied as PowerShell, not as foreign shell text.
  if (win32) {
    const advisories = assertBashCommandAllowed({ ...config, bashRuntime: "powershell", bashMode: "full" }, "$files = Get-ChildItem | Measure-Object");
    assert(Array.isArray(advisories) && advisories.some((a) => a.category === "compound_command" || a.category === "shell_wrapper" || a.category === "custom_script"),
      `PowerShell dialect produced no advisories: ${JSON.stringify(advisories)}`);
    assert.throws(() => assertBashCommandAllowed({ ...config, bashRuntime: "powershell", bashMode: "full" }, "$host = Set-Variable -Name host -Value x"),
      /reserved PowerShell/, "reserved PowerShell variable mutation must be denied in the ps dialect");
    // The identical text is judged differently per dialect: sh denies the dynamic
    // command position while the ps dialect returns a compound-pipeline advisory.
    assert.throws(() => assertBashCommandAllowed({ ...config, bashMode: "full" }, "$files = Get-ChildItem | Measure-Object"),
      /dynamic command position/, "sh dialect must still judge shell text as shell");
    ok("classification honors the configured runtime dialect");
  }

  // Live execution through the shared guarded run path.
  if (win32) {
    const psResult = await runBash({ ...config, bashRuntime: "powershell" }, guard, workspace, "$PSVersionTable.PSVersion.Major", { timeoutMs: 20000 });
    assert.equal(psResult.exitCode, 0, `PowerShell run failed: ${psResult.stderr}`);
    assert.match(psResult.stdout.trim(), /^\d+$/, `unexpected PowerShell output: ${psResult.stdout}`);
    assert.equal(psResult.bashRuntime, "powershell");
    const cmdResult = await runBash({ ...config, bashRuntime: "cmd" }, guard, workspace, "ver", { timeoutMs: 20000 });
    assert.equal(cmdResult.exitCode, 0, `CMD run failed: ${cmdResult.stderr}`);
    assert.match((cmdResult.stdout + cmdResult.stderr).toLowerCase(), /microsoft windows|version/, "CMD ver output missing");
    assert.equal(cmdResult.bashRuntime, "cmd");
    ok("live PowerShell and CMD execution through the guarded path");
    // Batch 04: verify actual output discard and the retained preview boundary
    // on a separately receipt-owned scratch tree, not the source checkout.
    const { createScratch, assertReceipt, previewScratch, removeScratch } = await import("../dist/scratchSafety.js");
    const scratch = await createScratch();
    try {
      await assertReceipt(scratch);
      const psConfig = { ...loadConfig(["--root", scratch.root, "--allow-root", scratch.root, "--access-profile", "full", "--bash", "full", "--write", "workspace"]), bashRuntime: "powershell" };
      const psGuard = new PathGuard(psConfig);
      const psWorkspace = { id: "ws_batch04", root: scratch.root, openedAt: new Date().toISOString() };
      const execute = command => runBash(psConfig, psGuard, psWorkspace, command, { timeoutMs: 20000 });
      const creation = await execute("$null = New-Item -ItemType Directory -Path fixture-dir");
      assert.equal(creation.exitCode, 0, creation.stderr);
      assert.equal(creation.terminationReason, "normal");
      assert.equal(creation.stdout.trim(), "");
      assert.equal(creation.stderr.trim(), "");
      assert.equal((await fs.lstat(path.join(scratch.root, "fixture-dir"))).isDirectory(), true);
      assert.deepEqual(await fs.readdir(scratch.root), ["fixture-dir"]);
      await fs.mkdir(path.join(scratch.root, "src"));
      await fs.mkdir(path.join(scratch.root, "dst"));
      await fs.writeFile(path.join(scratch.root, "fixture.tmp"), "removal witness", { flag: "wx" });
      await fs.writeFile(path.join(scratch.root, "src", "source.txt"), "source witness", { flag: "wx" });
      await fs.writeFile(path.join(scratch.root, "dst", "extra.txt"), "destination witness", { flag: "wx" });
      // Engine-enforced previews (-WhatIf, robocopy /L) execute directly with
      // the preview advisory and no approval flow, and have no destructive
      // effect (2026-12-23 tier decision): fixture.tmp and both trees survive.
      const whatIf = await execute("Remove-Item -LiteralPath fixture.tmp -WhatIf");
      assert.equal(whatIf.exitCode, 0, whatIf.stderr);
      assert.ok(whatIf.safetyAdvisories?.some(a => a.category === "preview_dry_run"), "-WhatIf preview must carry the preview advisory");
      const listOnly = await execute("robocopy src dst /MIR /L /XJ /R:0 /W:0");
      assert.notEqual(listOnly.exitCode, null, "robocopy /L preview runs to completion");
      assert.equal(listOnly.terminationReason, "normal", listOnly.stderr);
      assert.ok(listOnly.safetyAdvisories?.some(a => a.category === "preview_dry_run"), "robocopy /L preview must carry the preview advisory");
      const ordinaryRead = await execute("Get-ChildItem -LiteralPath dst");
      assert.equal(ordinaryRead.exitCode, 0, ordinaryRead.stderr);
      assert.match(ordinaryRead.stdout, /extra\.txt/);
      const malformed = await execute("Write-Output (");
      assert.notEqual(malformed.exitCode, 0, "malformed native syntax must not report success");
      assert.equal(malformed.terminationReason, "normal");
      assert.equal(await fs.readFile(path.join(scratch.root, "fixture.tmp"), "utf8"), "removal witness");
      assert.equal(await fs.readFile(path.join(scratch.root, "src", "source.txt"), "utf8"), "source witness");
      assert.equal(await fs.readFile(path.join(scratch.root, "dst", "extra.txt"), "utf8"), "destination witness");
      assert.deepEqual(await fs.readdir(path.join(scratch.root, "dst")), ["extra.txt"]);
      assert.deepEqual(await fs.readdir(path.join(scratch.root, "src")), ["source.txt"]);
      assert.deepEqual(await fs.readdir(path.join(scratch.root, "fixture-dir")), []);
      assert.deepEqual((await fs.readdir(scratch.root)).sort(), ["dst", "fixture-dir", "fixture.tmp", "src"]);
      assert.deepEqual(await previewScratch(scratch), { entries: 7, files: 3 });
      ok("Batch 04 native output discard, review withholding and failure reporting");
    } finally {
      // Receipt and complete tree identity checks are enforced by removeScratch.
      const result = await removeScratch(scratch);
      assert.equal(result.removed, true);
      console.log("  Batch 04 receipt-owned scratch removed");
    }

    // An absolute authorized working directory executes in the host scope under Unrestricted.
    const hostScratch = await createScratch(path.dirname(root));
    const hostDir = hostScratch.root;
    try {
      const unrestricted = { ...config, accessProfile: "unrestricted", bashRuntime: "powershell", allowedRoots: [root, path.dirname(root)] };
      const scopedGuard = new PathGuard(unrestricted);
      const { WorkspaceManager } = await import("../dist/guard.js");
      const manager = new WorkspaceManager(unrestricted);
      const hostWorkspace = manager.hostWorkspaceFor(workspace, hostDir);
      assert(hostWorkspace, "hostWorkspaceFor refused an authorized absolute directory");
      const psWorkdir = await runBash(unrestricted, scopedGuard, hostWorkspace, "(Get-Location).Path", { cwd: hostDir, timeoutMs: 20000 });
      assert.equal(psWorkdir.exitCode, 0, `host-scope PowerShell workdir failed: ${psWorkdir.stderr}`);
      assert.equal(psWorkdir.stdout.trim(), hostDir.trim(), "PowerShell did not run in the authorized absolute working directory");
    } finally {
      assert.deepEqual(await previewScratch(hostScratch), { entries: 1, files: 0 });
      assert.equal((await removeScratch(hostScratch)).removed, true);
    }
    ok("authorized absolute working directory under the host scope");
  } else {
    console.log("  skipped live Windows execution on this platform");
  }
} catch (error) {
  failures += 1;
  console.error("NATIVE SHELLS SMOKE FAILURE:", error instanceof Error ? error.message : error);
}
if (failures) process.exit(1);
console.log("native shells smoke passed");
