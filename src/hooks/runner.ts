import { spawn, type ChildProcess } from "node:child_process";
import { captureStartIdentity, processIsGone, processStartIdentity } from "../processIdentity.js";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { redactSensitiveText } from "../redact.js";
import { projectTrustStatus } from "../projectTrust.js";
import { readWorkspaceProfile } from "../profileStore.js";
import { readGlobalHookSettings } from "./globalSettings.js";
import { readHookConfig } from "./store.js";
import { terminateHostProcessTree } from "../execution/hostBackend.js";
import { filterDisabledHooks } from "./types.js";
import type { HookCommand, HookEvent, HookRequest, HookRunResult } from "./types.js";

const stagedCommitSafetyScript = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../scripts/check-staged-commit.mjs");

// Interrupted children remain quarantined until their actual exit event.
const interruptedHooks = new Map<string, Set<ChildProcess>>();

function isManagedStagedCommitCommand(command: HookCommand): boolean {
  const executable = path.basename(command.command).toLowerCase();
  if (executable !== "node" && executable !== "node.exe") return false;
  const firstArg = command.args[0]?.replaceAll("\\", "/") ?? "";
  return /(?:^|\/)scripts\/check-staged-commit\.mjs$/i.test(firstArg);
}

function safeEnvironment(event: HookEvent): NodeJS.ProcessEnv {
  const allowed = ["PATH", "Path", "SystemRoot", "WINDIR", "ComSpec", "PATHEXT", "TEMP", "TMP"];
  const env: NodeJS.ProcessEnv = { CODEXPRO_HOOK_EVENT: event };
  for (const key of allowed) if (process.env[key]) env[key] = process.env[key];
  return env;
}

function boundedMessage(stdout: string, stderr: string): string | undefined {
  const combined = [stdout.trim(), stderr.trim()].filter(Boolean).join(" | ");
  return combined ? redactSensitiveText(combined).replace(/\s+/g, " ").slice(0, 2_000) : undefined;
}

async function runOne(event: HookEvent, root: string, command: HookCommand, request: HookRequest): Promise<HookRunResult> {
  const timeoutMs = Math.max(100, Math.min(30_000, command.timeoutMs ?? request.timeoutMs ?? 5_000));
  const maxOutputBytes = Math.max(1_024, Math.min(1_000_000, request.maxOutputBytes ?? 64_000));
  const encoded = JSON.stringify({ ...(request.input ?? {}), event });
  const input = Buffer.byteLength(encoded) <= 32_000 ? encoded : JSON.stringify({ event, truncated: true });
  return new Promise((resolve) => {
    let stdout = "";
    let stderr = "";
    let observed = 0;
    let settled = false;
    let interruption: string | undefined;
    let cleanupReason: string | undefined;
    let exitObserved = false;
    let timer: NodeJS.Timeout | undefined;
    let grace: NodeJS.Timeout | undefined;
    const child = spawn(command.command, command.args, {
      cwd: root,
      env: safeEnvironment(event),
      shell: false,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      detached: process.platform !== "win32"
    });
    const pid = child.pid;
    // The spawn-time capture retries in the background (transient probe
    // failures are normal under load); the interrupt path below additionally
    // resolves the identity with a bounded wait before refusing termination.
    const identityState: { identity?: string | null } = {};
    if (pid) captureStartIdentity(pid, identityState);
    const resolveIdentity = async (): Promise<string | null> => {
      for (let attempt = 0; attempt < 5; attempt++) {
        if (identityState.identity) return identityState.identity;
        const value = pid ? processStartIdentity(pid) : null;
        if (value) { identityState.identity = value; return value; }
        if (!pid || processIsGone(pid)) return null;
        await new Promise((resolve) => setTimeout(resolve, 60));
      }
      return identityState.identity ?? null;
    };
    const finish = (exitCode: number | null, reason?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(grace);
      const cleanupUnverified = !!pid && !exitObserved;
      let status: HookRunResult["status"] = "allowed";
      if (event === "before_tool" && exitCode === 2) status = "blocked";
      else if (exitCode !== 0 || reason || cleanupUnverified) status = "warning";
      const message = [reason, cleanupReason, cleanupUnverified ? "Hook child exit was not verified." : undefined, boundedMessage(stdout, stderr)].filter(Boolean).join(" | ").slice(0, 2_000);
      resolve({ event, status, exitCode, exitObserved, ...(cleanupUnverified ? { cleanupUnverified: true } : {}), ...(message ? { message } : {}) });
    };
    const release = () => {
      const pending = interruptedHooks.get(root);
      pending?.delete(child);
      if (pending?.size === 0) interruptedHooks.delete(root);
    };
    const interrupt = (reason: string) => {
      if (interruption || settled) return;
      interruption = reason;
      clearTimeout(timer);
      void (async () => {
        if (!exitObserved && pid) {
          const pending = interruptedHooks.get(root) ?? new Set();
          pending.add(child);
          interruptedHooks.set(root, pending);
          const identity = await resolveIdentity();
          // The child may have exited while the identity was being resolved;
          // its exit path has already finished the result in that case.
          if (settled) return;
          if (identity && child.pid === pid && child.exitCode === null && child.signalCode === null && processStartIdentity(pid) === identity) {
            try { terminateHostProcessTree(child, "SIGKILL"); }
            catch { cleanupReason = "Hook termination request failed."; }
          } else cleanupReason = "Hook termination refused: live spawn identity could not be verified.";
        }
        if (exitObserved) {
          child.stdout?.destroy();
          child.stderr?.destroy();
          finish(child.exitCode, interruption);
        } else {
          grace = setTimeout(() => finish(null, interruption), 5_000);
        }
      })();
    };
    const collect = (kind: "stdout" | "stderr", chunk: Buffer) => {
      if (settled || interruption) return;
      observed += chunk.length;
      if (observed > maxOutputBytes) {
        interrupt(`Hook output exceeded ${maxOutputBytes} bytes.`);
        return;
      }
      if (kind === "stdout") stdout += chunk.toString("utf8"); else stderr += chunk.toString("utf8");
    };
    child.stdout?.on("data", (chunk: Buffer) => collect("stdout", chunk));
    child.stderr?.on("data", (chunk: Buffer) => collect("stderr", chunk));
    child.stdin?.on("error", (error: NodeJS.ErrnoException) => {
      if (error.code === "EPIPE" || error.code === "ERR_STREAM_DESTROYED") return;
      interrupt(redactSensitiveText(error.message).slice(0, 500));
    });
    child.on("error", (error) => {
      if (!pid) finish(null, redactSensitiveText(error.message).slice(0, 500));
      else interrupt(redactSensitiveText(error.message).slice(0, 500));
    });
    child.once("exit", (code) => {
      exitObserved = true;
      release();
      if (interruption) {
        child.stdout?.destroy();
        child.stderr?.destroy();
        finish(code, interruption);
      }
    });
    child.once("close", (code) => finish(code, interruption));
    timer = setTimeout(() => interrupt(`Hook timed out after ${timeoutMs} ms.`), timeoutMs);
    timer.unref();
    child.stdin?.end(input + "\n");
  });
}

async function runGlobalStagedCommitHook(event: HookEvent, request: HookRequest): Promise<HookRunResult | null> {
  if (event !== "before_tool" || request.input?.tool !== "git_commit") return null;
  let enabled = false;
  try { enabled = readGlobalHookSettings().stagedCommitSafety; }
  catch (error) {
    return { event, status: "blocked", exitCode: 2, message: `Global staged-commit safety hook settings are invalid: ${error instanceof Error ? error.message : String(error)}`.slice(0, 2_000) };
  }
  if (!enabled) return null;
  let result: HookRunResult;
  try { result = await runOne(event, request.root, { command: process.execPath, args: [stagedCommitSafetyScript], timeoutMs: 5_000 }, request); }
  catch { return { event, status: "blocked", exitCode: 2, message: "Global staged-commit safety hook could not execute." }; }
  if (result.status === "allowed") return result;
  return { ...result, status: "blocked", message: result.message ?? "Global staged-commit safety hook failed closed." };
}

/**
 * Per-hook disable switches from the workspace's saved profile. A saved
 * profile that fails validation throws like every other settings consumer:
 * gating fails closed, so an unreadable profile never silently re-enables
 * a hook the operator disabled.
 */
function hookOverridesForWorkspace(root: string): Record<string, boolean> {
  return readWorkspaceProfile(root).hookOverrides ?? {};
}

export async function runHooks(event: HookEvent, request: HookRequest): Promise<HookRunResult[]> {
  if (interruptedHooks.has(request.root)) return [{ event, status: "blocked", exitCode: null, exitObserved: false, cleanupUnverified: true, message: "An interrupted hook has not exited; reconcile before continuing." }];
  const globalResult = await runGlobalStagedCommitHook(event, request);
  if (globalResult?.status === "blocked") return [globalResult];
  const results: HookRunResult[] = globalResult ? [globalResult] : [];
  // Overrides are sampled exactly once per hook sequence, before any workspace
  // configuration or trust I/O and before the first command runs: a set-hook
  // toggle that lands while this sequence is in flight takes effect for the
  // next sequence, never mid-sequence. (Read after the global staged-commit
  // gate so an invalid saved profile cannot bypass that verified scan.)
  const hookOverrides = hookOverridesForWorkspace(request.root);
  const loaded = await readHookConfig(request.root);
  if (!loaded) return results;
  const trust = await projectTrustStatus(request.root, loaded.bytes, request.trustDir);
  let commands = loaded.config.hooks[event] ?? [];
  if (globalResult && event === "before_tool" && request.input?.tool === "git_commit") {
    commands = commands.filter((command) => !isManagedStagedCommitCommand(command));
  }
  // Overrides from the workspace's effective profile can only disable
  // individual hooks; absent entries and unknown or stale ids stay enabled.
  commands = filterDisabledHooks(event, commands, hookOverrides);
  if (!commands.length) return results;
  if (!trust.trusted) return [...results, { event, status: "skipped", exitCode: null, message: trust.changed ? "Project hook trust is stale because the hook file changed." : "Project hooks are not trusted." }];
  for (const command of commands) {
    // Recheck the exact trust fingerprint before every configured executable.
    const current = await readHookConfig(request.root);
    if (!current || current.sha256 !== loaded.sha256 || !(await projectTrustStatus(request.root, current.bytes, request.trustDir)).trusted) {
      results.push({ event, status: "skipped", exitCode: null, message: "Project hook configuration or trust changed before execution." });
      break;
    }
    if (interruptedHooks.has(request.root)) {
      results.push({ event, status: "blocked", exitCode: null, exitObserved: false, cleanupUnverified: true, message: "An interrupted hook has not exited; reconcile before continuing." });
      break;
    }
    const result = await runOne(event, request.root, command, request);
    results.push(result);
    if (result.status === "blocked" || result.cleanupUnverified) break;
  }
  return results;
}
