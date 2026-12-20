import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { CodexProError } from "../guard.js";
import { captureStartIdentity, processStartIdentity } from "../processIdentity.js";
import type { BackendProcessHandle, BackendStartRequest, ExecutionBackend, ExecutionBackendStatus } from "./types.js";

export function terminateHostProcessTree(child: ChildProcess, signal: NodeJS.Signals): void {
  if (!child.pid) return;
  if (process.platform === "win32") {
    const result = spawnSync("taskkill", ["/pid", String(child.pid), "/t", "/f"], {
      stdio: "ignore",
      windowsHide: true,
      timeout: 3_000
    });
    if (result.status !== 0) child.kill(signal);
    return;
  }
  try {
    process.kill(-child.pid, signal);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ESRCH") child.kill(signal);
  }
}

// Spawn identity per handle child: recorded as soon as the OS exposes it and
// re-checked before any signal. A stale handle PID must never signal whoever
// owns that PID now.
const hostSpawnIdentities = new WeakMap<ChildProcess, { pid: number | undefined; identity?: string | null }>();

export class HostExecutionBackend implements ExecutionBackend {
  readonly kind = "host" as const;

  start(request: BackendStartRequest): BackendProcessHandle {
    if (!request.hostExecutable) throw new CodexProError("Host Bash executable is unavailable.");
    const options = {
      cwd: request.cwdAbs,
      env: request.hostEnv,

      detached: process.platform !== "win32",
      windowsHide: true
    };
    const args = request.hostArgs ?? ["-lc", request.command];
    const child = request.hostStdin || request.hostInput
      ? spawn(request.hostExecutable, args, { ...options, stdio: ["pipe", "pipe", "pipe"] })
      : spawn(request.hostExecutable, args, { ...options, stdio: ["ignore", "pipe", "pipe"] });
    if (request.hostInput && child.stdin) {
      // A prematurely closed pipe cannot be retried safely: the child may have
      // received the complete frame. The bootstrap rejects incomplete input.
      child.stdin.on("error", () => {});
      child.stdin.end(request.hostInput);
    }
    const identityState: { pid: number | undefined; identity?: string | null } = { pid: child.pid };
    hostSpawnIdentities.set(child, identityState);
    captureStartIdentity(child.pid, identityState);
    return { kind: this.kind, child };
  }

  // A handle may only signal the process it spawned. The recorded OS start
  // identity is re-checked first: a refused stop never signals and reports the
  // refusal through the handle's cleanupError for the owning manager.
  stop(handle: BackendProcessHandle, signal: NodeJS.Signals): void {
    const pid = handle.child.pid;
    if (!pid) return;
    const state = hostSpawnIdentities.get(handle.child);
    if (!state || state.pid !== pid || handle.child.exitCode !== null || handle.child.signalCode !== null) {
      handle.cleanupError = `Stop refused: PID ${pid} does not belong to a live recorded spawn.`;
      return;
    }
    const recorded = state.identity;
    if (recorded === undefined) {
      // The background capture never completed (transient probe failures).
      // Whoever holds this PID now cannot be proven to be our spawn, so the
      // stop refuses instead of adopting an unverified identity.
      handle.cleanupError = `Stop refused: the start identity of PID ${pid} could not be verified for this handle.`;
      return;
    }
    if (recorded === null) {
      handle.cleanupError = `Stop refused: the spawned process exited before its start identity was recorded; PID ${pid} is unverified.`;
      return;
    }
    if (recorded !== processStartIdentity(pid)) {
      handle.cleanupError = `Stop refused: the recorded start identity no longer matches PID ${pid}; this handle is stale.`;
      return;
    }
    terminateHostProcessTree(handle.child, signal);
  }

  status(): ExecutionBackendStatus {
    return { kind: this.kind, available: true, goalDockerAvailable: false };
  }
}
