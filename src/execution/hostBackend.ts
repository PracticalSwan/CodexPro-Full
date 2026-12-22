import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { CodexProError } from "../guard.js";
import { captureStartIdentity, processStartIdentity } from "../processIdentity.js";
import type { BackendProcessHandle, BackendStartRequest, ExecutionBackend, ExecutionBackendStatus } from "./types.js";

// The Git-for-Windows msys fork layer breaks the OS parent chain: bash's
// real children (and grandchildren) are spawned through an intermediate
// process that exits immediately, so the Win32 parent of a surviving
// `sleep` is a dead PID no OS tree walk can traverse, and the survivor
// holds the child's inherited stdio handles — the close event then waits
// out the survivor's full natural lifetime. The MSYS process table (ps -ef)
// preserves the LOGICAL ancestry, so the sweep matches our spawn's command
// text, walks the logical tree and terminates every descendant msys PID.
function msysDescendantSweep(child: ChildProcess): void {
  const spawnfile = (child as unknown as { spawnfile?: string }).spawnfile ?? "";
  const spawnargs = (child as unknown as { spawnargs?: string[] }).spawnargs ?? [];
  const bashIndex = spawnfile.toLowerCase().lastIndexOf("\\bin\\bash.exe");
  if (bashIndex <= 0) return;
  const gitUsrBin = spawnfile.slice(0, bashIndex) + "\\usr\\bin";
  const psPath = gitUsrBin + "\\ps.exe";
  const killPath = gitUsrBin + "\\kill.exe";
  if (!fs.existsSync(psPath) || !fs.existsSync(killPath)) return;
  const commandText = spawnargs[spawnargs.length - 1] ?? "";
  if (!commandText.trim()) return;
  const listing = spawnSync(psPath, ["-ef"], {
    encoding: "utf8",
    timeout: 10_000,
    windowsHide: true,
    cwd: path.dirname(spawnfile)
  });
  type Row = { pid: string; ppid: string; command: string };
  const rows: Row[] = [];
  for (const line of String(listing.stdout ?? "").split(/\r?\n/)) {
    // ps -ef columns: UID PID PPID TTY STIME COMMAND.
    const match = line.trim().match(/^(\S+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(.*)$/);
    if (match) rows.push({ pid: match[2], ppid: match[3], command: match[6] });
  }
  const matched = rows.filter((row) => row.command.includes(commandText));
  if (!matched.length) return;
  // A forked msys shell carries the same command text as its parent; only
  // treat unrelated same-command processes as ambiguity. Topmost rows whose
  // own command-matched parent is absent are the tree roots.
  const matchedPids = new Set(matched.map((row) => row.pid));
  const roots = matched.filter((row) => !matchedPids.has(row.ppid));
  // Two independent identical commands would produce two unrelated roots;
  // the sweep cannot tell them apart, so it stands down rather than killing
  // a sibling's descendants.
  if (roots.length !== 1) {
    if (process.env.CODEXPRO_TRACE_STOP) console.error(`[trace-stop] msys sweep matched=${matched.length} roots=${roots.length} — standing down`);
    return;
  }
  const byPpid = new Map<string, Row[]>();
  for (const row of rows) {
    const list = byPpid.get(row.ppid) ?? [];
    list.push(row);
    byPpid.set(row.ppid, list);
  }
  const descendants: string[] = [];
  const queue = [roots[0].pid];
  const seen = new Set<string>();
  while (queue.length) {
    const current = queue.shift()!;
    if (seen.has(current)) continue;
    seen.add(current);
    for (const next of byPpid.get(current) ?? []) {
      descendants.push(next.pid);
      queue.push(next.pid);
    }
  }
  if (!descendants.length) return;
  if (process.env.CODEXPRO_TRACE_STOP) console.error(`[trace-stop] msys sweep root=${roots[0].pid} descendants=${descendants.length}`);
  // msys kill accepts MSYS PIDs directly; already-exited PIDs report an
  // error that is expected and ignored.
  spawnSync(killPath, ["-f", "-9", ...descendants], {
    stdio: "ignore",
    windowsHide: true,
    timeout: 3_000
  });
}

export function terminateHostProcessTree(child: ChildProcess, signal: NodeJS.Signals): void {
  if (!child.pid) return;
  if (process.platform === "win32") {
    // Sweep BEFORE the kill: a terminated process leaves the MSYS table
    // immediately, so the logical descendants are only enumerable while the
    // child is still alive.
    msysDescendantSweep(child);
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
      // A previous termination attempt may already have killed the process;
      // that is a race between the manager's bounded attempts, not an identity
      // refusal, and the record must say so.
      if (handle.child.exitCode !== null || handle.child.signalCode !== null) {
        handle.cleanupError = "Process already exited before this termination attempt; no signal was sent.";
      } else {
        handle.cleanupError = `Stop refused: PID ${pid} does not belong to a live recorded spawn.`;
      }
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
