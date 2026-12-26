import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { CodexProError } from "../guard.js";
import { captureStartIdentity, processStartIdentity } from "../processIdentity.js";
import type { BackendProcessHandle, BackendStartRequest, ExecutionBackend, ExecutionBackendStatus } from "./types.js";

// The Git-for-Windows msys fork layer breaks the OS parent chain twice over.
// First, bash's real children (and grandchildren) are spawned through an
// intermediate that exits immediately, so the Win32 parent of a surviving
// `sleep` is a dead PID no OS tree walk can traverse. Second, a foreign-
// spawned bash re-execs into a nested command with its argv already re-parsed
// and re-parents into the msys table (new PID, PPID 1, quotes stripped), so
// neither the recorded PID nor the raw spawn argument appears in the table.
// The MSYS process table (ps -ef) still preserves the LOGICAL ancestry among
// msys processes, so the sweep matches rows by the quote-normalized command
// text (boundary-aware, so an ambient `sleep 300` never matches a child's
// `sleep 30`), walks the logical tree, terminates every descendant msys PID, and
// verifies within a bounded window that they actually left the table before
// the stop may report a plain stopped record.
type Row = { pid: string; ppid: string; command: string };

function normalizeMsysCommandText(text: string): string {
  return text.replace(/["']/g, "");
}

// Boundary-aware containment for command-text matching: the child's command
// text must not adopt an unrelated process whose command merely extends it
// (`sleep 300` contains `sleep 30` as a raw substring) or that embeds it as
// a token suffix (`mysleep 2971` contains `sleep 2971`). A match counts when
// it starts at the row boundary or follows a non-token character AND ends at
// the row boundary or is followed by a non-token character; a hyphen
// continues a token just like a word character does.
function normalizedCommandContains(rowText: string, matchText: string): boolean {
  if (!matchText) return false;
  let index = rowText.indexOf(matchText);
  while (index !== -1) {
    const startBoundary = index === 0 || !/[A-Za-z0-9_-]/.test(rowText[index - 1]);
    const end = index + matchText.length;
    if (startBoundary && (end === rowText.length || !/[A-Za-z0-9_-]/.test(rowText[end]))) return true;
    index = rowText.indexOf(matchText, index + 1);
  }
  return false;
}

function msysDescendantSweep(child: ChildProcess): string | undefined {
  const spawnfile = (child as unknown as { spawnfile?: string }).spawnfile ?? "";
  const spawnargs = (child as unknown as { spawnargs?: string[] }).spawnargs ?? [];
  const bashIndex = spawnfile.toLowerCase().lastIndexOf("\\bin\\bash.exe");
  if (bashIndex <= 0) return undefined;
  const gitUsrBin = spawnfile.slice(0, bashIndex) + "\\usr\\bin";
  const psPath = gitUsrBin + "\\ps.exe";
  const killPath = gitUsrBin + "\\kill.exe";
  if (!fs.existsSync(psPath) || !fs.existsSync(killPath)) return undefined;
  const commandText = spawnargs[spawnargs.length - 1] ?? "";
  const matchText = normalizeMsysCommandText(commandText);
  if (!matchText.trim()) return undefined;
  // A sweep-level deadline bounds the aggregate synchronous stall: each
  // listing/kill call is individually capped, but a degenerate table could
  // otherwise stretch the whole stop path past thirty seconds. The deadline
  // degrades the record honestly (unverified survivors) instead of probing
  // unboundedly.
  const sweepDeadline = Date.now() + 10_000;
  const listRows = (): { rows: Row[]; error: NodeJS.ErrnoException | null } => {
    const listing = spawnSync(psPath, ["-ef"], {
      encoding: "utf8",
      // A local msys ps answers in milliseconds; a hung listing must not
      // stretch this synchronous stop path anywhere near its timeout.
      timeout: 2_500,
      windowsHide: true,
      cwd: path.dirname(spawnfile)
    });
    const rows: Row[] = [];
    for (const line of String(listing.stdout ?? "").split(/\r?\n/)) {
      // ps -ef columns: UID PID PPID TTY STIME COMMAND.
      const match = line.trim().match(/^(\S+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(.*)$/);
      if (match) rows.push({ pid: match[2], ppid: match[3], command: match[6] });
    }
    // A timed-out or failed listing can still carry a PARTIAL table; walking
    // it would verify the tree against an incomplete view. Treat any listing
    // error as could-not-list and degrade honestly.
    return { rows, error: listing.error ?? null };
  };
  const listed = listRows();
  if (listed.error) {
    if (process.env.CODEXPRO_TRACE_STOP) console.error(`[trace-stop] msys sweep could not list the process table (${listed.error.code ?? "error"})`);
    return "msys descendant sweep could not list the process table; tree termination beyond the direct child is unverified.";
  }
  const rows = listed.rows;
  if (!rows.length) {
    if (process.env.CODEXPRO_TRACE_STOP) console.error(`[trace-stop] msys sweep could not list the process table`);
    return "msys descendant sweep could not list the process table; tree termination beyond the direct child is unverified.";
  }
  // The fork layer's exec optimization replaces the spawned bash with the
  // command's own executable, and the row then renders the FULL image path
  // (`C:\...\node.exe -e ...`) where the recorded spawn argument says
  // `node -e ...`. Match against a variant whose first token is reduced to
  // its bare command name as well, so an honestly executable row is not
  // mistaken for a missing tree.
  const firstTokenNormalized = (rowText: string): string => {
    const first = /^\S+/.exec(rowText)?.[0] ?? "";
    const base = first.split(/[\\/]/).at(-1) ?? first;
    const stripped = base.replace(/\.(?:exe|com|cmd|bat)$/i, "");
    if (stripped === base && base === first) return rowText;
    return stripped + rowText.slice(first.length);
  };
  const matched = rows.filter((row) => {
    const text = normalizeMsysCommandText(row.command);
    return normalizedCommandContains(text, matchText) || normalizedCommandContains(firstTokenNormalized(text), matchText);
  });
  if (!matched.length) {
    // The table listed fine but the recorded command text appears nowhere:
    // the documented re-exec re-parenting case. Returning undefined here
    // would make the stop record claim a verified-clean tree on no evidence.
    if (process.env.CODEXPRO_TRACE_STOP) console.error(`[trace-stop] msys sweep matched no row for the command text`);
    return "msys descendant sweep found no row matching the command text; tree termination beyond the direct child is unverified.";
  }
  // A forked msys shell carries the same command text as its parent; only
  // treat unrelated same-command processes as ambiguity. Topmost rows whose
  // own command-matched parent is absent are the tree roots.
  const matchedPids = new Set(matched.map((row) => row.pid));
  const roots = matched.filter((row) => !matchedPids.has(row.ppid));
  // Two independent identical commands would produce two unrelated roots;
  // the sweep cannot tell them apart, so it stands down rather than killing
  // a sibling's descendants — and the caller surfaces the stand-down so a
  // plain stopped record never claims a tree it did not verify.
  if (roots.length !== 1) {
    if (process.env.CODEXPRO_TRACE_STOP) console.error(`[trace-stop] msys sweep matched=${matched.length} roots=${roots.length} — standing down`);
    return `msys descendant sweep stood down: ${roots.length} ambiguous tree roots match the command text.`;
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
  if (!descendants.length) return undefined;
  if (process.env.CODEXPRO_TRACE_STOP) console.error(`[trace-stop] msys sweep root=${roots[0].pid} descendants=${descendants.length} (${descendants.join(",")})`);
  const killDescendants = (pids: string[]): void => {
    // msys kill accepts MSYS PIDs directly; already-exited PIDs report an
    // error that is expected and ignored.
    spawnSync(killPath, ["-f", "-9", ...pids], {
      stdio: "ignore",
      windowsHide: true,
      timeout: 3_000
    });
  };
  killDescendants(descendants);
  // A plain stopped record must mean the descendants are actually gone: probe
  // the table until the killed pids leave it, retrying between probes. Bounded
  // and synchronous — at most 4 probes of 250 ms plus ps listings capped at
  // 2.5 s each (healthy listings answer in milliseconds) — and persistence
  // degrades the record through the returned note instead of claiming a clean
  // tree.
  const descendantSet = new Set(descendants);
  const verifyCleared = (candidateSet: Set<string>): string[] => {
    for (let attempt = 0; attempt < 4; attempt++) {
      if (Date.now() > sweepDeadline) return [...candidateSet];
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 250);
      const listed = listRows();
      if (listed.error) return [...candidateSet];
      const remaining = listed.rows.filter((row) => candidateSet.has(row.pid)).map((row) => row.pid);
      if (!remaining.length) return [];
      if (attempt < 3) killDescendants(remaining);
    }
    const listed = listRows();
    if (listed.error) return [...candidateSet];
    return listed.rows.filter((row) => candidateSet.has(row.pid)).map((row) => row.pid);
  };
  const primarySurvivors = verifyCleared(descendantSet);
  if (primarySurvivors.length) {
    if (process.env.CODEXPRO_TRACE_STOP) console.error(`[trace-stop] msys sweep descendants still present after bounded retries: ${primarySurvivors.join(",")}`);
    return `msys descendant sweep could not verify termination of: ${primarySurvivors.join(", ")}.`;
  }
  if (process.env.CODEXPRO_TRACE_STOP) console.error(`[trace-stop] msys sweep verified descendants cleared`);
  return undefined;
}

export function terminateHostProcessTree(child: ChildProcess, signal: NodeJS.Signals): string | undefined {
  if (!child.pid) return undefined;
  if (process.platform === "win32") {
    // Sweep BEFORE the kill: a terminated process leaves the MSYS table
    // immediately, so the logical descendants are only enumerable while the
    // child is still alive.
    const sweepNote = msysDescendantSweep(child);
    const result = spawnSync("taskkill", ["/pid", String(child.pid), "/t", "/f"], {
      stdio: "ignore",
      windowsHide: true,
      timeout: 3_000
    });
    if (result.status !== 0) child.kill(signal);
    return sweepNote;
  }
  try {
    process.kill(-child.pid, signal);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ESRCH") child.kill(signal);
  }
  return undefined;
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
    const sweepNote = terminateHostProcessTree(handle.child, signal);
    if (sweepNote && !handle.cleanupError) handle.cleanupError = sweepNote;
  }

  status(): ExecutionBackendStatus {
    return { kind: this.kind, available: true, goalDockerAvailable: false };
  }
}
