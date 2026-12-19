import { spawnSync } from "node:child_process";
import fs from "node:fs";

// A PID alone never identifies a process: the OS can reuse it. The start
// identity is the OS-reported process start marker, recorded when a child is
// spawned and re-checked before any signal is delivered to it.

// The launcher's own start identity is immutable for this process instance,
// so it is captured once and reused: a transient probe failure under load can
// never misrepresent the live owner. The cache dies with the process, so
// foreign-pid probes (the PID-reuse checks) always observe afresh.
let selfStartIdentity: string | null | undefined;
const probeRetryWait = new Int32Array(new SharedArrayBuffer(4));
function selfProcessStartIdentity(): string | null {
  if (selfStartIdentity !== undefined) return selfStartIdentity;
  for (let attempt = 0; attempt < 3; attempt++) {
    const value = probeProcessStartIdentity(process.pid);
    if (value !== null) {
      selfStartIdentity = value;
      return selfStartIdentity;
    }
    if (attempt < 2) Atomics.wait(probeRetryWait, 0, 0, 120);
  }
  // Transient probe outage: fail closed for this call; a later call retries.
  return null;
}

export function processStartIdentity(pid: number): string | null {
  if (!Number.isInteger(pid) || pid <= 0) return null;
  if (pid === process.pid) return selfProcessStartIdentity();
  return probeProcessStartIdentity(pid);
}

function probeProcessStartIdentity(pid: number): string | null {
  // 10 seconds matches the established hosted-Windows PowerShell bound: cold
  // PowerShell starts on GitHub runners were observed to exceed tighter
  // timeouts (historical CIM/process-inventory findings), and every probe
  // remains bounded and fail-closed.
  const probeTimeoutMs = 10_000;
  if (process.platform === "win32") {
    const command = "$p=Get-Process -Id " + pid + " -ErrorAction Stop; $p.StartTime.ToUniversalTime().Ticks";
    const result = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", command], { encoding: "utf8", timeout: probeTimeoutMs, windowsHide: true });
    const value = String(result.stdout ?? "").trim();
    return result.status === 0 && /^\d+$/.test(value) ? `win:${value}` : null;
  }
  if (process.platform === "linux") {
    try {
      const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
      const close = stat.lastIndexOf(")");
      const rest = stat.slice(close + 2).trim().split(/\s+/);
      const startTicks = rest[19];
      return startTicks && /^\d+$/.test(startTicks) ? `linux:${startTicks}` : null;
    } catch { return null; }
  }
  const result = spawnSync("ps", ["-o", "lstart=", "-p", String(pid)], { encoding: "utf8", timeout: probeTimeoutMs });
  const value = String(result.stdout ?? "").trim();
  return result.status === 0 && value ? `${process.platform}:${value}` : null;
}

/** The spawned process is gone (or unreadable) and its identity was never recorded. */
export function processIsGone(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return true;
  try { process.kill(pid, 0); return false; }
  catch (error) { return (error as NodeJS.ErrnoException).code !== "EPERM"; }
}

/**
 * Record a spawned child's start identity as soon as the OS exposes it. The
 * result is stored in the caller's state object; `identity === null` means the
 * child exited before any identity could be read, so its PID can never be
 * proven to belong to this spawn again.
 */
export function captureStartIdentity(pid: number | undefined, state: { identity?: string | null }, attempts = 8, intervalMs = 60): void {
  if (!pid) { state.identity = null; return; }
  let remaining = Math.max(1, attempts);
  const tick = (): void => {
    const identity = processStartIdentity(pid);
    if (identity) { state.identity = identity; return; }
    if (processIsGone(pid)) { state.identity = null; return; }
    if (--remaining <= 0) return; // leave undefined: identity still unreadable while alive
    setTimeout(tick, intervalMs).unref();
  };
  tick();
}
