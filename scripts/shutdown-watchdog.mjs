import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { recordedProcessState } from "./process-identity.mjs";

// The shutdown watchdog is a separate process: a server blocked in
// synchronous code during shutdown could never run an in-process force timer.
// It signals only the exact process instance it was spawned for. The start
// identity must still match immediately before SIGKILL, so a reused PID is
// never signalled, and an identity that cannot be proven is left alone.

export const WATCHDOG_REFUSED_EXIT_CODE = 2;

/** Starts the detached watchdog; returns null when the instance cannot be identified. */
export function spawnShutdownWatchdog({ pid, startKey, forceAfterMs }) {
  if (!Number.isInteger(pid) || pid <= 0 || typeof startKey !== "string" || !startKey || !(forceAfterMs > 0)) return null;
  const watchdog = spawn(process.execPath, [fileURLToPath(import.meta.url), String(pid), startKey, String(forceAfterMs)], { detached: true, stdio: "ignore", windowsHide: true });
  // A watchdog that could not start must not abort the graceful shutdown it
  // only bounds.
  watchdog.on("error", () => {});
  watchdog.unref();
  return watchdog;
}

/**
 * Resolves "exited" once the watched instance is gone, "forced" after it was
 * signalled, or "unverified" when its identity could not be proven at the
 * deadline. The collaborators are injectable, so the policy is testable
 * without real waits or signals.
 */
export async function runWatchdog({ pid, startKey, forceAfterMs, pollMs = 250, unverifiedGraceMs = 2_000, probe = recordedProcessState, signal = (target) => process.kill(target, "SIGKILL"), sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)), now = Date.now }) {
  const deadline = now() + forceAfterMs;
  const graceEnd = deadline + unverifiedGraceMs;
  for (;;) {
    // Sleeping first lets an instance that exits promptly be reported gone by
    // a single probe; polls before the deadline close in on it, and past it
    // the same bounded cadence carries the unverified-identity grace window.
    // Clamping the wait to zero once the deadline passed (the previous form)
    // spun this loop — and with it every probe subprocess — flat out until
    // the grace period expired, so every wait stays positive instead.
    const beforeDeadline = now() < deadline;
    await sleep(beforeDeadline ? Math.min(pollMs, deadline - now()) : pollMs);
    let state;
    try { state = probe(pid, startKey); } catch { state = "unknown"; }
    if (state === "gone") return "exited";
    if (now() < deadline) continue;
    // Only a verified live instance is signalled. An unreadable identity gets
    // a short grace period to recover before the watchdog refuses.
    if (state !== "live") {
      if (now() < graceEnd) continue;
      return "unverified";
    }
    try { signal(pid); } catch (error) {
      if (error?.code !== "ESRCH") throw error;
      return "exited";
    }
    return "forced";
  }
}

async function main() {
  const [pidText, startKey, forceText] = process.argv.slice(2);
  const outcome = await runWatchdog({ pid: Number(pidText), startKey, forceAfterMs: Number(forceText) });
  process.exitCode = outcome === "unverified" ? WATCHDOG_REFUSED_EXIT_CODE : 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch(() => { process.exitCode = 1; });
}
