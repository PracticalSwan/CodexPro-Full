import type { RecordedProcessState } from "./process-identity.mjs";

export const WATCHDOG_REFUSED_EXIT_CODE: 2;
export function spawnShutdownWatchdog(options: { pid: number; startKey: string | null; forceAfterMs: number }): import("node:child_process").ChildProcess | null;
export type WatchdogOutcome = "exited" | "forced" | "unverified";
export function runWatchdog(options: {
  pid: number;
  startKey: string;
  forceAfterMs: number;
  pollMs?: number;
  unverifiedGraceMs?: number;
  probe?: (pid: number, startKey: string) => RecordedProcessState;
  signal?: (pid: number) => void;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}): Promise<WatchdogOutcome>;
