import { createHash } from "node:crypto";

export type HookEvent = "session_start" | "before_tool" | "after_tool" | "task_end";

export interface HookCommand {
  command: string;
  args: string[];
  timeoutMs?: number;
}

export interface HookConfig {
  version: 1;
  hooks: Partial<Record<HookEvent, HookCommand[]>>;
}

export interface HookRunResult {
  event: HookEvent;
  status: "allowed" | "blocked" | "warning" | "skipped";
  exitCode: number | null;
  exitObserved?: boolean;
  cleanupUnverified?: boolean;
  message?: string;
}

export interface HookRequest {
  root: string;
  trustDir?: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  input?: Record<string, unknown>;
}

/**
 * Stable per-hook identifier: `"h"` plus the first 16 hex characters of
 * sha256 over the JSON encoding of `[event, command, args]`. The id depends
 * only on those three values, so it survives restarts unchanged and follows
 * the hook whenever the trusted configuration changes it (which re-triggers
 * trust review). `timeoutMs` deliberately does not affect the identity.
 */
export function hookIdOf(event: HookEvent, hook: Pick<HookCommand, "command" | "args">): string {
  return "h" + createHash("sha256").update(JSON.stringify([event, hook.command, hook.args])).digest("hex").slice(0, 16);
}

/** Overrides express only disabling: `false` disables that exact hook; absent or `true` stays enabled. */
export function isHookDisabled(event: HookEvent, hook: HookCommand, overrides?: Record<string, boolean>): boolean {
  return overrides?.[hookIdOf(event, hook)] === false;
}

/**
 * Execution gating for a workspace's configured hooks. `overrides` is the
 * saved workspace profile's `hookOverrides` map keyed by hookIdOf ids;
 * entries can only disable individual hooks. Unknown or stale ids are inert.
 * Exact signature for server wiring:
 *   filterDisabledHooks(event: HookEvent, hooks: HookCommand[], overrides?: Record<string, boolean>): HookCommand[]
 */
export function filterDisabledHooks(event: HookEvent, hooks: HookCommand[], overrides?: Record<string, boolean>): HookCommand[] {
  return hooks.filter((hook) => !isHookDisabled(event, hook, overrides));
}
