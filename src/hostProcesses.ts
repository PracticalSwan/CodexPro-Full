import { spawnSync } from "node:child_process";
import path from "node:path";
import { existsSync } from "node:fs";
import type { CodexProConfig } from "./config.js";
import { redactSensitiveText } from "./redact.js";

// Read-only host process inspection for the operator-selected Unrestricted maintenance profile.
// The listing exposes non-sensitive metadata only: it NEVER collects command lines, arguments,
// environments, executable paths or account names, because those routinely carry credentials.
// This module never signals, stops or restarts anything, and it never falls back to a second,
// wider command when the primary OS tool fails.

export interface HostProcessRow {
  pid: number;
  parentPid: number | null;
  name: string;
  startedAt: string | null; // ISO UTC or null
  cpuSeconds: number | null; // cumulative CPU time
  memoryBytes: number | null; // resident/working set
  status: string; // "running" on win32; the ps state code on POSIX
}

export interface HostProcessSnapshot {
  platform: NodeJS.Platform;
  capturedAt: string;
  available: boolean;
  unavailableReason?: string;
  total: number; // processes after the name filter
  returned: number;
  truncated: boolean;
  incomplete: boolean; // true when some per-process fields could not be read
  processes: HostProcessRow[];
}

export interface HostProcessListOptions {
  filter?: string;
  limit?: number;
  sort?: "cpu" | "memory" | "pid";
}

export interface HostProcessCapture { ok: boolean; text: string; unavailable?: string }
export type HostProcessReader = (platform: NodeJS.Platform) => HostProcessCapture;
export interface ParsedProcessRows { rows: HostProcessRow[]; incomplete: boolean }

const NAME_CAP = 255;
const FILTER_CAP = 200;
const REASON_CAP = 300;
const CPU_100NS_PER_SECOND = 10_000_000;
const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 500;
const OS_TOOL_TIMEOUT_MS = 10_000;
const MIN_CAPTURE_BUFFER_BYTES = 4_000_000;
// Use the native process cmdlet rather than relying on a responsive WMI service.
// Windows PowerShell 5.1 does not expose parent PID in its process objects;
// keep that field null rather than guessing or issuing a second OS query.
const WINDOWS_SCRIPT = [
  "$ErrorActionPreference='Stop'",
  "$env:PSModulePath=Join-Path $PSHOME 'Modules'",
  "ConvertTo-Json -Compress -InputObject @(Get-Process | Select-Object " +
  "@{n='ProcessId';e={$_.Id}},@{n='ParentProcessId';e={$null}}," +
  "@{n='Name';e={try {$_.ProcessName} catch {$null}}}," +
  "@{n='CreationDate';e={try {$_.StartTime.ToUniversalTime().ToString('o',[Globalization.CultureInfo]::InvariantCulture)} catch {$null}}}," +
  "@{n='Cpu100Ns';e={try {$_.TotalProcessorTime.Ticks} catch {$null}}}," +
  "@{n='WorkingSetSize';e={try {$_.WorkingSet64} catch {$null}}})"
].join("; ");

function psColumns(platform: NodeJS.Platform): string {
  // Only the executable name is requested: `comm` on Linux, `ucomm` on macOS (where `comm`
  // prints the full executable path). args/command are deliberately never requested.
  return platform === "linux" ? "pid=,ppid=,stat=,times=,rss=,lstart=,comm=" : "pid=,ppid=,stat=,time=,rss=,lstart=,ucomm=";
}

function hostToolEnv(platform: NodeJS.Platform): NodeJS.ProcessEnv {
  if (platform === "win32") {
    const env: NodeJS.ProcessEnv = { NO_COLOR: "1" };
    for (const name of ["PATH", "Path", "SystemRoot", "WINDIR", "ComSpec", "PATHEXT", "SystemDrive", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"]) {
      const value = process.env[name];
      if (value !== undefined) env[name] = value;
    }
    return env;
  }
  // Pin the POSIX locale so the month names in lstart stay parseable.
  return { NO_COLOR: "1", PATH: process.env.PATH ?? "/usr/bin:/bin", LC_ALL: "C", LANG: "C" };
}

/** The single OS capture used in production: one fixed command, no fallback. */
export function readHostProcessesViaOsTool(platform: NodeJS.Platform, maxBuffer: number): HostProcessCapture {
  const env = hostToolEnv(platform);
  const systemRoot = env.SystemRoot ?? env.WINDIR;
  if (platform === "win32" && (!systemRoot || !path.win32.isAbsolute(systemRoot))) return { ok: false, text: "", unavailable: "Windows system directory is unavailable" };
  // Prefer the system-installed modern PowerShell, matching native-shell
  // discovery. Never search the current workspace or retry with a wider query.
  const programFiles = env.ProgramW6432 ?? env.ProgramFiles;
  const modern = programFiles && path.win32.isAbsolute(programFiles)
    ? path.win32.join(programFiles, "PowerShell", "7", "pwsh.exe") : undefined;
  const executable = platform === "win32"
    ? modern && existsSync(modern) ? modern : path.win32.join(systemRoot!, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    : "ps";
  const result = platform === "win32"
    ? spawnSync(executable, ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", WINDOWS_SCRIPT], { encoding: "utf8", timeout: OS_TOOL_TIMEOUT_MS, windowsHide: true, maxBuffer, env, stdio: ["ignore", "pipe", "pipe"] })
    : spawnSync(executable, ["-eo", psColumns(platform)], { encoding: "utf8", timeout: OS_TOOL_TIMEOUT_MS, maxBuffer, env });
  if (result.error) return { ok: false, text: "", unavailable: String(result.error.message) };
  if (result.status !== 0) return { ok: false, text: "", unavailable: `${path.basename(executable)} exited with status ${String(result.status)}` };
  const text = String(result.stdout ?? "").trim();
  return text ? { ok: true, text } : { ok: false, text: "", unavailable: "the process listing produced no output" };
}

function coerceNumber(value: unknown): number | null {
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value === "string" && /^[-+]?\d+(?:\.\d+)?$/.test(value.trim())) return Number(value.trim());
  return null;
}

function coercePositiveInteger(value: unknown): number | null {
  const parsed = coerceNumber(value);
  return parsed !== null && Number.isInteger(parsed) && parsed > 0 ? parsed : null;
}

function coerceOptionalInteger(value: unknown): number | null {
  const parsed = coerceNumber(value);
  return parsed !== null && Number.isInteger(parsed) && parsed >= 0 ? parsed : null;
}

function coerceOptionalNumber(value: unknown): number | null {
  const parsed = coerceNumber(value);
  return parsed !== null && parsed >= 0 ? parsed : null;
}

function coerceName(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const name = value.trim().slice(0, NAME_CAP);
  return name || null;
}

function coerceIsoTimestamp(value: unknown): string | null {
  if (value === null || value === undefined || typeof value !== "string") return null;
  const text = value.trim();
  // PowerShell 5.1 serializes DateTime as /Date(<ms since epoch>)/; PowerShell 7+ emits ISO 8601.
  const wmi = /^\/Date\((-?\d+)(?:[+-]\d{4})?\)\/$/.exec(text);
  const date = wmi ? new Date(Number(wmi[1])) : new Date(text);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

const MONTH_INDEX: Record<string, number> = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

function parsePsLstart(tokens: string[]): string | null {
  // BSD/procps lstart: "<weekday> <month> <day> <hh:mm:ss> <year>", printed in local time.
  if (tokens.length !== 5) return null;
  const month = MONTH_INDEX[tokens[1]];
  const day = Number(tokens[2]);
  const year = Number(tokens[4]);
  const time = /^(\d{1,2}):(\d{2}):(\d{2})$/.exec(tokens[3]);
  if (month === undefined || !Number.isInteger(day) || !Number.isInteger(year) || time === null) return null;
  const date = new Date(year, month, day, Number(time[1]), Number(time[2]), Number(time[3]));
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

function parseDurationSeconds(token: string): number | null {
  // BSD ps cumulative time: "[dd-]hh:mm:ss" or "mm:ss.hh".
  const text = token.trim();
  const days = /^(\d+)-(.+)$/.exec(text);
  let seconds = 0;
  let rest = text;
  if (days) { seconds += Number(days[1]) * 86_400; rest = days[2]; }
  const parts = rest.split(":");
  if (parts.length < 2 || parts.length > 3) return null;
  let value = 0;
  for (const part of parts) {
    const parsed = Number(part);
    if (!Number.isFinite(parsed)) return null;
    value = value * 60 + parsed;
  }
  return seconds + value;
}

/** Defensive parser for the fixed Windows JSON. Only the seven listed fields are ever emitted. */
export function parseWindowsProcessJson(text: string): ParsedProcessRows {
  const rows: HostProcessRow[] = [];
  let incomplete = false;
  let parsed: unknown;
  try { parsed = JSON.parse(text); } catch { return { rows, incomplete: true }; }
  let items: unknown[];
  if (Array.isArray(parsed)) items = parsed;
  else {
    // PowerShell can unwrap a single-element array when the shape is lost; accept one object but report it.
    incomplete = true;
    items = parsed && typeof parsed === "object" ? [parsed] : [];
  }
  for (const item of items) {
    if (!item || typeof item !== "object" || Array.isArray(item)) { incomplete = true; continue; }
    const record = item as Record<string, unknown>;
    const pid = coercePositiveInteger(record.ProcessId);
    const name = coerceName(record.Name);
    if (pid === null || name === null) { incomplete = true; continue; }
    const parentPid = coerceOptionalInteger(record.ParentProcessId);
    const cpu100Ns = coerceOptionalNumber(record.Cpu100Ns);
    const memoryBytes = coerceOptionalNumber(record.WorkingSetSize);
    const startedAt = coerceIsoTimestamp(record.CreationDate);
    if (parentPid === null || cpu100Ns === null || memoryBytes === null || startedAt === null) incomplete = true;
    rows.push({ pid, parentPid, name, startedAt, cpuSeconds: cpu100Ns === null ? null : cpu100Ns / CPU_100NS_PER_SECOND, memoryBytes, status: "running" });
  }
  return { rows, incomplete };
}

/** Defensive parser for fixed-column `ps` output. Non-numeric pid rows are dropped; a non-numeric ppid becomes null. */
export function parsePsOutput(text: string, platform: NodeJS.Platform = process.platform): ParsedProcessRows {
  const rows: HostProcessRow[] = [];
  let incomplete = false;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    // Columns: pid ppid stat cpu rss, five lstart tokens, then the command name (which may contain spaces).
    const tokens = line.split(/\s+/);
    if (tokens.length < 11) { incomplete = true; continue; }
    const pid = coercePositiveInteger(tokens[0]);
    const name = coerceName(tokens.slice(10).join(" "));
    if (pid === null || name === null) { incomplete = true; continue; }
    const parentPid = coerceOptionalInteger(tokens[1]);
    const status = tokens[2];
    const cpuSeconds = platform === "linux" ? coerceOptionalNumber(tokens[3]) : parseDurationSeconds(tokens[3]);
    const rssKiB = coerceOptionalNumber(tokens[4]);
    const startedAt = parsePsLstart(tokens.slice(5, 10));
    if (parentPid === null || cpuSeconds === null || rssKiB === null || startedAt === null) incomplete = true;
    rows.push({ pid, parentPid, name, startedAt, cpuSeconds, memoryBytes: rssKiB === null ? null : rssKiB * 1024, status });
  }
  return { rows, incomplete };
}

function sortRows(rows: HostProcessRow[], sort: "cpu" | "memory" | "pid"): HostProcessRow[] {
  const sorted = [...rows];
  if (sort === "pid") { sorted.sort((a, b) => a.pid - b.pid); return sorted; }
  const key = sort === "cpu" ? "cpuSeconds" : "memoryBytes";
  sorted.sort((a, b) => {
    const left = a[key];
    const right = b[key];
    if (left === null && right === null) return a.pid - b.pid;
    if (left === null) return 1;
    if (right === null) return -1;
    if (right !== left) return right - left;
    return a.pid - b.pid;
  });
  return sorted;
}

function clampLimit(limit: number | undefined): number {
  if (typeof limit !== "number" || !Number.isFinite(limit)) return DEFAULT_LIMIT;
  return Math.min(MAX_LIMIT, Math.max(1, Math.round(limit)));
}

function unavailableSnapshot(platform: NodeJS.Platform, capturedAt: string, reason: string): HostProcessSnapshot {
  return { platform, capturedAt, available: false, unavailableReason: redactSensitiveText(reason.slice(0, REASON_CAP)), total: 0, returned: 0, truncated: false, incomplete: false, processes: [] };
}

function errorReason(error: unknown): string {
  return error instanceof Error ? String(error.message) : String(error);
}

export function listHostProcesses(config: CodexProConfig, options: HostProcessListOptions = {}, reader?: HostProcessReader): HostProcessSnapshot {
  const platform = process.platform;
  const capturedAt = new Date().toISOString();
  const capture = reader ?? ((target: NodeJS.Platform) => readHostProcessesViaOsTool(target, Math.max(MIN_CAPTURE_BUFFER_BYTES, config.maxProcessOutputBytes)));
  let result: HostProcessCapture;
  try { result = capture(platform); }
  catch (error) { result = { ok: false, text: "", unavailable: errorReason(error) }; }
  if (!result.ok) return unavailableSnapshot(platform, capturedAt, result.unavailable ?? "the process listing is unavailable");
  let parsed: ParsedProcessRows;
  try { parsed = platform === "win32" ? parseWindowsProcessJson(result.text) : parsePsOutput(result.text, platform); }
  catch (error) { return unavailableSnapshot(platform, capturedAt, errorReason(error)); }
  const filterText = typeof options.filter === "string" ? options.filter.trim().slice(0, FILTER_CAP).toLowerCase() : "";
  const filtered = filterText ? parsed.rows.filter((row) => {
    const name = row.name.toLowerCase();
    // Native Windows ProcessName omits .exe; preserve existing executable-name filters.
    return name.includes(filterText) || (platform === "win32" && !name.endsWith(".exe") && (name + ".exe").includes(filterText));
  }) : parsed.rows;
  const limit = clampLimit(options.limit);
  // Defence in depth: the serialized name fields are redacted again on the way out.
  const processes = sortRows(filtered, options.sort ?? "cpu").slice(0, limit)
    .map((row) => ({ ...row, name: redactSensitiveText(row.name) }));
  return {
    platform, capturedAt, available: true,
    total: filtered.length, returned: processes.length, truncated: filtered.length > processes.length,
    incomplete: parsed.incomplete, processes
  };
}
