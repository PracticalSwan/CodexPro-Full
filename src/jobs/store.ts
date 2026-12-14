import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { randomUUID } from "node:crypto";
import type { CodexProConfig } from "../config.js";
import { captureWorkspaceRootIdentity, assertWorkspaceRootIdentity, sameRegularFileSnapshot, validateAbsoluteWorkspaceRoot, type Workspace } from "../guard.js";
import { redactSensitiveText } from "../redact.js";
import { readStateJson, assertStateRecordKey, withStateRecordLock, writeStateJsonAtomic } from "../stateRecord.js";
import {
  boundedJobText,
  normalizeJobProgress,
  publicJobRecord,
  safeJobId,
  sanitizeJobResult,
  validateJobRecord,
  type JobCreateInput,
  type JobOwnerAttestation,
  type JobRecord,
  type JobTerminalResult
} from "./types.js";

const MAX_JOB_RECORD_BYTES = 256 * 1024;
const MAX_JOB_PAYLOAD_BYTES = 128 * 1024;
const TERMINAL_STATES = new Set(["completed", "failed", "canceled"]);

function samePath(a: string, b: string): boolean {
  const left = path.resolve(a);
  const right = path.resolve(b);
  return process.platform === "win32" ? left.toLowerCase() === right.toLowerCase() : left === right;
}

export interface JobStoreOptions {
  baseDir: string;
  maxJobs?: number;
  maxOutputBytes?: number;
  maxReadBytes?: number;
}

export class JobStore {
  readonly baseDir: string;
  readonly maxJobs: number;
  readonly maxOutputBytes: number;
  readonly maxReadBytes: number;

  constructor(options: JobStoreOptions) {
    this.baseDir = path.resolve(options.baseDir);
    this.maxJobs = Math.max(1, Math.min(1024, Math.floor(options.maxJobs ?? 128)));
    this.maxOutputBytes = Math.max(4_096, Math.min(50_000_000, Math.floor(options.maxOutputBytes ?? 1_000_000)));
    this.maxReadBytes = Math.max(1_024, Math.min(this.maxOutputBytes, Math.floor(options.maxReadBytes ?? 64_000)));
  }

  private dir(name: string): string { return path.join(this.baseDir, name); }
  private recordPath(id: string): string { return path.join(this.dir("records"), `${safeJobId(id)}.json`); }
  private outputPath(id: string): string { return path.join(this.dir("output"), `${safeJobId(id)}.log`); }
  private runtimePath(id: string): string { return path.join(this.dir("runtime"), `${safeJobId(id)}.json`); }
  private ownerPath(id: string): string { return path.join(this.dir("owners"), `${safeJobId(id)}.json`); }
  private resultPath(id: string): string { return path.join(this.dir("results"), `${safeJobId(id)}.json`); }
  private payloadPath(id: string): string { return path.join(this.dir("payload"), `${safeJobId(id)}.json`); }
  private cancelPath(id: string): string { return path.join(this.dir("control"), `${safeJobId(id)}.cancel`); }
  private lockDir(id: string): string { return path.join(this.dir("locks"), `${safeJobId(id)}.edit.lock`); }  private async ensureDirs(): Promise<void> {
    await Promise.all(["records", "output", "runtime", "owners", "results", "payload", "control", "locks"].map((name) =>
      fsp.mkdir(this.dir(name), { recursive: true, mode: 0o700 })
    ));
  }

  private async writeAtomic(filePath: string, value: unknown, maxBytes = MAX_JOB_RECORD_BYTES, verify?: () => Promise<void>): Promise<void> {
    await fsp.mkdir(path.dirname(filePath), { recursive: true, mode: 0o700 });
    const directory = { root: path.dirname(filePath) };
    const identity = captureWorkspaceRootIdentity(directory);
    await writeStateJsonAtomic(filePath, value, maxBytes, async () => {
      await verify?.();
      assertWorkspaceRootIdentity(directory, identity);
    });
  }
  private async removeOwnedFile(filePath: string, verify?: () => Promise<void>): Promise<void> {
    const before = await fsp.lstat(filePath, { bigint: true }).catch(error => {
      if (error.code === "ENOENT") return null;
      throw error;
    });
    if (!before) return;
    const directory = { root: path.dirname(filePath) };
    const identity = captureWorkspaceRootIdentity(directory);
    await verify?.();
    assertWorkspaceRootIdentity(directory, identity);
    if (!before.isFile() || before.nlink !== 1n || !sameRegularFileSnapshot(before, await fsp.lstat(filePath, { bigint: true }))) throw new Error("Job auxiliary file identity changed; retained.");
    await fsp.unlink(filePath);
  }

  async create(input: JobCreateInput): Promise<JobRecord> {
    const now = new Date().toISOString();
    const record: JobRecord = {
      schemaVersion: 1,
      id: `job_${randomUUID()}`,
      workspaceId: boundedJobText(input.workspace.id, "Job workspace id", 160)!,
      workspaceRoot: validateAbsoluteWorkspaceRoot(input.workspace.root),
      workspaceRootIdentity: captureWorkspaceRootIdentity(input.workspace),
      kind: input.kind,
      state: "queued",
      createdAt: now,
      updatedAt: now,
      progress: normalizeJobProgress(input.progress ?? {}, now)
    };
    await this.save(record);
    return record;
  }  async save(record: JobRecord): Promise<JobRecord> {
    const validated = validateJobRecord(record);
    await this.withLock(validated.id, verify => this.writeAtomic(this.recordPath(validated.id), validated, MAX_JOB_RECORD_BYTES, verify));
    await this.prune();
    return validated;
  }

  async get(id: string): Promise<JobRecord | null> {
    const filePath = this.recordPath(id);
    try {
      const value = await readStateJson(filePath, MAX_JOB_RECORD_BYTES);
      assertStateRecordKey(value, safeJobId(id));
      return validateJobRecord(value);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw new Error(`Malformed job record ${safeJobId(id)}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  async require(id: string): Promise<JobRecord> {
    // Defensive local bound: every join site already applies safeJobId; assert
    // it here too so no caller can reach an unvalidated id past this entry.
    const safeId = safeJobId(id);
    const record = await this.get(id);
    if (!record) throw new Error(`Unknown job id: ${safeId}`);
    return record;
  }

  async requireForWorkspace(id: string, workspace: Pick<Workspace, "id" | "root">): Promise<JobRecord> {
    const record = await this.require(id);
    if (record.workspaceId !== workspace.id || !samePath(record.workspaceRoot, workspace.root)) {
      throw new Error("Job does not belong to this workspace.");
    }
    return record;
  }

  async list(workspaceId?: string): Promise<JobRecord[]> {
    await this.ensureDirs();
    const names = await fsp.readdir(this.dir("records")).catch(() => [] as string[]);
    const records: JobRecord[] = [];
    for (const name of names.filter((item) => item.endsWith(".json")).slice(0, this.maxJobs * 4)) {
      try {
        const record = await this.require(name.slice(0, -5));
        if (!workspaceId || record.workspaceId === workspaceId) records.push(record);
      } catch {}
    }
    return records.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).slice(0, this.maxJobs);
  }

  async update(id: string, mutate: (record: JobRecord, verify: () => Promise<void>) => JobRecord | Promise<JobRecord>): Promise<JobRecord> {
    const result = await this.withLock(id, async verify => {
      const current = await this.require(id);
      const next = await mutate(structuredClone(current), verify);
      assertStateRecordKey(next, current.id, current.workspaceId);
      if (next.workspaceRoot !== current.workspaceRoot || next.workspaceRootIdentity !== current.workspaceRootIdentity) throw new Error("Job workspace identity cannot change during update.");
      next.updatedAt = new Date().toISOString();
      const validated = validateJobRecord(next);
      await this.writeAtomic(this.recordPath(id), validated, MAX_JOB_RECORD_BYTES, verify);
      return validated;
    });
    if (TERMINAL_STATES.has(result.state)) await this.prune();
    return result;
  }

  private async withLock<T>(id: string, task: (verify: () => Promise<void>) => Promise<T>): Promise<T> {
    await this.ensureDirs();
    return withStateRecordLock(this.lockDir(id), task);
  }

  async saveRuntime(id: string, config: CodexProConfig, verify?: () => Promise<void>): Promise<void> {
    const safe: CodexProConfig = { ...config, authToken: undefined, requireHttpToken: false, bashSessionId: undefined, requireBashSession: false, toolCards: false, connectionTest: false, allowGitPush: false, codeGraphEnabled: false, lspEnabled: false, artifactExportEnabled: false, codexSessions: "off", inheritEnv: false };
    await this.writeAtomic(this.runtimePath(id), safe, MAX_JOB_RECORD_BYTES, verify);
  }

  async readRuntime(id: string): Promise<CodexProConfig> {
    return await readStateJson(this.runtimePath(id), MAX_JOB_RECORD_BYTES) as CodexProConfig;
  }  async savePayload(id: string, payload: Record<string, unknown>): Promise<void> {
    await this.writeAtomic(this.payloadPath(id), sanitizeJobResult(payload), MAX_JOB_PAYLOAD_BYTES);
  }

  async readPayload(id: string): Promise<Record<string, unknown>> {
    const value = await readStateJson(this.payloadPath(id), MAX_JOB_PAYLOAD_BYTES);
    return sanitizeJobResult(value);
  }

  async saveOwner(id: string, owner: JobOwnerAttestation, verify?: () => Promise<void>): Promise<void> {
    const safe: JobOwnerAttestation = {
      pid: Number(owner.pid),
      startedAt: String(owner.startedAt),
      nonceHash: String(owner.nonceHash).toLowerCase(),
      startKey: boundedJobText(owner.startKey, "Job owner start key", 256)!,
      attestedAt: String(owner.attestedAt)
    };
    if (!Number.isInteger(safe.pid) || safe.pid <= 0 || !/^[a-f0-9]{64}$/.test(safe.nonceHash)) throw new Error("Invalid job owner attestation.");
    await this.writeAtomic(this.ownerPath(id), safe, 16_384, verify);
  }

  async readOwner(id: string): Promise<JobOwnerAttestation | null> {
    try {
      const value = await readStateJson(this.ownerPath(id), 16_384) as JobOwnerAttestation;
      if (!Number.isInteger(value.pid) || value.pid <= 0 || !/^[a-f0-9]{64}$/i.test(String(value.nonceHash))) throw new Error("Malformed job owner attestation.");
      return { ...value, nonceHash: String(value.nonceHash).toLowerCase() };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw error;
    }
  }

  async clearOwner(id: string, verify?: () => Promise<void>): Promise<void> { await this.removeOwnedFile(this.ownerPath(id), verify); }

  async saveTerminal(id: string, terminal: JobTerminalResult, verify?: () => Promise<void>): Promise<void> {
    const safe: JobTerminalResult = { schemaVersion: 1, state: terminal.state, at: String(terminal.at), ...(terminal.generation ? { generation: terminal.generation } : {}), ...(terminal.result ? { result: sanitizeJobResult(terminal.result) } : {}), ...(terminal.error ? { error: boundedJobText(terminal.error, "Job terminal error", 480)! } : {}) };
    await this.writeAtomic(this.resultPath(id), safe, MAX_JOB_PAYLOAD_BYTES, verify);
  }  async readTerminal(id: string): Promise<JobTerminalResult | null> {
    try {
      const value = await readStateJson(this.resultPath(id), MAX_JOB_PAYLOAD_BYTES) as JobTerminalResult;
      if (value.schemaVersion !== 1 || !["completed", "failed", "canceled"].includes(value.state) || (value.generation !== undefined && (typeof value.generation !== "string" || !/^[a-f0-9]{64}$/.test(value.generation)))) throw new Error("Malformed job terminal result.");
      return { schemaVersion: 1, state: value.state, at: String(value.at), ...(value.generation ? { generation: value.generation } : {}), ...(value.result ? { result: sanitizeJobResult(value.result) } : {}), ...(value.error ? { error: boundedJobText(value.error, "Job terminal error", 480)! } : {}) };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw error;
    }
  }

  async requestCancel(id: string, generation: string | undefined, verify?: () => Promise<void>): Promise<void> {
    await this.writeAtomic(this.cancelPath(id), { schemaVersion: 1, ...(generation ? { generation } : {}), at: new Date().toISOString() }, 4096, verify);
  }

  async cancelRequested(id: string, generation?: string): Promise<boolean> {
    try {
      const value = await readStateJson(this.cancelPath(id), 4096) as { schemaVersion?: number; generation?: string };
      if (!value || value.schemaVersion !== 1) throw new Error("Invalid job cancellation record.");
      return value.generation === generation;
    } catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return false; throw error; }
  }

  async clearCancel(id: string, verify?: () => Promise<void>): Promise<void> { await this.removeOwnedFile(this.cancelPath(id), verify); }

  async appendOutput(id: string, value: unknown, verify?: () => Promise<void>): Promise<{ appendedBytes: number; totalBytes: number; truncated: boolean }> {
    await this.ensureDirs();
    const filePath = this.outputPath(id);
    const current = await fsp.stat(filePath).then((stat) => stat.size).catch(() => 0);
    if (current >= this.maxOutputBytes) return { appendedBytes: 0, totalBytes: current, truncated: true };
    const sanitized = redactSensitiveText(String(value ?? "")).replace(/\0/g, "");
    const remaining = this.maxOutputBytes - current;
    const text = utf8Prefix(sanitized, remaining);
    const bytes = Buffer.byteLength(text, "utf8");
    if (bytes > 0) {
      await verify?.();
      await fsp.appendFile(filePath, text, { encoding: "utf8", mode: 0o600 });
    }
    const total = current + bytes;
    return { appendedBytes: bytes, totalBytes: total, truncated: bytes < Buffer.byteLength(sanitized, "utf8") || total >= this.maxOutputBytes };
  }  async readOutput(id: string, cursor = 0, maxBytes = this.maxReadBytes): Promise<{ text: string; cursor: number; nextCursor: number; eof: boolean; truncated: boolean }> {
    safeJobId(id);
    if (!Number.isInteger(cursor) || cursor < 0) throw new Error("Job output cursor is out of range.");
    const filePath = this.outputPath(id);
    const handle = await fsp.open(filePath, "r").catch((error) => {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw error;
    });
    if (!handle) return { text: "", cursor, nextCursor: cursor, eof: true, truncated: false };
    try {
      const stat = await handle.stat();
      if (cursor > stat.size) throw new Error("Job output cursor is out of range.");
      if (cursor < stat.size) {
        const marker = Buffer.alloc(1);
        await handle.read(marker, 0, 1, cursor);
        if ((marker[0] & 0xc0) === 0x80) throw new Error("Job output cursor is not on a UTF-8 boundary.");
      }
      const limit = Math.max(1, Math.min(this.maxReadBytes, Math.floor(maxBytes)));
      const wanted = Math.min(limit, stat.size - cursor);
      const buffer = Buffer.alloc(wanted);
      if (wanted > 0) await handle.read(buffer, 0, wanted, cursor);
      let end = buffer.length;
      while (end > 0 && !isUtf8Slice(buffer, 0, end)) end -= 1;
      const text = buffer.subarray(0, end).toString("utf8");
      const nextCursor = cursor + end;
      return { text, cursor, nextCursor, eof: nextCursor >= stat.size, truncated: stat.size >= this.maxOutputBytes };
    } finally { await handle.close(); }
  }

  private async prune(): Promise<void> {
    const names = await fsp.readdir(this.dir("records")).catch(() => [] as string[]);
    const records: JobRecord[] = [];
    for (const name of names.filter((item) => item.endsWith(".json"))) {
      try { records.push(await this.require(name.slice(0, -5))); } catch {}
    }
    records.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
    let retained = 0;
    for (const record of records) {
      const protectedState = !TERMINAL_STATES.has(record.state);
      if (protectedState || retained < this.maxJobs) { retained += 1; continue; }
      await Promise.all([this.recordPath(record.id), this.outputPath(record.id), this.runtimePath(record.id), this.ownerPath(record.id), this.resultPath(record.id), this.payloadPath(record.id), this.cancelPath(record.id)]
        .map((filePath) => fsp.rm(filePath, { force: true }).catch(() => undefined)));
    }
  }
}

export { publicJobRecord };
function utf8Prefix(value: string, maxBytes: number): string {
  if (maxBytes <= 0) return "";
  let used = 0;
  let out = "";
  for (const char of value) {
    const bytes = Buffer.byteLength(char, "utf8");
    if (used + bytes > maxBytes) break;
    out += char;
    used += bytes;
  }
  return out;
}

function isUtf8Slice(buffer: Buffer, start: number, end: number): boolean {
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(start, end));
    return true;
  } catch { return false; }
}

function isUtf8Boundary(buffer: Buffer, cursor: number): boolean {
  if (cursor === 0 || cursor === buffer.length) return true;
  return isUtf8Slice(buffer, 0, cursor);
}