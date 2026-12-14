import fsp from "node:fs/promises";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { captureWorkspaceRootIdentity, assertWorkspaceRootIdentity, validateAbsoluteWorkspaceRoot, type Workspace } from "../guard.js";
import { isBatchKind, type BatchKind, type BatchRecord, type BatchState } from "./types.js";
import { readStateJson, assertStateRecordKey, withStateRecordLock, writeStateJsonAtomic } from "../stateRecord.js";

const MAX_RECORD_BYTES = 16 * 1024;
const DEFAULT_MAX_PRIVATE_BYTES = 4 * 1024 * 1024;

function assertId(id: string): void {
  if (typeof id !== "string" || !/^batch_[A-Za-z0-9-]{1,80}$/.test(id)) throw new Error("Invalid batch id.");
}

function normalizeRecord(value: unknown): BatchRecord {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Malformed batch record.");
  const record = value as Partial<BatchRecord>;
  if (record.schemaVersion !== 1 || typeof record.id !== "string" || typeof record.workspaceId !== "string" || typeof record.workspaceRoot !== "string") throw new Error("Malformed batch record.");
  validateAbsoluteWorkspaceRoot(record.workspaceRoot);
  if (record.workspaceRootIdentity !== undefined && (typeof record.workspaceRootIdentity !== "string" || !/^[a-f0-9]{64}$/.test(record.workspaceRootIdentity))) throw new Error("Batch workspace root identity is invalid.");
  if (!isBatchKind(record.kind) || !["active", "completed", "stale", "canceled"].includes(String(record.state))) throw new Error("Malformed batch record.");
  if (typeof record.requestFingerprint !== "string" || typeof record.sourceFingerprint !== "string" || !/^\w{32,128}$/.test(record.requestFingerprint) || !/^\w{32,128}$/.test(record.sourceFingerprint)) throw new Error("Malformed batch fingerprint.");
  if (!Number.isInteger(record.cursor) || Number(record.cursor) < 0 || !Number.isInteger(record.completedUnits) || Number(record.completedUnits) < 0) throw new Error("Malformed batch cursor.");
  if (typeof record.createdAt !== "string" || typeof record.updatedAt !== "string") throw new Error("Malformed batch timestamps.");
  return record as BatchRecord;
}
// Continuation records are shared by concurrent sessions and processes, so every write is an
// identity-checked atomic replace and every read-modify-write runs under a per-batch claim.
async function writeJson(file: string, value: unknown, maxBytes: number): Promise<void> {
  await writeStateJsonAtomic(file, value, maxBytes, async () => {});
}

export class BatchStore {
  constructor(public readonly baseDir: string, private readonly maxPrivateBytes = DEFAULT_MAX_PRIVATE_BYTES, private readonly maxRecords = 256) {}

  private dir(id: string): string { assertId(id); return path.join(this.baseDir, id); }
  private recordFile(id: string): string { return path.join(this.dir(id), "record.json"); }
  private privateFile(id: string): string { return path.join(this.dir(id), "state.json"); }

  private async prune(): Promise<void> {
    await fsp.mkdir(this.baseDir, { recursive: true });
    const entries = await fsp.readdir(this.baseDir, { withFileTypes: true });
    const records: BatchRecord[] = [];
    for (const entry of entries) {
      if (!entry.isDirectory() || !entry.name.startsWith("batch_")) continue;
      try { records.push(await this.require(entry.name)); } catch {}
    }
    if (records.length < this.maxRecords) return;
    const removable = records.filter((record) => record.state !== "active").sort((a,b) => a.updatedAt.localeCompare(b.updatedAt));
    while (records.length >= this.maxRecords && removable.length) {
      const record = removable.shift(); if (!record) break;
      await fsp.rm(this.dir(record.id), { recursive: true, force: true, maxRetries: 3, retryDelay: 25 });
      records.splice(records.findIndex((item) => item.id === record.id), 1);
    }
    if (records.length >= this.maxRecords) throw new Error("Batch store is full of active continuation records.");
  }

  async create(input: { workspace: Pick<Workspace, "id" | "root">; kind: BatchKind; requestFingerprint: string; sourceFingerprint: string }): Promise<BatchRecord> {
    await this.prune();
    if (!isBatchKind(input.kind)) throw new Error(`Unsupported batch kind: ${String(input.kind)}`);
    const now = new Date().toISOString();
    const record: BatchRecord = { schemaVersion: 1, id: `batch_${randomUUID()}`, workspaceId: input.workspace.id, workspaceRoot: validateAbsoluteWorkspaceRoot(input.workspace.root), workspaceRootIdentity: captureWorkspaceRootIdentity(input.workspace), kind: input.kind, requestFingerprint: input.requestFingerprint, sourceFingerprint: input.sourceFingerprint, cursor: 0, completedUnits: 0, state: "active", createdAt: now, updatedAt: now };
    await fsp.mkdir(this.dir(record.id), { recursive: true, mode: 0o700 });
    await writeJson(this.recordFile(record.id), record, MAX_RECORD_BYTES);
    return record;
  }
  async require(id: string): Promise<BatchRecord> {
    assertId(id);
    const value = await readStateJson(this.recordFile(id), MAX_RECORD_BYTES + 1);
    assertStateRecordKey(value, id);
    return normalizeRecord(value);
  }

  async requireForWorkspace(id: string, workspace: Pick<Workspace, "id" | "root">): Promise<BatchRecord> {
    const record = await this.require(id);
    if (record.workspaceId !== workspace.id || path.resolve(record.workspaceRoot) !== path.resolve(workspace.root)) throw new Error("Batch does not belong to the selected workspace.");
    return record;
  }

  async list(workspaceId?: string): Promise<BatchRecord[]> {
    const entries = await fsp.readdir(this.baseDir, { withFileTypes: true }).catch(() => [] as import("node:fs").Dirent[]);
    const records: BatchRecord[] = [];
    for (const entry of entries) {
      if (!entry.isDirectory() || !entry.name.startsWith("batch_")) continue;
      try {
        const record = await this.require(entry.name);
        if (!workspaceId || record.workspaceId === workspaceId) records.push(record);
      } catch {}
    }
    return records.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).slice(0, this.maxRecords);
  }

  private transaction<T>(id: string, task: (assertOwned: () => Promise<void>) => Promise<T>): Promise<T> {
    return withStateRecordLock(path.join(this.dir(id), "record.lock"), task);
  }

  async update(id: string, mutate: (record: BatchRecord) => BatchRecord | void): Promise<BatchRecord> {
    return this.transaction(id, async (assertOwned) => {
      const record = await this.require(id);
      // An in-place mutator that returns nothing still publishes its changes to the copy.
      const copy = { ...record };
      const next = mutate(copy) ?? copy;
      next.updatedAt = new Date().toISOString();
      const normalized = normalizeRecord(next);
      assertStateRecordKey(normalized, record.id, record.workspaceId);
      if (normalized.workspaceRoot !== record.workspaceRoot || normalized.workspaceRootIdentity !== record.workspaceRootIdentity) throw new Error("Batch workspace identity cannot change during update.");
      await writeStateJsonAtomic(this.recordFile(id), normalized, MAX_RECORD_BYTES, assertOwned);
      return normalized;
    });
  }

  async savePrivate(id: string, value: unknown): Promise<void> {
    await this.transaction(id, async (assertOwned) => {
      await this.require(id);
      await writeStateJsonAtomic(this.privateFile(id), value, this.maxPrivateBytes, assertOwned);
    });
  }

  async readPrivate<T = Record<string, unknown>>(id: string): Promise<T> {
    await this.require(id);
    return await readStateJson(this.privateFile(id), this.maxPrivateBytes + 1) as T;
  }
  async complete(id: string): Promise<BatchRecord> { return this.markState(id, "completed"); }

  async markState(id: string, state: BatchState): Promise<BatchRecord> {
    return this.update(id, (record) => {
      record.state = state;
      return record;
    });
  }

  async validateContinuation(id: string, workspace: Pick<Workspace, "id" | "root">, requestFingerprint: string, sourceFingerprint: string): Promise<BatchRecord> {
    const record = await this.requireForWorkspace(id, workspace);
    assertWorkspaceRootIdentity(workspace, record.workspaceRootIdentity);
    if (record.requestFingerprint !== requestFingerprint || record.sourceFingerprint !== sourceFingerprint) {
      if (record.state === "active") await this.markState(id, "stale");
      throw new Error("Batch continuation is stale because the request or workspace source fingerprint changed. Start a fresh batch.");
    }
    if (record.state === "stale") throw new Error("Batch continuation is stale. Start a fresh batch.");
    if (record.state === "canceled") throw new Error("Batch continuation was canceled.");
    return record;
  }
}
